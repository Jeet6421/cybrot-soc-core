"""Partition readiness (PR D). Ingest needs the current month's events partition now and next month's at the boundary.
The severity rule is tested for each boundary (including the year change). The database tests use the real
partitions: an event at a month boundary lands once ensure has run, and an event in a month with no partition is
refused and flagged. The worker tests cover the healthcheck the compose file runs.
"""
import os
import uuid
from datetime import datetime, timezone

import psycopg
import pytest

import partitions as P

UTC = timezone.utc


def at(year, month, day, hour=0, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=UTC)


def present_for(moment):
    """Both parents' partitions for the month that moment falls in."""
    return {P.partition_name(parent, P.month_start(moment)) for parent in P.PARENTS}


class _Result:
    def __init__(self, value):
        self.value = value

    def fetchone(self):
        return (self.value,)


class FakeConn:
    """Answers to_regclass from a set of partition names that exist."""

    def __init__(self, present):
        self.present = present

    def execute(self, sql, params=()):
        return _Result(params[0].removeprefix("public.") in self.present)


def add_months(moment, count):
    for _ in range(count):
        moment = P.next_month(moment)
    return moment


def test_next_month_rolls_over_the_year():
    assert P.next_month(at(2026, 12, 31, 23)) == at(2027, 1, 1)
    assert P.next_month(at(2026, 11, 30, 23, 59)) == at(2026, 12, 1)


@pytest.mark.parametrize("moment, present, expected", [
    (at(2026, 11, 20), present_for(at(2026, 11, 20)) | present_for(at(2026, 12, 1)), P.OK),
    # next month missing with 10 days to go: a warning
    (at(2026, 11, 20), present_for(at(2026, 11, 20)), P.WARNING),
    # next month missing with under 7 days to go: critical
    (at(2026, 11, 25, 12), present_for(at(2026, 11, 25)), P.CRITICAL),
    # the last hour of November, December missing: critical
    (at(2026, 11, 30, 23), present_for(at(2026, 11, 30)), P.CRITICAL),
    # the year boundary: January missing with December present, 3 days out
    (at(2026, 12, 28), present_for(at(2026, 12, 28)), P.CRITICAL),
    # the year boundary, everything present: ok
    (at(2026, 12, 15), present_for(at(2026, 12, 15)) | present_for(at(2027, 1, 1)), P.OK),
    # the current month itself missing: critical at once
    (at(2026, 12, 3), present_for(at(2026, 11, 3)) | present_for(at(2027, 1, 1)), P.CRITICAL),
])
def test_the_severity_follows_the_month_boundary(moment, present, expected):
    assert P.check(FakeConn(present), now=moment)["status"] == expected


def test_the_result_names_the_missing_partitions_and_the_time_to_the_boundary():
    result = P.check(FakeConn(present_for(at(2026, 11, 25, 12))), now=at(2026, 11, 25, 12))

    assert result["status"] == P.CRITICAL
    assert result["missing"] == [f"{p}_p202612" for p in P.PARENTS]
    assert result["days_to_boundary"] == 5.5


def test_a_database_check_after_ensure_reports_the_current_and_next_month_ready(world):
    import app as soc

    with psycopg.connect(world.owner_url) as owner:
        owner.execute("SELECT ensure_time_partitions()")
        owner.commit()
    with soc.connect() as conn:
        result = P.check(conn)

    assert result["status"] == P.OK and result["missing"] == []


def test_an_event_on_the_month_boundary_lands_in_the_new_partition_once_ensure_has_run(world):
    # ensure keeps two months ahead, so the first instant of that month has a partition to land in.
    target = add_months(P.month_start(datetime.now(UTC)), 2)
    key = f"ready-{uuid.uuid4().hex}"
    with psycopg.connect(world.owner_url) as owner:
        owner.execute("SELECT ensure_time_partitions()")
        owner.execute("INSERT INTO events(ts, tenant, type, occurred_at, dedupe_key) "
                      "VALUES (%s, 'city-hospital', 'readiness', %s, %s)", (target.isoformat(), target, key))
        landed = owner.execute("SELECT c.relname FROM events e JOIN pg_class c ON c.oid = e.tableoid "
                               "WHERE e.dedupe_key = %s", (key,)).fetchone()[0]
        owner.commit()

    assert landed == f"events_p{target:%Y%m}"


def test_an_event_in_a_month_with_no_partition_is_refused_and_the_check_flags_it(world):
    # ensure never creates eight months ahead, so this month has no partition: the insert must fail and be reported.
    target = add_months(P.month_start(datetime.now(UTC)), 8)
    with pytest.raises(psycopg.Error), psycopg.connect(world.owner_url) as owner:
        owner.execute("INSERT INTO events(ts, tenant, type, occurred_at, dedupe_key) "
                      "VALUES (%s, 'city-hospital', 'readiness', %s, %s)",
                      (target.isoformat(), target, f"ready-{uuid.uuid4().hex}"))

    import app as soc
    with soc.connect() as conn:
        result = P.check(conn, now=target)

    assert result["status"] == P.CRITICAL
    assert f"events_p{target:%Y%m}" in result["missing"]


# ---- the worker's healthcheck ------------------------------------------------------------------------------------

@pytest.fixture
def worker_files(tmp_path, monkeypatch):
    import worker

    heartbeat, readiness = tmp_path / "heartbeat", tmp_path / "readiness"
    monkeypatch.setattr(worker, "HEARTBEAT_FILE", str(heartbeat))
    monkeypatch.setattr(worker, "READINESS_FILE", str(readiness))
    return worker, heartbeat, readiness


def test_the_worker_is_healthy_with_a_fresh_heartbeat_and_an_ok_storage_check(worker_files):
    worker, _, _ = worker_files
    worker.heartbeat()
    worker.record_readiness(P.OK)

    assert worker.healthy() is True


@pytest.mark.parametrize("status", [P.WARNING, P.CRITICAL, "unknown"])
def test_a_storage_problem_makes_the_worker_unhealthy(worker_files, status):
    worker, _, _ = worker_files
    worker.heartbeat()
    worker.record_readiness(status)

    assert worker.healthy() is False


def test_a_stale_heartbeat_makes_the_worker_unhealthy(worker_files):
    worker, heartbeat, _ = worker_files
    worker.heartbeat()
    worker.record_readiness(P.OK)
    os.utime(heartbeat, (0, 0))  # the loop has not turned since 1970

    assert worker.healthy() is False


def test_missing_files_mean_unhealthy(worker_files):
    worker, _, _ = worker_files

    assert worker.healthy() is False


def test_recording_readiness_never_stops_the_worker(worker_files, tmp_path, monkeypatch):
    worker, _, _ = worker_files
    monkeypatch.setattr(worker, "READINESS_FILE", str(tmp_path / "missing-dir" / "readiness"))

    worker.record_readiness(P.OK)  # must not raise
