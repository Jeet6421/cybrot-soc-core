"""GET /healthz is public and reports only ok or unavailable (PR C). The worker writes a heartbeat file on every loop
pass, and the compose healthcheck fails when it goes stale.
"""
import os
import time

import psycopg


def test_healthz_is_public_and_reports_ok_on_a_healthy_database(world):
    r = world.client.get("/healthz")  # no session cookie, no bearer token, no ingest key

    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_healthz_reports_unavailable_and_leaks_nothing_when_the_database_errors(world, monkeypatch):
    import app as soc

    def unreachable(url=None, **kwargs):
        raise psycopg.OperationalError("could not connect to postgresql://soc_app:hunter2@db-internal:5432/soc")

    monkeypatch.setattr(soc, "connect", unreachable)

    r = world.client.get("/healthz")

    assert r.status_code == 503
    assert r.get_json() == {"status": "unavailable"}
    assert b"hunter2" not in r.data and b"db-internal" not in r.data


def test_healthz_is_503_for_a_real_unreachable_database_and_does_not_echo_the_url(world, monkeypatch):
    # No mock: point the runtime URL at a port nothing listens on. The connect fails at once.
    monkeypatch.setenv("DATABASE_URL", "postgresql://soc_app:unique-pw-7731@127.0.0.1:1/soc")

    r = world.client.get("/healthz")

    assert r.status_code == 503
    assert r.get_json() == {"status": "unavailable"}
    assert b"unique-pw-7731" not in r.data and b"127.0.0.1" not in r.data


def test_the_worker_heartbeat_is_written_and_refreshed(tmp_path, monkeypatch):
    import worker

    path = tmp_path / "heartbeat"
    monkeypatch.setattr(worker, "HEARTBEAT_FILE", str(path))
    path.touch()
    os.utime(path, (0, 0))  # a stale heartbeat from long ago

    worker.heartbeat()

    assert time.time() - os.path.getmtime(path) < 60


def test_a_heartbeat_that_cannot_be_written_never_stops_the_worker(tmp_path, monkeypatch):
    import worker

    monkeypatch.setattr(worker, "HEARTBEAT_FILE", str(tmp_path / "missing-dir" / "heartbeat"))

    worker.heartbeat()  # must not raise
