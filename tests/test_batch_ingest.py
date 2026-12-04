"""PR K: batched event ingest, the connection pool, and the Gunicorn settings. A batch must raise exactly the alerts
that storing the same events one at a time would raise, including events that share a timestamp, because the
detection windows must not see events that come later in the batch."""
import pathlib

import psycopg

import app as soc
import detect
from support import Api, CITY

ROOT = pathlib.Path(soc.__file__).resolve().parent
BURST_TS = "2026-11-21T10:00:00"  # every event of the burst happens at this one instant
BURST_IP = "10.9.9.9"


def _burst():
    """Six failed logins from one IP and sixteen record opens by one doctor, all at BURST_TS. The first login
    crosses no threshold, the fifth does, the fifteenth record opened does."""
    logins = [{"ts": BURST_TS, "tenant": CITY, "source": "auth", "type": "auth_fail",
               "user": f"burst-{i}", "ip": BURST_IP} for i in range(6)]
    records = [{"ts": BURST_TS, "tenant": CITY, "source": "ehr", "type": "ehr_access",
                "user": "dr-burst", "patient": f"patient-{i}", "detail": ""} for i in range(16)]
    return logins + records


def _alerts(world):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute("SELECT rule, summary FROM alerts WHERE tenant=%s ORDER BY id", (CITY,)).fetchall()


def test_a_batch_at_one_instant_raises_the_same_alerts_as_storing_one_by_one(world):
    c = Api(world)
    c.post("/api/reset")
    assert c.post("/api/events", json=_burst()).status_code < 300
    batched = _alerts(world)

    c.post("/api/reset")
    for event in _burst():
        assert c.post("/api/events", json=[event]).status_code < 300
    one_by_one = _alerts(world)

    assert batched == one_by_one
    rules = {rule for rule, _ in batched}
    assert {"FAILED_LOGIN_BURST", "BULK_RECORD_ACCESS"} <= rules
    # The login alert counts the events up to and including the one that tripped it: five, not six.
    login_summary = next(summary for rule, summary in batched if rule == "FAILED_LOGIN_BURST")
    assert login_summary.startswith("5 failed logins from " + BURST_IP)


def test_the_batch_counts_are_the_same_as_a_single_store(world):
    c = Api(world)
    c.post("/api/reset")
    body = c.post("/api/events", json=_burst()).get_json()
    assert (body["stored"], body["duplicates"]) == (22, 0)
    again = c.post("/api/events", json=_burst()).get_json()
    assert (again["stored"], again["duplicates"]) == (0, 22)


class _FakeDb:
    """Records the SQL that detect.evaluate runs and answers every count with the same number."""

    def __init__(self, count):
        self.count = count
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        return self

    def fetchone(self):
        return (self.count,)


def test_the_detection_window_is_bounded_by_the_event_id():
    db = _FakeDb(5)
    event = {"type": "auth_fail", "ts": BURST_TS, "tenant": CITY, "ip": BURST_IP}
    hit = detect.evaluate(db, event, max_id=42)
    assert hit and hit[0] == "FAILED_LOGIN_BURST"
    sql, params = db.calls[0]
    assert "id<=%s" in sql and params[-1] == 42


def test_without_a_bound_the_window_counts_every_stored_event():
    db = _FakeDb(5)
    detect.evaluate(db, {"type": "auth_fail", "ts": BURST_TS, "tenant": CITY, "ip": BURST_IP})
    assert db.calls[0][1][-1] == detect.NO_BOUND


def test_each_request_sees_only_its_own_identity_on_a_pooled_connection(world):
    with soc.app.test_request_context():
        soc.set_context(CITY, "hospital_admin", 7)
        assert soc.db().execute("SELECT current_setting('app.current_tenant_id', true)").fetchone()[0] == CITY
    # The connection went back to the pool and was rolled back there, so the next checkout starts clean.
    with soc.app.test_request_context():
        seen = soc.db().execute("SELECT coalesce(current_setting('app.current_tenant_id', true), '')").fetchone()[0]
        assert seen == ""


def test_closing_the_pool_twice_is_safe_and_the_next_request_reopens_it(world):
    with soc.app.test_request_context():
        soc.db()
    soc._close_pool()
    soc._close_pool()
    with soc.app.test_request_context():
        assert soc.db().execute("SELECT 1").fetchone()[0] == 1


def test_gunicorn_workers_and_threads_come_from_the_environment():
    cmd = (ROOT / "Dockerfile").read_text().split("CMD ", 1)[1]
    assert "GUNICORN_WORKERS:-1" in cmd and "GUNICORN_THREADS:-1" in cmd
    assert "exec gunicorn" in cmd and "app:app" in cmd
