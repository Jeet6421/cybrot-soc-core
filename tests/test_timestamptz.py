"""PR L: event, alert and handoff times are TIMESTAMPTZ. A database that still holds them as text is converted in place
by db/schema.sql, a text time with no zone is read as UTC, and the API keeps sending the 'YYYY-MM-DDTHH:MM:SS' text it
always has. Detection windows are datetime arithmetic, not text comparisons."""
import re
from datetime import datetime, timezone

import psycopg

import detect
import migrate
from support import APP_PASSWORD, Api, CITY

TEXT_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")


def _utc(*parts):
    return datetime(*parts, tzinfo=timezone.utc)


def test_legacy_text_times_become_timestamptz_once(scratch_db):
    with psycopg.connect(scratch_db) as old:
        old.execute("""CREATE TABLE alerts(id BIGSERIAL PRIMARY KEY, created TEXT, event_ts TEXT, tenant TEXT, rule TEXT,
          severity TEXT, summary TEXT, dkey TEXT, owner TEXT, step TEXT, status TEXT DEFAULT 'new',
          ack_at TEXT, verdict TEXT, attack_id TEXT, source TEXT DEFAULT 'builtin')""")
        old.execute("CREATE TABLE handoffs(id BIGSERIAL PRIMARY KEY, alert_id BIGINT, at TEXT, from_owner TEXT, "
                    "to_owner TEXT, note TEXT)")
        old.execute("INSERT INTO alerts(created, event_ts, ack_at, tenant, rule, status) "
                    "VALUES ('2026-11-20T11:00:00', '2026-11-20T10:55:00', '2026-11-20T11:05:00', 'city-hospital', 'R', 'ack')")
        # A text time with a zone keeps its zone: 16:30 at +05:30 is 11:00 UTC.
        old.execute("INSERT INTO alerts(created, event_ts, tenant, rule, status) "
                    "VALUES ('2026-11-20T16:30:00+05:30', '2026-11-20T16:25:00+05:30', 'city-hospital', 'R', 'new')")
        old.execute("INSERT INTO handoffs(alert_id, at, from_owner, to_owner, note) "
                    "VALUES (1, '2026-11-20T11:10:00', 'a', 'b', '')")

    migrate.migrate(scratch_db, APP_PASSWORD)
    with psycopg.connect(scratch_db) as conn:
        types = dict(conn.execute(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'alerts' "
            "AND column_name IN ('created', 'event_ts', 'ack_at')").fetchall())
        assert types == {c: "timestamp with time zone" for c in ("created", "event_ts", "ack_at")}
        rows = conn.execute("SELECT created, event_ts, ack_at FROM alerts ORDER BY id").fetchall()
        assert rows[0] == (_utc(2026, 11, 20, 11, 0), _utc(2026, 11, 20, 10, 55), _utc(2026, 11, 20, 11, 5))
        assert rows[1][0] == _utc(2026, 11, 20, 11, 0) and rows[1][1] == _utc(2026, 11, 20, 10, 55)
        assert conn.execute("SELECT data_type FROM information_schema.columns WHERE table_name = 'handoffs' "
                            "AND column_name = 'at'").fetchone()[0] == "timestamp with time zone"
        assert conn.execute("SELECT at FROM handoffs").fetchone()[0] == _utc(2026, 11, 20, 11, 10)

    # A second run finds nothing to convert and leaves the values alone.
    migrate.migrate(scratch_db, APP_PASSWORD)
    with psycopg.connect(scratch_db) as conn:
        assert conn.execute("SELECT created FROM alerts ORDER BY id").fetchall() == [
            (_utc(2026, 11, 20, 11, 0),), (_utc(2026, 11, 20, 11, 0),)]


def test_the_api_keeps_sending_times_as_utc_text(world):
    c = Api(world)
    c.post("/api/reset")
    event = {"ts": "2026-11-20T16:30:00+05:30", "tenant": CITY, "source": "endpoint", "type": "process_start",
             "user": "ts-user", "host": "ws-ts", "detail": "mimikatz.exe sekurlsa::logonpasswords"}
    assert c.post("/api/events", json=[event]).status_code < 300

    events = c.get("/api/events?limit=5").get_json()["events"]
    assert events[0]["ts"] == "2026-11-20T11:00:00"

    alerts = c.get("/api/alerts").get_json()
    assert alerts, "the suspicious process should raise an alert"
    alert = alerts[0]
    assert alert["event_ts"] == "2026-11-20T11:00:00" and TEXT_TIME.match(alert["created"])

    assert c.post(f"/api/alerts/{alert['id']}/ack").status_code == 200
    detail = c.get(f"/api/alerts/{alert['id']}").get_json()
    assert TEXT_TIME.match(detail["ack_at"]) and TEXT_TIME.match(detail["created"])

    flow = c.get("/api/data-flow").get_json()
    assert TEXT_TIME.match(flow["last_seen_event_ts"]), flow["last_seen_event_ts"]


def test_parse_ts_reads_text_as_utc_and_converts_zones():
    assert detect.parse_ts("2026-11-20T11:00:00") == _utc(2026, 11, 20, 11, 0)
    assert detect.parse_ts(datetime.fromisoformat("2026-11-20T16:30:00+05:30")) == _utc(2026, 11, 20, 11, 0)
    assert detect.parse_ts(datetime(2026, 11, 20, 11, 0)) == _utc(2026, 11, 20, 11, 0)


def test_ago_is_datetime_arithmetic():
    assert detect._ago("2026-11-20T10:00:00", 5) == _utc(2026, 11, 20, 9, 55)
    assert detect._ago(_utc(2026, 11, 20, 10, 0), 10) == _utc(2026, 11, 20, 9, 50)


class _Counts:
    """A database stand-in that answers every count with the same number."""

    def __init__(self, count):
        self.count = count

    def execute(self, sql, params=()):
        return self

    def fetchone(self):
        return (self.count,)


def test_off_hours_is_read_from_the_event_time():
    night = {"type": "ehr_access", "ts": "2026-11-20T23:15:00", "tenant": CITY, "user": "dr-night", "patient": "p1"}
    hit = detect.evaluate(_Counts(1), night)
    assert hit == ("OFFHOURS_ACCESS", "low", "dr-night accessed a record at 23:15", "dr-night")
    day = dict(night, ts="2026-11-20T10:15:00")
    assert detect.evaluate(_Counts(1), day) is None
