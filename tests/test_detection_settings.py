"""PR M: a hospital sets its own clock (IANA time zone) and bounded thresholds for the detection rules.

Off-hours (OFFHOURS_ACCESS) is read on the hospital's clock, not UTC. The thresholds of HC-END-001 and HC-OPS-002 come
from the hospital's settings, within fixed bounds. A hospital that changes nothing sees the same results as before."""
import uuid

import pytest

import detect
import hospital
from support import Api, CITY


class _Counts:
    """A database stand-in that answers every count with the same number."""

    def __init__(self, count):
        self.count = count

    def execute(self, sql, params=()):
        return self

    def fetchone(self):
        return (self.count,)


# ---- Pure rules and validation (no database) -------------------------------------------------------------------

def test_the_defaults_are_the_pilot_values():
    s = detect.DEFAULT_SETTINGS
    assert {key: getattr(s, key) for key in hospital.DETECTION_DEFAULTS} == hospital.DETECTION_DEFAULTS
    assert hospital.DETECTION_DEFAULTS["time_zone"] == "UTC"


def test_the_defaults_pass_validation():
    assert hospital.validate_detection_settings(dict(hospital.DETECTION_DEFAULTS)) == hospital.DETECTION_DEFAULTS


@pytest.mark.parametrize("key, value", [
    ("time_zone", "Mars/Olympus"), ("time_zone", "/etc/passwd"), ("time_zone", ""), ("time_zone", "../x"),
    ("time_zone", 5), ("offhours_start_hour", 24), ("offhours_end_hour", -1), ("offhours_start_hour", True),
    ("offhours_start_hour", "22"), ("hc_end_001_file_threshold", 5), ("hc_end_001_file_threshold", 5000),
    ("hc_end_001_window_minutes", 0), ("hc_ops_002_failure_threshold", 1), ("hc_ops_002_window_minutes", 30),
])
def test_validation_refuses_a_value_outside_its_bounds(key, value):
    with pytest.raises(ValueError):
        hospital.validate_detection_settings(dict(hospital.DETECTION_DEFAULTS, **{key: value}))


def test_validation_refuses_an_off_hours_window_of_zero_length():
    with pytest.raises(ValueError):
        hospital.validate_detection_settings(dict(hospital.DETECTION_DEFAULTS, offhours_start_hour=6,
                                                  offhours_end_hour=6))


@pytest.mark.parametrize("hour, start, end, expected", [
    (23, 22, 6, True), (22, 22, 6, True), (5, 22, 6, True), (6, 22, 6, False), (21, 22, 6, False),
    (1, 1, 5, True), (5, 1, 5, False), (3, 5, 5, False),
])
def test_an_off_hours_window_can_cross_midnight(hour, start, end, expected):
    assert detect.is_offhours(hour, start, end) is expected


def test_off_hours_is_read_on_the_clinic_clock():
    kolkata = detect.Settings(time_zone="Asia/Kolkata")
    # 03:00 UTC is 08:30 in Kolkata: night by UTC, a working morning there.
    morning = {"type": "ehr_access", "ts": "2026-11-20T03:00:00", "tenant": CITY, "user": "dr-a", "patient": "p1"}
    assert detect.evaluate(_Counts(1), morning) is not None
    assert detect.evaluate(_Counts(1), morning, settings=kolkata) is None
    # 20:00 UTC is 01:30 in Kolkata: night there, though it is still evening in UTC.
    night = dict(morning, ts="2026-11-20T20:00:00")
    assert detect.evaluate(_Counts(1), night) is None
    assert detect.evaluate(_Counts(1), night, settings=kolkata) == (
        "OFFHOURS_ACCESS", "low", "dr-a accessed a record at 01:30", "dr-a")


def test_the_file_change_threshold_comes_from_the_settings():
    ev = {"type": "file_modify", "tenant": CITY, "host": "ws-1", "detail": "a.docx", "ts": "2026-11-20T10:00:00"}
    assert detect.evaluate(_Counts(60), ev)[0] == "HC-END-001"  # the default threshold is 50
    strict = detect.Settings(hc_end_001_file_threshold=100)
    assert detect.evaluate(_Counts(60), ev, settings=strict) is None
    assert detect.evaluate(_Counts(120), ev, settings=strict)[0] == "HC-END-001"


def test_the_backup_failure_threshold_and_window_come_from_the_settings():
    ev = {"type": "backup_job_failed", "tenant": CITY, "host": "backup-1", "ts": "2026-11-20T10:00:00"}
    assert detect.evaluate(_Counts(3), ev)[2] == "3 backup failures on backup-1 in 24 hours"
    assert detect.evaluate(_Counts(3), ev, settings=detect.Settings(hc_ops_002_failure_threshold=5)) is None
    short = detect.Settings(hc_ops_002_window_minutes=120)
    assert detect.evaluate(_Counts(3), ev, settings=short)[2] == "3 backup failures on backup-1 in 2 hours"


# ---- Through the API and the database --------------------------------------------------------------------------

def _restore(admin):
    admin.put("/api/detection-settings", json={"time_zone": "UTC"})


def test_a_hospital_admin_sets_and_reads_its_settings(world):
    admin = Api(world, CITY, "hospital_admin")
    assert admin.get("/api/detection-settings").get_json()["settings"]["time_zone"] == "UTC"
    try:
        saved = admin.put("/api/detection-settings", json={"time_zone": "Asia/Kolkata"})
        assert saved.status_code == 200 and saved.get_json()["settings"]["time_zone"] == "Asia/Kolkata"
        assert admin.get("/api/detection-settings").get_json()["settings"]["time_zone"] == "Asia/Kolkata"
        refused = [
            {"time_zone": "Mars/Olympus"},
            {"offhours_start_hour": 6, "offhours_end_hour": 6},
            {"hc_end_001_file_threshold": 5},
            {"not_a_setting": 1},
        ]
        for body in refused:
            assert admin.put("/api/detection-settings", json=body).status_code == 400, body
    finally:
        _restore(admin)


def test_only_a_hospital_admin_may_change_the_settings(world):
    assert Api(world, CITY, "l1").put("/api/detection-settings", json={"time_zone": "Asia/Kolkata"}).status_code == 403
    assert Api(world, CITY, "viewer").get("/api/detection-settings").status_code == 403


def test_a_night_for_the_clinic_is_read_on_the_clinic_clock(world):
    admin = Api(world, CITY, "hospital_admin")
    user = f"tz-{uuid.uuid4().hex[:6]}"
    # 20:00 UTC is 01:30 in Kolkata: off-hours there, so the hospital's own night raises the low-severity alert.
    event = {"type": "ehr_access", "ts": "2026-11-20T20:00:00", "tenant": CITY, "user": user, "patient": "p-tz"}
    try:
        assert admin.put("/api/detection-settings", json={"time_zone": "Asia/Kolkata"}).status_code == 200
        assert admin.post("/api/events", json=[event]).status_code < 300
        alerts = admin.get("/api/alerts").get_json()
        assert any(a["rule"] == "OFFHOURS_ACCESS" and a["summary"] == f"{user} accessed a record at 01:30"
                   for a in alerts)
    finally:
        _restore(admin)
