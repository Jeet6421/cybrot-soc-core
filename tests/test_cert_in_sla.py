"""PR 18: CERT-In 6-hour incident reporting SLA.

Covers the deadline (detected_at + 6 hours), the overdue / due-soon listing, who may record a report (hospital_admin
and l2 only, at the API and again in the database), and that a report and its audit event commit together.
The hospital is built here so the shared ones keep their alert counts.
"""
import os
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

import app as soc
import hospital
import manage
from support import Api, CITY, ORTHO, PASSWORD

ROLES = {"hospital_admin": "admin", "l1": "analyst-l1", "l2": "analyst-l2", "viewer": "viewer"}
SIX_HOURS = timedelta(hours=6)


# ---- the rules, with no database ------------------------------------------------------------------------------

def test_deadline_states_use_the_six_hour_deadline():
    detected = datetime(2026, 11, 28, 4, 0, tzinfo=timezone.utc)
    due = hospital.cert_in_due_at(detected)
    assert due == detected + SIX_HOURS == datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
    state = lambda now, rep=None, soon=120: hospital.cert_in_state(due, rep, now, soon)  # noqa: E731
    assert state(due - timedelta(hours=5)) == "on_track"
    assert state(due - timedelta(minutes=121)) == "on_track"
    assert state(due - timedelta(minutes=120)) == "due_soon"
    assert state(due - timedelta(seconds=1)) == "due_soon"
    assert state(due) == "due_soon"                      # exactly at the deadline is not yet a breach
    assert state(due + timedelta(seconds=1)) == "overdue"
    assert state(due + timedelta(hours=9)) == "overdue"
    assert state(due + timedelta(hours=9), rep=due - timedelta(minutes=1)) == "reported_on_time"
    assert state(due + timedelta(hours=9), rep=due) == "reported_on_time"
    assert state(due + timedelta(hours=9), rep=due + timedelta(seconds=1)) == "reported_late"


def test_reference_ids_and_reportable_classes():
    for good in ("CERTIN-2026/0042", "abc", "A1.b_c-d/9", "x" * 64):
        assert hospital.valid_cert_in_reference(good), good
    for bad in ("", "ab", "x" * 65, "-leading", "has space", "semi;colon", "tab\t1", None, 42, "<b>1</b>"):
        assert not hospital.valid_cert_in_reference(bad), bad
    assert hospital.cert_in_reportable("ransomware", "critical")
    assert hospital.cert_in_reportable("tampering", "high")
    assert not hospital.cert_in_reportable("ransomware", "medium")           # severity too low
    assert not hospital.cert_in_reportable("credential_abuse_impossible_travel", "high")
    assert not hospital.cert_in_reportable("other", "critical")


# ---- a hospital of our own ------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def clinic(world):
    tid = "certin-" + uuid.uuid4().hex[:8]
    vendor = Api(world, "platform", "vendor_admin")
    assert vendor.post("/api/tenants", json={"id": tid, "name": "CERT-In test"}).status_code == 201
    with psycopg.connect(world.owner_url) as owner:
        for role, username in ROLES.items():
            manage.create_user(owner, tid, username, role, PASSWORD, f"{username}@{tid}.example.test")
        manage.create_log_source(owner, tid, "ehr-feed", "wazuh")
        key = manage.create_ingest_key(owner, tid, "ehr-feed", "cert-in test")
        owner.commit()
    heads = {}
    for role, username in ROLES.items():  # one login per user: logins are rate limited
        r = world.client.post("/api/login", json={"tenant": tid, "username": username, "password": PASSWORD})
        assert r.status_code == 200, r.get_json()
        heads[role] = {"Authorization": f"Bearer {r.get_json()['token']}"}
    return type("Clinic", (), {"id": tid, "key": key, "heads": heads})


def _get(world, clinic, role, path):
    return world.client.get(path, headers=clinic.heads[role])


def _post(world, clinic, role, path, body=None):
    return world.client.post(path, json=body if body is not None else {}, headers=clinic.heads[role])


def _owner(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        cur = owner.execute(sql, params)
        rows = cur.fetchall() if cur.description else []
        owner.commit()
        return rows


def _alert(world, tenant, hours_ago, reportable=True, severity="high", category="ransomware"):
    """An alert detected `hours_ago` hours ago, inserted by the owner (a superuser, so row security is bypassed)."""
    return _owner(
        world,
        "INSERT INTO alerts(created, tenant, rule, severity, summary, owner, step, status, threat_category, "
        "cert_in_reportable, detected_at) VALUES (to_char(now() AT TIME ZONE 'utc', 'YYYY-MM-DD\"T\"HH24:MI:SS'), "
        "%s, 'TEST-CERTIN', %s, 'cert-in test alert', 'analyst1', 'test step', 'new', %s, %s, "
        "now() - (%s * interval '1 hour')) RETURNING id",
        (tenant, severity, category, reportable, hours_ago))[0][0]


def _row(world, alert_id):
    return _owner(world, "SELECT cert_in_reportable, detected_at, cert_in_report_due_at, cert_in_reported_at, "
                         "cert_in_reference_id FROM alerts WHERE id=%s", (alert_id,))[0]


def _audit(world, alert_id, action="alert.cert_in.reported"):
    return _owner(world, "SELECT actor_role, auth_context, outcome, resource_type, resource_classification, metadata "
                         "FROM audit_events WHERE action=%s AND resource_id=%s ORDER BY audit_id",
                  (action, str(alert_id)))


def _as_runtime(tenant, role):
    """A raw soc_app connection with a request identity bound, to show the database enforces the rule by itself."""
    conn = psycopg.connect(os.environ["DATABASE_URL"])
    conn.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.role', %s, false)", (tenant, role))
    return conn


# ---- the deadline lives in the database ---------------------------------------------------------------------

def test_due_at_is_always_detected_at_plus_six_hours(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=2)
    _, detected, due, _, _ = _row(world, alert_id)
    assert due == detected + SIX_HOURS
    # A client cannot choose the deadline: a bogus value is overwritten on insert and on update.
    bogus = _owner(
        world, "INSERT INTO alerts(created, tenant, rule, severity, summary, owner, step, cert_in_reportable, "
               "detected_at, cert_in_report_due_at) VALUES ('2026-11-28T00:00:00', %s, 'TEST-CERTIN', 'high', 'x', "
               "'analyst1', 's', true, '2026-11-01T00:00:00+00', '2030-01-01T00:00:00+00') RETURNING id", (clinic.id,))[0][0]
    row = _row(world, bogus)
    assert row[2] == row[1] + SIX_HOURS == datetime(2026, 11, 1, 6, 0, tzinfo=timezone.utc)
    _owner(world, "UPDATE alerts SET cert_in_report_due_at = '2031-01-01T00:00:00+00', status = 'ack' WHERE id=%s", (bogus,))
    assert _row(world, bogus)[2] == row[1] + SIX_HOURS


def test_an_alert_raised_by_the_pipeline_gets_detected_at_and_the_deadline(world, clinic):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    posted = world.client.post("/api/events", headers={"Authorization": f"Bearer {clinic.key}"}, json=[
        {"ts": today, "tenant": clinic.id, "source": "edr", "type": "security_agent_stopped", "host": "ward-pc-1"}])
    assert posted.status_code == 200 and posted.get_json()["alerts_created"] == 1, posted.get_json()
    alerts = _get(world, clinic, "viewer", "/api/alerts").get_json()
    hit = next(a for a in alerts if a["rule"] == "HC-END-004")
    assert hit["cert_in_reportable"] is True and hit["cert_in_reported_at"] is None
    detected = datetime.fromisoformat(hit["detected_at"])
    assert datetime.fromisoformat(hit["cert_in_report_due_at"]) == detected + SIX_HOURS
    assert abs((datetime.now(timezone.utc) - detected).total_seconds()) < 60
    detail = _get(world, clinic, "l1", f"/api/alerts/{hit['id']}").get_json()
    assert detail["cert_in_report_due_at"] == hit["cert_in_report_due_at"]


def test_noisy_alerts_do_not_start_a_cert_in_clock(world, clinic):
    now = datetime.now(timezone.utc)
    events = [{"ts": (now + timedelta(seconds=i)).strftime("%Y-%m-%dT%H:%M:%S"), "tenant": clinic.id, "source": "auth",
               "type": "auth_fail", "user": "u", "ip": "100.100.1.9"} for i in range(5)]
    assert world.client.post("/api/events", json=events, headers={"Authorization": f"Bearer {clinic.key}"}).status_code == 200
    burst = next(a for a in _get(world, clinic, "viewer", "/api/alerts").get_json() if a["rule"] == "FAILED_LOGIN_BURST")
    assert burst["cert_in_reportable"] is False
    assert burst["cert_in_report_due_at"] is not None  # every new alert has a detection time and a deadline value


def test_detected_at_cannot_be_changed(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    with psycopg.connect(world.owner_url) as owner:
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):  # SQLSTATE 55000
            owner.execute("UPDATE alerts SET detected_at = now() WHERE id=%s", (alert_id,))


# ---- the SLA listing ---------------------------------------------------------------------------------------

def test_sla_lists_overdue_and_due_soon_for_every_hospital_role(world):
    tid = "certin-sla-" + uuid.uuid4().hex[:6]
    vendor = Api(world, "platform", "vendor_admin")
    assert vendor.post("/api/tenants", json={"id": tid, "name": "SLA list"}).status_code == 201
    with psycopg.connect(world.owner_url) as owner:
        for role, username in ROLES.items():
            manage.create_user(owner, tid, username, role, PASSWORD, f"{username}@{tid}.example.test")
        owner.commit()
    heads = {}
    for role, username in ROLES.items():
        r = world.client.post("/api/login", json={"tenant": tid, "username": username, "password": PASSWORD})
        heads[role] = {"Authorization": f"Bearer {r.get_json()['token']}"}

    worst = _alert(world, tid, hours_ago=9)             # 3 hours past the deadline
    overdue = _alert(world, tid, hours_ago=6.5)         # 30 minutes past
    soon = _alert(world, tid, hours_ago=5.5)            # 30 minutes left
    _alert(world, tid, hours_ago=1)                     # on track: 5 hours left
    _alert(world, tid, hours_ago=8, reportable=False)   # never reportable: never listed
    done = _alert(world, tid, hours_ago=7)              # overdue, but reported late below
    assert world.client.post(f"/api/alerts/{done}/cert-in-report", json={"reference_id": "CERTIN-LATE-1"},
                             headers=heads["l2"]).status_code == 200
    on_time = _alert(world, tid, hours_ago=2)
    assert world.client.post(f"/api/alerts/{on_time}/cert-in-report", json={"reference_id": "CERTIN-OK-1"},
                             headers=heads["hospital_admin"]).status_code == 200

    for role in ROLES:
        r = world.client.get("/api/cert-in/sla", headers=heads[role])
        assert r.status_code == 200, (role, r.get_json())
        body = r.get_json()
        assert [a["alert_id"] for a in body["overdue"]] == [worst, overdue], role   # most overdue first
        assert [a["alert_id"] for a in body["due_soon"]] == [soon], role
        assert body["counts"] == {"overdue": 2, "due_soon": 1, "on_track": 1, "reported_on_time": 1,
                                  "reported_late": 1}, role
        assert body["report_deadline_hours"] == 6 and body["due_soon_window_minutes"] == 120
    body = world.client.get("/api/cert-in/sla", headers=heads["viewer"]).get_json()
    assert all(a["minutes_remaining"] < 0 for a in body["overdue"])
    assert body["overdue"][0]["minutes_remaining"] <= -179 and body["overdue"][1]["minutes_remaining"] <= -29
    assert 28 <= body["due_soon"][0]["minutes_remaining"] <= 30
    assert {"alert_id", "rule", "severity", "threat_category", "owner", "status", "detected_at",
            "cert_in_report_due_at", "minutes_remaining"} == set(body["due_soon"][0])  # no free text from the alert

    narrow = world.client.get("/api/cert-in/sla?due_soon_minutes=10", headers=heads["viewer"]).get_json()
    assert narrow["due_soon"] == [] and narrow["counts"]["on_track"] == 2 and narrow["due_soon_window_minutes"] == 10
    for bad in ("0", "361", "abc", "-5", "1.5"):
        assert world.client.get(f"/api/cert-in/sla?due_soon_minutes={bad}", headers=heads["viewer"]).status_code == 400, bad


def test_sla_is_scoped_to_the_callers_hospital_and_to_hospital_roles(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=7)
    listed = _get(world, clinic, "viewer", "/api/cert-in/sla").get_json()
    assert alert_id in [a["alert_id"] for a in listed["overdue"]]
    # City's own admin never sees another hospital's incidents.
    for tenant in (CITY, ORTHO):
        other = Api(world, tenant, "hospital_admin").get("/api/cert-in/sla").get_json()
        assert alert_id not in [a["alert_id"] for a in other["overdue"] + other["due_soon"]]
    assert world.client.get(f"/api/cert-in/sla?tenant_id={CITY}", headers=clinic.heads["viewer"]).status_code == 403
    assert Api(world, "platform", "vendor_admin").get("/api/cert-in/sla").status_code == 403
    assert world.client.get("/api/cert-in/sla", headers={"Authorization": f"Bearer {clinic.key}"}).status_code == 403
    assert world.client.get("/api/cert-in/sla").status_code == 401


# ---- recording a report ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("role", ["l1", "viewer"])
def test_l1_and_viewer_cannot_record_a_report(world, clinic, role):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    r = _post(world, clinic, role, f"/api/alerts/{alert_id}/cert-in-report", {"reference_id": "CERTIN-DENIED-1"})
    assert r.status_code == 403
    assert _row(world, alert_id)[3:] == (None, None)
    assert not _audit(world, alert_id)


@pytest.mark.parametrize("role", ["hospital_admin", "l2"])
def test_admin_and_l2_record_a_report_and_the_audit_row_is_written_with_it(world, clinic, role):
    alert_id = _alert(world, clinic.id, hours_ago=2)
    r = _post(world, clinic, role, f"/api/alerts/{alert_id}/cert-in-report", {"reference_id": "CERTIN-2026/0042"})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body["within_sla"] is True and body["cert_in_reference_id"] == "CERTIN-2026/0042"
    reportable, detected, due, reported, ref = _row(world, alert_id)
    assert ref == "CERTIN-2026/0042" and detected <= reported <= due
    assert datetime.fromisoformat(body["cert_in_reported_at"]) == reported
    assert datetime.fromisoformat(body["cert_in_report_due_at"]) == detected + SIX_HOURS

    audit = _audit(world, alert_id)
    assert len(audit) == 1
    actor_role, context, outcome, resource_type, classification, metadata = audit[0]
    assert (actor_role, context, outcome, resource_type) == (role, "session", "allow", "alert")
    assert metadata == {"cert_in_reference_id": "CERTIN-2026/0042", "cert_in_reported_at": reported.astimezone(
        timezone.utc).isoformat(), "cert_in_within_sla": True}
    # The same facts show on the alert views.
    shown = _get(world, clinic, "viewer", f"/api/alerts/{alert_id}").get_json()
    assert shown["cert_in_reference_id"] == "CERTIN-2026/0042" and shown["cert_in_reported_at"] is not None


def test_a_late_report_is_recorded_as_a_breach(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=7)
    r = _post(world, clinic, "l2", f"/api/alerts/{alert_id}/cert-in-report", {"reference_id": "CERTIN-LATE-2"})
    assert r.status_code == 200 and r.get_json()["within_sla"] is False
    assert _audit(world, alert_id)[0][5]["cert_in_within_sla"] is False
    listed = _get(world, clinic, "l2", "/api/cert-in/sla").get_json()
    assert alert_id not in [a["alert_id"] for a in listed["overdue"]]   # reported, so no longer outstanding
    assert listed["counts"]["reported_late"] >= 1


def test_submitted_at_is_when_the_report_reached_cert_in(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=3)
    detected = _row(world, alert_id)[1]
    path = f"/api/alerts/{alert_id}/cert-in-report"
    good_ref = {"reference_id": "CERTIN-SUB-1"}
    now = datetime.now(timezone.utc)
    for bad in ("2026-11-28T10:00:00",                                   # no UTC offset
                "not a time", 12345,
                (now + timedelta(hours=1)).isoformat(),                  # future
                (detected - timedelta(minutes=1)).isoformat()):          # before the alert existed
        r = _post(world, clinic, "l2", path, {**good_ref, "submitted_at": bad})
        assert r.status_code == 400, (bad, r.get_json())
    assert _row(world, alert_id)[3:] == (None, None) and not _audit(world, alert_id)

    submitted = detected + timedelta(minutes=45)
    ist = submitted.astimezone(timezone(timedelta(hours=5, minutes=30)))   # any offset is accepted and normalised
    r = _post(world, clinic, "l2", path, {**good_ref, "submitted_at": ist.isoformat()})
    assert r.status_code == 200 and r.get_json()["within_sla"] is True
    assert _row(world, alert_id)[3] == submitted


@pytest.mark.parametrize("reference", [None, "", "ab", "x" * 65, "has space", "semi;colon", "<script>", 42, ["a"]])
def test_a_bad_reference_is_refused_and_changes_nothing(world, clinic, reference):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    body = {} if reference is None else {"reference_id": reference}
    assert _post(world, clinic, "hospital_admin", f"/api/alerts/{alert_id}/cert-in-report", body).status_code == 400
    assert _row(world, alert_id)[3:] == (None, None) and not _audit(world, alert_id)


def test_missing_body_and_unknown_and_foreign_and_non_reportable_alerts(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    raw = world.client.post(f"/api/alerts/{alert_id}/cert-in-report", data="nope", headers=clinic.heads["l2"])
    assert raw.status_code == 400
    # Not reportable: nothing to report, and the alert stays untouched.
    quiet = _alert(world, clinic.id, hours_ago=1, reportable=False)
    r = _post(world, clinic, "l2", f"/api/alerts/{quiet}/cert-in-report", {"reference_id": "CERTIN-QUIET-1"})
    assert r.status_code == 409 and _row(world, quiet)[3:] == (None, None) and not _audit(world, quiet)
    # Unknown alert.
    missing = _owner(world, "SELECT COALESCE(MAX(id), 0) + 100000 FROM alerts")[0][0]
    assert _post(world, clinic, "l2", f"/api/alerts/{missing}/cert-in-report",
                 {"reference_id": "CERTIN-NONE-1"}).status_code == 404
    # Another hospital's alert looks the same as a missing one, and the attempt is audited as a denial.
    foreign = _alert(world, CITY, hours_ago=1)
    r = _post(world, clinic, "hospital_admin", f"/api/alerts/{foreign}/cert-in-report", {"reference_id": "CERTIN-X-1"})
    assert r.status_code == 404 and _row(world, foreign)[3:] == (None, None)
    denied = _owner(world, "SELECT tenant_id, outcome FROM audit_events WHERE action='authorization.denied' "
                           "AND resource_id=%s", (str(foreign),))
    assert denied and denied[-1] == (clinic.id, "deny")
    assert not _audit(world, foreign)


def test_a_recorded_report_is_final(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    path = f"/api/alerts/{alert_id}/cert-in-report"
    assert _post(world, clinic, "l2", path, {"reference_id": "CERTIN-FIRST-1"}).status_code == 200
    first = _row(world, alert_id)
    again = _post(world, clinic, "hospital_admin", path, {"reference_id": "CERTIN-SECOND-2"})
    assert again.status_code == 409
    assert _row(world, alert_id) == first and len(_audit(world, alert_id)) == 1
    # The database refuses it too, even for a role that may record reports.
    with _as_runtime(clinic.id, "l2") as conn:
        for sql in ("UPDATE alerts SET cert_in_reference_id = 'CERTIN-HACK-3' WHERE id = %s",
                    "UPDATE alerts SET cert_in_reported_at = now() WHERE id = %s",
                    "UPDATE alerts SET cert_in_reportable = false WHERE id = %s"):
            with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
                conn.execute(sql, (alert_id,))
            conn.rollback()
            conn.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.role', 'l2', false)", (clinic.id,))
    assert _row(world, alert_id) == first


def test_the_database_itself_refuses_l1_and_viewer_changes(world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=1)
    # l1 is allowed to UPDATE alerts by the triage row-security policy (it acknowledges them) ...
    with _as_runtime(clinic.id, "l1") as conn:
        assert conn.execute("UPDATE alerts SET status = 'ack' WHERE id = %s", (alert_id,)).rowcount == 1
        # ... but not to touch the CERT-In fields: the trigger refuses, whatever the application does.
        for sql in ("UPDATE alerts SET cert_in_reported_at = now(), cert_in_reference_id = 'CERTIN-L1-1' WHERE id = %s",
                    "UPDATE alerts SET cert_in_reportable = false WHERE id = %s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(sql, (alert_id,))
            conn.rollback()
            conn.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.role', 'l1', false)", (clinic.id,))
    with _as_runtime(clinic.id, "viewer") as conn:  # a viewer has no UPDATE policy at all: 0 rows
        assert conn.execute("UPDATE alerts SET cert_in_reference_id = 'CERTIN-V-1', cert_in_reported_at = now() "
                            "WHERE id = %s", (alert_id,)).rowcount == 0
    assert _row(world, alert_id)[3:] == (None, None)
    # The owner has no role bound, so it cannot record a report outside the API either.
    with psycopg.connect(world.owner_url) as owner:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            owner.execute("UPDATE alerts SET cert_in_reported_at = now(), cert_in_reference_id = 'CERTIN-OWN-1' "
                          "WHERE id = %s", (alert_id,))


def test_a_new_alert_cannot_arrive_already_reported(world, clinic):
    with psycopg.connect(world.owner_url) as owner:
        with pytest.raises(psycopg.errors.ObjectNotInPrerequisiteState):
            owner.execute(
                "INSERT INTO alerts(created, tenant, rule, severity, summary, owner, step, cert_in_reportable, "
                "cert_in_reported_at, cert_in_reference_id) VALUES ('2026-11-28T00:00:00', %s, 'T', 'high', 'x', 'a', "
                "'s', true, now(), 'CERTIN-PRE-1')", (clinic.id,))


def test_constraints_reject_a_report_on_a_non_reportable_alert_and_half_a_report(world, clinic):
    quiet = _alert(world, clinic.id, hours_ago=1, reportable=False)
    with _as_runtime(clinic.id, "l2") as conn:
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("UPDATE alerts SET cert_in_reported_at = now(), cert_in_reference_id = 'CERTIN-NR-1' "
                         "WHERE id = %s", (quiet,))
        conn.rollback()
        conn.execute("SELECT set_config('app.tenant_id', %s, false), set_config('app.role', 'l2', false)", (clinic.id,))
        loud = _alert(world, clinic.id, hours_ago=1)
        with pytest.raises(psycopg.errors.CheckViolation):  # a timestamp without a reference
            conn.execute("UPDATE alerts SET cert_in_reported_at = now() WHERE id = %s", (loud,))


def test_audit_failure_rolls_back_the_report(monkeypatch, world, clinic):
    alert_id = _alert(world, clinic.id, hours_ago=1)

    def failing_audit(db_session, **kwargs):
        db_session.execute(
            "INSERT INTO audit_events(tenant_id, actor_id, actor_role, auth_context, action, resource_type, "
            "resource_classification, outcome, request_id) "
            "VALUES (%s, %s, %s, %s, 'alert.cert_in.reported', 'alert', 'telemetry', 'invalid-outcome', 'forced-failure')",
            (kwargs["tenant_id"], kwargs["actor_id"], kwargs["actor_role"], kwargs["auth_context"]))
    monkeypatch.setattr(soc, "record_audit_event", failing_audit)
    try:
        r = _post(world, clinic, "l2", f"/api/alerts/{alert_id}/cert-in-report", {"reference_id": "CERTIN-ATOMIC-1"})
    except psycopg.Error:
        pass
    else:
        assert r.status_code >= 500
    assert _row(world, alert_id)[3:] == (None, None)   # the alert was not marked reported ...
    assert not _audit(world, alert_id)                 # ... and no audit row slipped through either


def test_the_audit_allowlist_keeps_only_cert_in_facts_it_recognises():
    safe = soc.redact_audit_metadata({
        "cert_in_reference_id": "CERTIN-1/2", "cert_in_reported_at": "2026-11-28T10:00:00+00:00",
        "cert_in_within_sla": True, "patient": "Jane Doe", "note": "free text"})
    assert safe == {"cert_in_reference_id": "CERTIN-1/2", "cert_in_reported_at": "2026-11-28T10:00:00+00:00",
                    "cert_in_within_sla": True}
    assert soc.redact_audit_metadata({"cert_in_reference_id": "has space", "cert_in_reported_at": "yesterday",
                                      "cert_in_within_sla": "yes"}) == {}
