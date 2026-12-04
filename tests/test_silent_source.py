"""PR I: a log source that has reported before and then goes quiet raises one SILENT_LOG_SOURCE alert.

The worker check reads every hospital's sources through silent_log_sources() and writes each alert under that hospital's
own ingest identity. A source that never reported is not checked, nor is a disabled one, nor a kind opted out (change_
management). A source's own silence_after_minutes replaces the kind's default, and 0 opts it out."""
import uuid

import psycopg
import pytest

import hospital
import worker
from support import Api, CITY, ORTHO

RULE = "SILENT_LOG_SOURCE"
SOURCE_NAME = r"^(ehr_his_audit|edr|wazuh|change_management)-[0-9a-f]{8}$"


def owner_rows(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(sql, params).fetchall()


def owner_exec(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        owner.execute(sql, params)


@pytest.fixture(autouse=True)
def _tidy(world):
    yield
    # Close the alerts these tests raised and stop the check from seeing their sources, so other tests see nothing new.
    owner_exec(world, "UPDATE alerts SET status='closed' WHERE rule=%s AND status <> 'closed'", (RULE,))
    owner_exec(world, "UPDATE log_sources SET skew_checked_at = NULL WHERE name ~ %s", (SOURCE_NAME,))


def new_source(world, kind, tenant=CITY, silence=None):
    name = f"{kind}-{uuid.uuid4().hex[:8]}"
    body = {"name": name, "kind": kind}
    if silence is not None:
        body["silence_after_minutes"] = silence
    assert Api(world, tenant, "hospital_admin").post("/api/log-sources", json=body).status_code == 201
    return owner_rows(world, "SELECT id FROM log_sources WHERE tenant=%s AND name=%s", (tenant, name))[0][0]


def reported_minutes_ago(world, sid, minutes):
    owner_exec(world, "UPDATE log_sources SET skew_checked_at = now() - make_interval(mins => %s) WHERE id=%s",
               (minutes, sid))


def alerts_for(world, sid):
    return owner_rows(world, "SELECT tenant, severity, status, cert_in_reportable FROM alerts "
                             "WHERE rule=%s AND log_source_id=%s ORDER BY id", (RULE, sid))


def test_a_quiet_ehr_source_raises_one_high_alert(world):
    sid = new_source(world, "ehr_his_audit")
    reported_minutes_ago(world, sid, 45)
    raised = worker.check_silent_sources()
    rows = alerts_for(world, sid)
    assert len(raised) == 1 and len(rows) == 1
    assert rows[0] == (CITY, "high", "new", False)  # a silent source is not a CERT-In reportable incident


def test_each_alert_is_written_to_its_own_hospital(world):
    sid = new_source(world, "edr", tenant=ORTHO)
    reported_minutes_ago(world, sid, 45)
    worker.check_silent_sources()
    assert [row[0] for row in alerts_for(world, sid)] == [ORTHO]


def test_an_open_alert_is_not_repeated(world):
    sid = new_source(world, "edr")
    reported_minutes_ago(world, sid, 40)
    worker.check_silent_sources()
    worker.check_silent_sources()
    assert len(alerts_for(world, sid)) == 1


def test_a_closed_alert_is_raised_again_while_the_source_stays_quiet(world):
    sid = new_source(world, "ehr_his_audit")
    reported_minutes_ago(world, sid, 40)
    worker.check_silent_sources()
    owner_exec(world, "UPDATE alerts SET status='closed' WHERE rule=%s AND log_source_id=%s", (RULE, sid))
    worker.check_silent_sources()
    assert len(alerts_for(world, sid)) == 2


def test_a_source_that_is_reporting_is_not_flagged(world):
    sid = new_source(world, "ehr_his_audit")
    reported_minutes_ago(world, sid, 5)
    worker.check_silent_sources()
    assert alerts_for(world, sid) == []


def test_network_sources_get_two_hours_of_quiet(world):
    quiet = new_source(world, "wazuh")
    reported_minutes_ago(world, quiet, 90)
    gone = new_source(world, "wazuh")
    reported_minutes_ago(world, gone, 150)
    worker.check_silent_sources()
    assert alerts_for(world, quiet) == []
    assert [row[1] for row in alerts_for(world, gone)] == ["medium"]


def test_change_management_is_not_checked(world):
    sid = new_source(world, "change_management")
    reported_minutes_ago(world, sid, 10 * 24 * 60)
    worker.check_silent_sources()
    assert alerts_for(world, sid) == []


def test_a_source_that_never_reported_is_not_flagged(world):
    sid = new_source(world, "edr")
    worker.check_silent_sources()
    assert alerts_for(world, sid) == []


def test_a_disabled_source_is_not_flagged(world):
    sid = new_source(world, "edr")
    reported_minutes_ago(world, sid, 45)
    assert Api(world, CITY, "hospital_admin").post(f"/api/log-sources/{sid}/disable").status_code == 200
    worker.check_silent_sources()
    assert alerts_for(world, sid) == []


def test_the_source_override_replaces_the_kind_default(world):
    opted_out = new_source(world, "wazuh", silence=0)
    reported_minutes_ago(world, opted_out, 600)
    tighter = new_source(world, "wazuh", silence=30)
    reported_minutes_ago(world, tighter, 45)
    worker.check_silent_sources()
    assert alerts_for(world, opted_out) == []
    assert len(alerts_for(world, tighter)) == 1


def test_the_database_refuses_an_out_of_range_threshold(world):
    sid = new_source(world, "edr")
    with pytest.raises(psycopg.errors.CheckViolation):
        owner_exec(world, "UPDATE log_sources SET silence_after_minutes=3 WHERE id=%s", (sid,))


def test_the_api_checks_the_threshold_it_is_given(world):
    admin = Api(world, CITY, "hospital_admin")
    for bad in (3, 10081, "soon", True):
        body = {"name": f"bad-{uuid.uuid4().hex[:6]}", "kind": "edr", "silence_after_minutes": bad}
        assert admin.post("/api/log-sources", json=body).status_code == 400, bad
    good = {"name": f"ok-{uuid.uuid4().hex[:6]}", "kind": "edr", "silence_after_minutes": 60}
    assert admin.post("/api/log-sources", json=good).status_code == 201


def test_the_defaults_by_kind():
    assert hospital.silence_after_minutes("ehr_his_audit") == 30
    assert hospital.silence_after_minutes("edr") == 30
    for kind in ("wazuh", "suricata_ids", "firewall_syslog"):
        assert hospital.silence_after_minutes(kind) == 120
    assert hospital.silence_after_minutes("change_management") is None
    assert hospital.silence_after_minutes("wazuh", override=0) is None
    assert hospital.silence_after_minutes("change_management", override=45) == 45
    assert hospital.silence_severity("edr") == "high"
    assert hospital.silence_severity("wazuh") == "medium"
