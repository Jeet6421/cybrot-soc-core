"""PR 19 read APIs: GET /api/audit-events (hospital_admin only) and GET /api/response-jobs (hospital roles).

Every request goes through the real API and real sessions (support.Api). Isolation is also enforced by row-level
security as soc_app, so a cross-hospital read is checked at the database as well as the route.
"""
import json

import psycopg

import test_response_jobs as job_tests  # reuses the approved-job seed; importing it does not collect its tests
from support import Api, CITY, ORTHO

JOB_KEYS = {"job_id", "alert_id", "action_type", "risk_tier", "playbook_id", "status", "attempts", "max_attempts",
            "requested_by", "approved_by", "approved_at", "created_at", "updated_at", "result", "errors"}
HIDDEN = {"source_ip", "device_id", "request_id", "target_host", "idempotency_key", "target_asset_id"}


def owner_exec(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        owner.execute(sql, params)


def list_jobs(world, tenant, role, query=""):
    response = Api(world, tenant, role).get("/api/response-jobs" + query)
    assert response.status_code == 200, response.get_json()
    return response.get_json()["jobs"]


# ---- GET /api/audit-events ---------------------------------------------------------------------------------------

def test_audit_events_is_hospital_admin_only(world):
    assert world.client.get("/api/audit-events").status_code == 401
    for role in ("l1", "l2", "viewer"):
        assert Api(world, CITY, role).get("/api/audit-events").status_code == 403, role
    assert Api(world, "platform", "vendor_admin").get("/api/audit-events").status_code == 403
    assert Api(world, CITY, "hospital_admin").get("/api/audit-events").status_code == 200


def test_audit_events_never_return_addresses_or_request_identifiers(world):
    Api(world, CITY, "l1").get("/api/audit-events")  # a refused request is audited in the hospital's trail
    events = Api(world, CITY, "hospital_admin").get("/api/audit-events").get_json()["events"]
    assert events, "the trail should hold the refusal just recorded"
    for event in events:
        assert not HIDDEN & set(event)
        assert not HIDDEN & set(event["metadata"])


def test_audit_events_filters_paging_and_validation(world):
    admin = Api(world, CITY, "hospital_admin")
    Api(world, CITY, "l1").get("/api/audit-events")  # one denial to filter on
    admin.get("/api/audit-events?limit=1")
    admin.get("/api/audit-events?limit=1")

    denied = admin.get("/api/audit-events?outcome=deny").get_json()["events"]
    assert denied and all(event["outcome"] == "deny" for event in denied)
    assert any(event["action"] == "authorization.denied" for event in denied)

    listed = admin.get("/api/audit-events?action=audit_events.list&limit=2").get_json()
    assert len(listed["events"]) == 2
    assert all(event["action"] == "audit_events.list" for event in listed["events"])
    assert listed["next_before_id"] == listed["events"][-1]["audit_id"]

    older = admin.get("/api/audit-events?action=audit_events.list&limit=2"
                      f"&before_id={listed['next_before_id']}").get_json()["events"]
    assert older and all(event["audit_id"] < listed["next_before_id"] for event in older)

    assert admin.get("/api/audit-events?outcome=maybe").status_code == 400
    assert admin.get("/api/audit-events?limit=0").status_code == 400
    assert admin.get("/api/audit-events?limit=201").status_code == 400
    assert admin.get("/api/audit-events?before_id=abc").status_code == 400


def test_audit_events_are_isolated_between_hospitals(world):
    Api(world, ORTHO, "hospital_admin").get("/api/audit-events")  # leaves a row in ortho's trail
    ortho_ids = {e["audit_id"] for e in
                 Api(world, ORTHO, "hospital_admin").get("/api/audit-events?limit=200").get_json()["events"]}
    city_ids = {e["audit_id"] for e in
                Api(world, CITY, "hospital_admin").get("/api/audit-events?limit=200").get_json()["events"]}
    assert ortho_ids and city_ids
    assert not (ortho_ids & city_ids)
    assert Api(world, CITY, "hospital_admin").get("/api/audit-events?tenant_id=ortho-clinic").status_code == 403


# ---- GET /api/response-jobs --------------------------------------------------------------------------------------

def test_response_jobs_are_readable_by_hospital_roles_and_not_by_vendor(world):
    _, job_id = job_tests.approved_job(world)
    for role in ("hospital_admin", "l1", "l2", "viewer"):
        jobs = list_jobs(world, CITY, role)
        assert job_id in {job["job_id"] for job in jobs}, role
    assert Api(world, "platform", "vendor_admin").get("/api/response-jobs").status_code == 403
    assert job_id not in {job["job_id"] for job in list_jobs(world, ORTHO, "viewer")}


def test_response_job_shape_hides_credentials_and_targets(world):
    _, job_id = job_tests.approved_job(world)
    job = next(j for j in list_jobs(world, CITY, "viewer") if j["job_id"] == job_id)
    assert set(job) == JOB_KEYS
    assert not HIDDEN & set(job)


def test_response_job_filters_and_validation(world):
    _, job_id = job_tests.approved_job(world)
    job = next(j for j in list_jobs(world, CITY, "viewer") if j["job_id"] == job_id)

    by_alert = {j["job_id"] for j in list_jobs(world, CITY, "viewer", f"?alert_id={job['alert_id']}")}
    assert job_id in by_alert

    by_status = {j["job_id"] for j in list_jobs(world, CITY, "viewer", f"?status={job['status']}")}
    assert job_id in by_status
    other = "dead" if job["status"] != "dead" else "queued"
    assert job_id not in {j["job_id"] for j in list_jobs(world, CITY, "viewer", f"?status={other}")}

    client = Api(world, CITY, "viewer")
    assert client.get("/api/response-jobs?status=bogus").status_code == 400
    assert client.get("/api/response-jobs?alert_id=abc").status_code == 400
    assert client.get("/api/response-jobs?limit=500").status_code == 400


def test_response_job_errors_are_redacted_and_result_is_a_whitelist(world):
    _, job_id = job_tests.approved_job(world)
    error = "playbook exit 2: password=hunter2 contact ops@example.com"
    result = {"exit_code": 2, "playbook_id": "isolate", "recap": {"ok": 1, "failed": 1, "secret": "x"},
              "raw_output": "PLAY [all] ... token=abc123"}
    owner_exec(world, "UPDATE response_jobs SET errors = %s::jsonb, result = %s::jsonb WHERE job_id = %s",
               (json.dumps([error]), json.dumps(result), job_id))

    job = next(j for j in list_jobs(world, CITY, "viewer") if j["job_id"] == job_id)
    assert len(job["errors"]) == 1
    text = job["errors"][0]
    assert "hunter2" not in text and "[REDACTED]" in text
    assert "ops@example.com" not in text and "[EMAIL]" in text
    assert job["result"] == {"exit_code": 2, "playbook_id": "isolate", "recap": {"ok": 1, "failed": 1}}
    assert "abc123" not in json.dumps(job)
