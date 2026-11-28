"""Read APIs for the audit trail and the response queue (PR 19).

GET /api/audit-events   hospital_admin only. The hospital's own audit trail, newest first. Row-level security
                        (audit_events_read) limits it to the caller's hospital, and the policy itself requires the
                        hospital_admin role. Filters: action, outcome, before_id, limit.
GET /api/response-jobs  hospital_admin, l1, l2, viewer. The response queue for the caller's hospital. Filters: alert_id,
                        status, before_id, limit.

Neither endpoint returns source addresses, device identifiers, request identifiers, target hosts, idempotency keys,
or raw playbook output. Job results are a whitelist (playbook identity and PLAY RECAP counts only), and job error text
goes through the same redaction as the rest of the service. Hospital data never reaches a vendor through these routes.
"""
from flask import Blueprint, jsonify, request

bp = Blueprint("ops_reads", __name__)

DEFAULT_LIMIT, MAX_LIMIT = 50, 200
AUDIT_OUTCOMES = ("allow", "deny", "error")
JOB_STATUSES = ("pending_approval", "rejected", "queued", "running", "succeeded", "dead")
AUDIT_COLUMNS = ("audit_id, occurred_at, actor_id, actor_role, auth_context, break_glass_grant_id, action, "
                 "resource_type, resource_id, resource_classification, outcome, metadata")
JOB_COLUMNS = ("job_id, alert_id, action_type, risk_tier, playbook_id, status, attempts, max_attempts, "
               "requested_by, approved_by, approved_at, created_at, updated_at, result, errors")
RESULT_KEYS = ("exit_code", "playbook_id", "playbook_version", "playbook_digest")
RECAP_KEYS = ("ok", "changed", "unreachable", "failed")
ERROR_CHARS = 300


def _soc():
    # app.py registers this blueprint after its helpers are defined, so importing it here at request time is safe.
    import app
    return app


def _limit():
    raw = request.args.get("limit", "")
    if raw == "":
        return DEFAULT_LIMIT
    if not raw.isdigit() or not 1 <= int(raw) <= MAX_LIMIT:
        raise _soc().Refuse(400, f"limit must be an integer from 1 to {MAX_LIMIT}")
    return int(raw)


def _before_id():
    raw = request.args.get("before_id", "")
    if raw == "":
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise _soc().Refuse(400, "before_id must be a positive integer")
    return int(raw)


def _optional_int(name):
    raw = request.args.get(name, "")
    if raw == "":
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise _soc().Refuse(400, f"{name} must be a positive integer")
    return int(raw)


def _job_result(raw):
    """Only the playbook identity and the PLAY RECAP counts. Anything else the worker stored is dropped."""
    if not isinstance(raw, dict):
        return {}
    out = {key: raw[key] for key in RESULT_KEYS if key in raw}
    recap = raw.get("recap")
    if isinstance(recap, dict):
        out["recap"] = {key: value for key, value in recap.items()
                        if key in RECAP_KEYS and isinstance(value, int) and not isinstance(value, bool)}
    return out


def _job_errors(raw):
    """The worker stores one short text per failure. Strings are redacted and trimmed; anything else is dropped."""
    if not isinstance(raw, list):
        return []
    return [_soc()._redact_text(item)[:ERROR_CHARS] for item in raw if isinstance(item, str)]


@bp.get("/api/audit-events")
def list_audit_events():
    soc = _soc()
    tenant = soc.hospital_scope("hospital_admin")
    limit = _limit()
    before_id = _before_id()
    action = request.args.get("action", "").strip() or None
    outcome = request.args.get("outcome", "").strip() or None
    if action is not None and len(action) > 80:
        raise soc.Refuse(400, "action must be at most 80 characters")
    if outcome is not None and outcome not in AUDIT_OUTCOMES:
        raise soc.Refuse(400, "outcome must be allow, deny or error")
    where, params = ["tenant_id = %s"], [tenant]
    if before_id is not None:
        where.append("audit_id < %s")
        params.append(before_id)
    if action is not None:
        where.append("action = %s")
        params.append(action)
    if outcome is not None:
        where.append("outcome = %s")
        params.append(outcome)
    c = soc.db()
    rows = c.execute(
        f"SELECT {AUDIT_COLUMNS} FROM audit_events WHERE {' AND '.join(where)} "
        "ORDER BY audit_id DESC LIMIT %s", (*params, limit)).fetchall()
    soc._record_current_audit(
        c, action="audit_events.list", resource_type="audit_events", resource_id=None,
        resource_classification="security_event", metadata={"record_count": len(rows)})
    soc.commit()
    events = [{
        "audit_id": row["audit_id"], "occurred_at": row["occurred_at"], "actor_id": row["actor_id"],
        "actor_role": row["actor_role"], "auth_context": row["auth_context"],
        "break_glass_grant_id": str(row["break_glass_grant_id"]) if row["break_glass_grant_id"] else None,
        "action": row["action"], "resource_type": row["resource_type"], "resource_id": row["resource_id"],
        "resource_classification": row["resource_classification"], "outcome": row["outcome"],
        # Written redacted, and redacted again here: only the known, non-sensitive keys leave the service.
        "metadata": soc.redact_audit_metadata(row["metadata"]),
    } for row in rows]
    return jsonify(events=events, next_before_id=events[-1]["audit_id"] if len(events) == limit else None)


@bp.get("/api/response-jobs")
def list_response_jobs():
    soc = _soc()
    tenant = soc.hospital_scope("hospital_admin", "l1", "l2", "viewer")
    limit = _limit()
    before_id = _before_id()
    alert_id = _optional_int("alert_id")
    status = request.args.get("status", "").strip() or None
    if status is not None and status not in JOB_STATUSES:
        raise soc.Refuse(400, "status must be one of: " + ", ".join(JOB_STATUSES))
    where, params = ["tenant_id = %s"], [tenant]
    if before_id is not None:
        where.append("job_id < %s")
        params.append(before_id)
    if alert_id is not None:
        where.append("alert_id = %s")
        params.append(alert_id)
    if status is not None:
        where.append("status = %s")
        params.append(status)
    c = soc.db()
    rows = c.execute(
        f"SELECT {JOB_COLUMNS} FROM response_jobs WHERE {' AND '.join(where)} "
        "ORDER BY job_id DESC LIMIT %s", (*params, limit)).fetchall()
    soc._record_current_audit(
        c, action="response_jobs.list", resource_type="response_jobs", resource_id=alert_id,
        resource_classification="security_event", metadata={"record_count": len(rows)})
    soc.commit()
    jobs = [{
        "job_id": row["job_id"], "alert_id": row["alert_id"], "action_type": row["action_type"],
        "risk_tier": row["risk_tier"], "playbook_id": row["playbook_id"], "status": row["status"],
        "attempts": row["attempts"], "max_attempts": row["max_attempts"],
        "requested_by": row["requested_by"], "approved_by": row["approved_by"],
        "approved_at": row["approved_at"], "created_at": row["created_at"], "updated_at": row["updated_at"],
        "result": _job_result(row["result"]), "errors": _job_errors(row["errors"]),
    } for row in rows]
    return jsonify(jobs=jobs, next_before_id=jobs[-1]["job_id"] if len(jobs) == limit else None)
