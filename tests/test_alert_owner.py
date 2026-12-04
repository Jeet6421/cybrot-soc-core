"""PR J: new alerts, and the alert raised when break-glass access is approved, belong to a real active analyst of
the hospital. Owners rotate round-robin over the hospital's active analysts in user-id order, and both the owner name
and the owner's user id are stored. A hospital with no active analyst yet gets owner 'unassigned' with no user id."""
import uuid

import psycopg

import app as soc
import manage
from support import Api, CITY, approve_break_glass, request_break_glass, revoke_break_glass


def _event(user, host):
    return {"ts": "2026-11-20T11:00:00", "tenant": CITY, "source": "t", "type": "process_start", "user": user,
            "host": host, "detail": "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"}


def _alert_owners(world, tenant):
    """(id, owner, owner_user_id) for every alert of one hospital, oldest first."""
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute("SELECT id, owner, owner_user_id FROM alerts WHERE tenant=%s ORDER BY id",
                             (tenant,)).fetchall()


def _analyst_ids(world, tenant):
    """Username -> user id for the hospital's active analysts, as the database function reports them."""
    with psycopg.connect(world.owner_url) as owner:
        rows = owner.execute("SELECT user_id, username FROM hospital_analysts(%s) ORDER BY user_id",
                             (tenant,)).fetchall()
    return {username: user_id for user_id, username in rows}


def test_a_new_alert_is_owned_by_an_active_analyst_and_carries_their_user_id(world):
    c = Api(world)
    c.post("/api/reset")
    assert c.post("/api/events", json=[_event("u-owner", "ws-owner")]).status_code < 300
    rows = _alert_owners(world, CITY)
    assert rows, "the event should raise an alert"
    _, owner, owner_user_id = rows[0]
    analysts = _analyst_ids(world, CITY)
    assert owner in analysts, f"{owner} is not an active analyst of this hospital"
    assert owner_user_id == analysts[owner]


def test_alerts_rotate_round_robin_over_the_hospitals_analysts(world):
    c = Api(world)
    c.post("/api/reset")
    events = [_event(f"u-rr-{i}", f"ws-rr-{i}") for i in range(4)]
    assert c.post("/api/events", json=events).status_code < 300
    rows = _alert_owners(world, CITY)
    analysts = _analyst_ids(world, CITY)
    order = sorted(analysts, key=analysts.get)  # user-id order, the same order the assignment uses
    assert len(rows) >= 4, "each of the four events should raise at least one alert"
    for index, (_, owner, owner_user_id) in enumerate(rows):
        assert owner == order[index % len(order)], f"alert {index} went to {owner}"
        assert owner_user_id == analysts[owner]


def test_a_hospital_without_analysts_gets_an_unassigned_alert(world):
    tenant = f"new-{uuid.uuid4().hex[:8]}"
    with psycopg.connect(world.owner_url) as owner:
        manage.create_tenant(owner, tenant, "Hospital without analysts yet")
        manage.create_log_source(owner, tenant, "ehr-feed", "wazuh")
        key = manage.create_ingest_key(owner, tenant, "ehr-feed", "first key")
        owner.commit()
    r = world.client.post("/api/events", json=[{**_event("u-new", "ws-new"), "tenant": tenant}],
                          headers={"Authorization": f"Bearer {key}"})
    assert r.status_code < 300, r.get_json()
    rows = _alert_owners(world, tenant)
    assert rows, "the event should raise an alert even with no analyst yet"
    assert [(owner, owner_user_id) for _, owner, owner_user_id in rows] == [("unassigned", None)] * len(rows)


def test_break_glass_activation_alert_is_owned_by_an_active_analyst(world):
    requested = request_break_glass(world, CITY)
    assert requested.status_code == 201, requested.get_json()
    grant_id = requested.get_json()["grant_id"]
    try:
        approved = approve_break_glass(world, CITY, grant_id)
        assert approved.status_code == 200, approved.get_json()
        alert_id = approved.get_json()["alert_id"]
        row = next(r for r in _alert_owners(world, CITY) if r[0] == alert_id)
        _, owner, owner_user_id = row
        analysts = _analyst_ids(world, CITY)
        assert owner in analysts and owner_user_id == analysts[owner]
    finally:
        revoke_break_glass(world, CITY)


def test_audit_metadata_keeps_only_analyst_usernames_in_username_form():
    assert soc.redact_audit_metadata({"owner_from": "analyst-l1", "owner_to": "unassigned"}) == {
        "owner_from": "analyst-l1", "owner_to": "unassigned"}
    assert soc.redact_audit_metadata({"owner_to": "jane.doe@example.com"}) == {}
    assert soc.redact_audit_metadata({"owner_from": "Jane Doe"}) == {}
