"""PR O: the console labels response actions this site has not configured, and closing and handoff notes stay write-only.

An unconfigured action is accepted and then fails when it runs. The console shows that before an analyst submits it.
Notes are written by analysts and never returned to any role through the API."""
import uuid

import psycopg

import playbooks
from support import Api, CITY, failed_logins


def owner_rows(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(sql, params).fetchall()


def test_every_response_action_ships_unconfigured():
    assert playbooks.ALLOWLIST
    assert all(pb.configured is False for pb in playbooks.ALLOWLIST.values())


def test_the_console_can_label_unconfigured_actions(world):
    assert Api(world, CITY, "viewer").get("/api/response-actions").status_code == 200
    rows = Api(world, CITY, "l1").get("/api/response-actions").get_json()
    assert [row["action"] for row in rows] == sorted(playbooks.ALLOWLIST)
    assert all(row["configured"] is False for row in rows)
    assert all(row["tier"] in ("read_only", "disruptive") and row["target"] for row in rows)


def test_closing_and_handoff_notes_are_never_returned(world):
    secret_handoff = f"handoff-{uuid.uuid4().hex}"
    secret_verdict = f"verdict-{uuid.uuid4().hex}"
    Api(world, CITY, "l1").post("/api/events", json=failed_logins(CITY))
    alert = next(a for a in Api(world, CITY, "l1").get("/api/alerts").get_json()
                 if a["rule"] == "FAILED_LOGIN_BURST" and a["status"] != "closed")
    alert_id = alert["id"]
    target = "analyst-l1" if alert["owner"] == "analyst-l2" else "analyst-l2"
    target_id = owner_rows(world, "SELECT id FROM users WHERE tenant=%s AND username=%s", (CITY, target))[0][0]

    handed = Api(world, CITY, "l1").post(f"/api/alerts/{alert_id}/handoff",
                                         json={"to_actor_id": target_id, "note": secret_handoff})
    assert handed.status_code == 200
    verdict = Api(world, CITY, "l2").post(f"/api/alerts/{alert_id}/verdict",
                                          json={"verdict": "false_positive", "note": secret_verdict})
    assert verdict.status_code == 200

    detail = Api(world, CITY, "l1").get(f"/api/alerts/{alert_id}")
    assert secret_handoff not in detail.get_data(as_text=True)
    assert secret_verdict not in detail.get_data(as_text=True)
    assert "resolution" not in detail.get_json()

    handoffs = Api(world, CITY, "l1").get(f"/api/alerts/{alert_id}/handoffs").get_json()
    assert handoffs and all(set(row) == {"at", "from_owner", "to_owner"} for row in handoffs)
    assert secret_handoff not in str(handoffs)
