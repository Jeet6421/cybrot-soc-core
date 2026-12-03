"""A repeat of an alert is suppressed while the first is new or acknowledged, and raises a new alert once the first
is closed with a verdict (PR B). Each test uses its own agent name, so the dedupe key is new and no other test's
alerts can interfere.
"""
import uuid

from support import Api


def _wazuh(agent):
    return {"rule": {"id": "5712", "level": 10, "description": "sshd brute force"},
            "agent": {"name": agent}, "timestamp": "2026-11-18T11:00:00.000+0000"}


def _send(c, agent):
    return c.post("/api/ingest/wazuh", json=_wazuh(agent)).get_json()["alert_id"]


def test_a_repeat_is_suppressed_while_the_first_alert_is_new_or_acknowledged(world):
    c = Api(world)  # the ingest key sends; the hospital admin triages
    agent = f"realert-{uuid.uuid4().hex[:8]}"
    first = _send(c, agent)
    assert first

    assert _send(c, agent) is None  # still new

    assert c.post(f"/api/alerts/{first}/ack").status_code == 200
    assert _send(c, agent) is None  # acknowledged


def test_a_repeat_after_a_verdict_raises_a_new_alert_and_then_suppresses_again(world):
    c = Api(world)
    agent = f"realert-{uuid.uuid4().hex[:8]}"
    first = _send(c, agent)
    assert first

    assert c.post(f"/api/alerts/{first}/verdict",
                  json={"verdict": "false_positive", "note": "reviewed"}).status_code == 200

    again = _send(c, agent)
    assert again and again != first  # the closed alert no longer suppresses the repeat

    assert _send(c, agent) is None  # the new alert is open, so it suppresses again
