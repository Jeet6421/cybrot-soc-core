"""Malformed ingest input is a 400, never a 500, and each refusal is written to the audit log (PR A).

Posts go through the real API with the City ingest key. The audit count is read as the owner, which can see
every audit row.
"""
import psycopg
import pytest

from support import CITY

JSON_HEADER = {"Content-Type": "application/json"}
WAZUH = "/api/ingest/wazuh"
EVENTS = "/api/events"


def _rejects(world):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(
            "SELECT count(*) FROM audit_events WHERE action = 'ingest.reject' AND tenant_id = %s", (CITY,)
        ).fetchone()[0]


def _raw(world, path, data):
    return world.client.post(path, data=data, headers={**world.ingest(CITY), **JSON_HEADER})


def _json(world, path, body):
    return world.client.post(path, json=body, headers=world.ingest(CITY))


@pytest.mark.parametrize("path", [EVENTS, WAZUH])
@pytest.mark.parametrize("data", ["{not json", "", "null"])
def test_a_body_that_is_not_json_is_a_400_and_is_audited(world, path, data):
    before = _rejects(world)

    r = _raw(world, path, data)

    assert r.status_code == 400
    assert _rejects(world) == before + 1


@pytest.mark.parametrize("body", [
    "just a string",
    5,
    [1, "two"],
    [{"ts": "2026-11-20T10:00:00", "type": "logon"}, 7],   # a good event, then a bad one: nothing is stored
    [{"type": "logon"}],                                  # no ts
])
def test_events_with_non_object_or_incomplete_items_are_refused_and_audited(world, body):
    before = _rejects(world)

    r = _json(world, EVENTS, body)

    assert r.status_code == 400
    assert _rejects(world) == before + 1


@pytest.mark.parametrize("body", [
    [],                                                  # a list is not an alert
    "x",
    5,
    {"rule": "high"},                                    # rule must be an object
    {"rule": ["x"]},
    {"rule": {"level": "high"}},                         # level must be a whole number
    {"rule": {"level": None}},
    {"rule": {"level": True}},
    {"rule": {"level": float("inf")}},
    {"agent": "ehr-01"},                                 # agent must be an object
    {"data": "text"},                                    # data must be an object
    {"data": {"win": "x"}},
    {"data": {"win": {"eventdata": ["x"]}}},
    {"timestamp": 1700000000},                           # timestamp must be a string
    {"timestamp": None},
])
def test_wazuh_alerts_with_the_wrong_shape_are_refused_and_audited(world, body):
    before = _rejects(world)

    r = _json(world, WAZUH, body)

    assert r.status_code == 400
    assert _rejects(world) == before + 1


def test_a_well_formed_wazuh_alert_still_lands(world):
    r = _json(world, WAZUH, {"rule": {"id": "5712", "level": "10", "description": "sshd brute force"},
                             "agent": {"name": "ehr-01"}, "timestamp": "2026-11-18T11:00:00.000+0000"})

    assert r.status_code == 200 and r.get_json()["alert_id"]


def test_non_text_event_fields_are_kept_as_text_and_do_not_crash(world):
    r = _json(world, WAZUH, {
        "rule": {"id": "92213", "level": 12, "description": "Sysmon file drop"},
        "agent": {"name": "ehr-02"},
        "timestamp": "2026-11-18T11:05:00.000+0000",
        "data": {"win": {"eventdata": {"targetFilename": 1234}}},
    })

    assert r.status_code == 200 and r.get_json()["alert_id"]
