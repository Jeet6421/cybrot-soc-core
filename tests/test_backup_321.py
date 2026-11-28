"""PR 18: the 3-2-1 / WORM backup verification and the post-restore hardening checks (scripts/recovery_drill.py).

The manifest checks need no database. The hardening checks run against scratch databases that this file damages on
purpose. Nothing here changes soc_app: privilege and role-attribute checks use a temporary probe role.
"""
import copy
import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psycopg
import pytest

import manage
from conftest import app_url_for
from support import APP_PASSWORD

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import recovery_drill  # noqa: E402
import migrate  # noqa: E402

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

GOOD = {
    "format": 1,
    "copies": [
        {"name": "primary", "role": "primary", "medium": "ssd", "location": "db-vm:/var/lib/postgresql",
         "accessible_by": ["postgres", "soc_app"]},
        {"name": "nightly-base-backup", "role": "backup", "medium": "nas", "location": "nas01:/backups/soc",
         "accessible_by": ["backup-agent"]},
        {"name": "object-lock-vault", "role": "backup", "medium": "object_store", "location": "s3://soc-vault",
         "immutability": "worm", "retention_until": "2027-06-30T00:00:00Z", "accessible_by": ["vault-writer"]},
    ],
}


def run(manifest, **kw):
    return {name: (passed, detail) for name, passed, detail in
            recovery_drill.check_backup_manifest(manifest, now=NOW, **kw)}


def failing(manifest, **kw):
    return sorted(name for name, (passed, _) in run(manifest, **kw).items() if not passed)


def variant(**changes):
    """GOOD with the worm copy changed, or with `copies` replaced."""
    manifest = copy.deepcopy(GOOD)
    if "copies" in changes:
        manifest["copies"] = changes.pop("copies")
    if changes:
        manifest["copies"][-1].update(changes)
    return manifest


IMMUTABLE = "3-2-1: an immutable (WORM or offline) copy the runtime credentials cannot reach"
EXPOSED = "every declared immutable copy is out of the runtime credentials' reach"
COPIES = "3-2-1: at least 3 copies"
MEDIA = "3-2-1: at least 2 media"


# ---- 3-2-1 manifest ---------------------------------------------------------------------------------------------

def test_a_proper_3_2_1_manifest_with_a_worm_copy_passes():
    results = run(GOOD)
    assert all(passed for passed, _ in results.values()), results
    assert set(results) == {"manifest valid", COPIES, MEDIA, IMMUTABLE, EXPOSED}
    assert "object-lock-vault" in results[IMMUTABLE][1]


def test_the_example_manifest_in_the_docs_passes_and_stays_in_step_with_the_checks():
    example = json.loads((ROOT / "docs" / "drills" / "backup-manifest.example.json").read_text())
    assert failing(example) == []


def test_fewer_than_three_copies_fails():
    assert failing(variant(copies=GOOD["copies"][1:])) == [COPIES]
    # Two entries at one location are one copy.
    twins = copy.deepcopy(GOOD["copies"])
    twins[1]["location"] = twins[0]["location"].upper()
    assert failing(variant(copies=twins)) == [COPIES]


def test_a_single_medium_fails():
    same = copy.deepcopy(GOOD["copies"])
    for c in same:
        c["medium"] = "Disk"
    assert failing(variant(copies=same)) == [MEDIA]


def test_no_immutable_copy_fails():
    plain = copy.deepcopy(GOOD["copies"])
    del plain[-1]["immutability"]
    broken = run(variant(copies=plain))
    assert not broken[IMMUTABLE][0] and "none is declared" in broken[IMMUTABLE][1]
    assert broken[EXPOSED][0]  # nothing declared immutable, nothing exposed


@pytest.mark.parametrize("principal", ["soc_app", "SOC_APP", " Soc_App "])
def test_a_worm_copy_the_runtime_role_can_reach_fails_even_if_it_is_locked(principal):
    manifest = variant(accessible_by=["vault-writer", principal])
    assert failing(manifest) == [IMMUTABLE, EXPOSED]
    assert "reachable by ['soc_app']" in run(manifest)[IMMUTABLE][1]


@pytest.mark.parametrize("everyone", ["*", "public", "Everyone"])
def test_a_worm_copy_open_to_everyone_fails(everyone):
    assert failing(variant(accessible_by=[everyone])) == [IMMUTABLE, EXPOSED]


def test_other_runtime_principals_can_be_named():
    manifest = variant(accessible_by=["soc-core-task-role"])
    assert failing(manifest) == []
    assert failing(manifest, runtime_principals=("soc_app", "soc-core-task-role")) == [IMMUTABLE, EXPOSED]


def test_unknown_access_counts_as_reachable():
    gone = copy.deepcopy(GOOD["copies"])
    del gone[-1]["accessible_by"]
    assert failing(variant(copies=gone)) == [IMMUTABLE, EXPOSED]
    assert failing(variant(accessible_by="nobody")) == [IMMUTABLE, EXPOSED]   # not a list


def test_a_worm_lock_that_has_ended_or_cannot_be_read_fails():
    assert failing(variant(retention_until="2026-11-28T11:59:59Z")) == [IMMUTABLE, EXPOSED]   # ended a second ago
    assert failing(variant(retention_until="2026-11-28T12:00:01+00:00")) == []                # one second left
    assert failing(variant(retention_until="2027-06-30T00:00:00")) == [IMMUTABLE, EXPOSED]    # no UTC offset
    assert failing(variant(retention_until="someday")) == [IMMUTABLE, EXPOSED]
    gone = copy.deepcopy(GOOD["copies"])
    del gone[-1]["retention_until"]
    assert failing(variant(copies=gone)) == [IMMUTABLE, EXPOSED]


def test_an_offline_copy_qualifies_without_a_retention_lock():
    manifest = variant(immutability="offline", medium="tape", location="vault-room-tape-07")
    manifest["copies"][-1].pop("retention_until")
    assert failing(manifest) == []
    assert failing(variant(immutability="removable")) == [IMMUTABLE]   # not worm and not offline: not immutable


def test_one_good_immutable_copy_is_not_enough_if_another_is_exposed():
    extra = {"name": "bucket-two", "medium": "cloud", "location": "gcs://soc-two", "immutability": "worm",
             "retention_until": "2027-06-30T00:00:00Z", "accessible_by": ["soc_app"]}
    result = run(variant(copies=GOOD["copies"] + [extra]))
    assert result[IMMUTABLE][0] is True and result[EXPOSED][0] is False
    assert "bucket-two" in result[EXPOSED][1] and "object-lock-vault" not in result[EXPOSED][1]


@pytest.mark.parametrize("manifest", [
    None, [], "text", {}, {"format": 1}, {"format": 1, "copies": []},
    {"format": 1, "copies": "x"}, {"format": 1, "copies": ["x"]},
    {"format": 1, "copies": [{"name": "a", "medium": "ssd"}]},              # no location
    {"format": 1, "copies": [{"name": " ", "medium": "ssd", "location": "l"}]},
])
def test_a_malformed_manifest_fails_cleanly(manifest):
    results = run(manifest)
    assert results["manifest valid"][0] is False
    assert results[IMMUTABLE][0] is False and results[COPIES][0] is False


def test_an_unknown_manifest_format_is_refused():
    assert failing({"format": 2, "copies": GOOD["copies"]}) == ["manifest valid"]


def test_duplicate_copy_names_are_refused():
    twin = copy.deepcopy(GOOD["copies"])
    twin[1]["name"] = twin[0]["name"]
    assert "manifest valid" in failing(variant(copies=twin))


def test_write_probe_checks_the_os_user_against_a_local_path(monkeypatch, tmp_path):
    manifest = variant(path=str(tmp_path))
    assert failing(manifest) == []                                   # off by default
    monkeypatch.setattr(os, "access", lambda path, mode: True)       # the user can write there
    assert failing(manifest, probe_writes=True) == [IMMUTABLE, EXPOSED]
    monkeypatch.setattr(os, "access", lambda path, mode: False)      # the user cannot
    assert failing(manifest, probe_writes=True) == []
    missing = variant(path=str(tmp_path / "not-mounted"))            # cannot prove anything about an unseen path
    assert failing(missing, probe_writes=True) == [IMMUTABLE, EXPOSED]


def test_backups_command_reports_and_sets_the_exit_code(tmp_path, capsys):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(variant(retention_until="2099-01-01T00:00:00Z")))
    assert recovery_drill.main(["backups", str(good)]) == 0
    assert "0 failed" in capsys.readouterr().out

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(variant(retention_until="2099-01-01T00:00:00Z", accessible_by=["soc_app"])))
    assert recovery_drill.main(["backups", str(bad)]) == 1
    out = capsys.readouterr().out
    assert "FAIL  3-2-1: an immutable" in out and "reachable by ['soc_app']" in out

    named = tmp_path / "named.json"
    named.write_text(json.dumps(variant(retention_until="2099-01-01T00:00:00Z", accessible_by=["worker-role"])))
    assert recovery_drill.main(["backups", str(named)]) == 0
    assert recovery_drill.main(["backups", str(named), "--runtime-principal", "worker-role"]) == 1
    capsys.readouterr()

    assert recovery_drill.main(["backups", str(tmp_path / "missing.json")]) == 1
    junk = tmp_path / "junk.json"
    junk.write_text("{not json")
    assert recovery_drill.main(["backups", str(junk)]) == 1
    assert recovery_drill.main(["backups"]) == 2


# ---- post-restore hardening, on databases we are free to damage ------------------------------------------------

@pytest.fixture
def drill_db(scratch_db):
    """A migrated scratch database with one hospital and one audit row, so the write probes have something to try."""
    migrate.migrate(scratch_db, APP_PASSWORD)
    with psycopg.connect(scratch_db) as owner:
        manage.create_tenant(owner, "drill-hospital", "Drill Hospital")
        owner.execute(
            "INSERT INTO audit_events(tenant_id, actor_role, auth_context, action, resource_type, "
            "resource_classification, outcome, request_id) VALUES ('drill-hospital', 'system', 'system', "
            "'drill.seed', 'drill', 'telemetry', 'allow', 'drill-seed')")
        owner.commit()
    return scratch_db


def hardening(owner_url, runtime_role="soc_app"):
    with psycopg.connect(owner_url) as owner:
        return {name: (passed, detail) for name, passed, detail in
                recovery_drill.check_restore_hardening(owner, runtime_role)}


def failed(results):
    return sorted(name for name, (passed, _) in results.items() if not passed)


def verify(owner_url, **kw):
    """The whole verifier, with the snapshot taken from the database as it is NOW (so only absolute checks can object)."""
    with psycopg.connect(owner_url) as owner:
        snap = recovery_drill.snapshot(owner)
    return {name: (passed, detail) for name, passed, detail in
            recovery_drill.verify(owner_url, app_url_for(owner_url), snap, **kw)}


def audit_rows(owner_url):
    with psycopg.connect(owner_url) as owner:
        return owner.execute("SELECT count(*), min(outcome) FROM audit_events").fetchone()


def test_a_healthy_database_passes_every_hardening_check(drill_db):
    results = hardening(drill_db)
    assert failed(results) == [], results
    assert {"force rls alerts", "force rls audit_events", "force rls users", "force rls tenants",
            "audit immutability trigger audit_events_no_update_delete",
            "audit immutability trigger audit_events_no_truncate",
            "audit immutability trigger on every partition", "audit rows refuse UPDATE", "audit rows refuse DELETE",
            "runtime role soc_app cannot skip row security",
            "runtime role soc_app has no server file or program access",
            "runtime role soc_app cannot change audit_events"} <= set(results)
    assert results["audit rows refuse UPDATE"][1] == "refused (append-only)"   # a real probe, not a vacuous pass
    assert audit_rows(drill_db) == (1, "allow")                                # the probes left the row alone
    assert failed(verify(drill_db)) == []


@pytest.mark.parametrize("table", ["alerts", "events", "users", "audit_events", "tenants", "sessions"])
def test_a_table_without_force_row_security_fails_even_when_the_snapshot_agrees(drill_db, table):
    with psycopg.connect(drill_db) as owner:
        owner.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        owner.commit()
    assert failed(hardening(drill_db)) == [f"force rls {table}"]
    # The snapshot was taken from the weakened database, so the snapshot comparison blesses it. The new check does not.
    # users, tenants and sessions were never in the snapshot at all, so before PR 18 nothing looked at them.
    results = verify(drill_db)
    if table in {t for t, _ in recovery_drill.TENANT_TABLES}:
        assert results["rls " + table][0] is True
    else:
        assert "rls " + table not in results
    assert failed(results) == [f"force rls {table}"]


def test_a_table_with_row_security_switched_off_fails(drill_db):
    with psycopg.connect(drill_db) as owner:
        owner.execute("ALTER TABLE handoffs DISABLE ROW LEVEL SECURITY")
        owner.commit()
    assert failed(hardening(drill_db)) == ["force rls handoffs"]


def test_a_stray_table_with_policies_but_no_force_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        owner.execute("CREATE TABLE stray_notes(tenant text)")
        owner.execute("ALTER TABLE stray_notes ENABLE ROW LEVEL SECURITY")
        owner.commit()
    assert failed(hardening(drill_db)) == ["force rls on every table that has policies"]


def test_a_disabled_update_delete_trigger_is_caught_and_the_probe_changes_nothing(drill_db):
    with psycopg.connect(drill_db) as owner:
        owner.execute("ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update_delete")
        owner.commit()
    results = hardening(drill_db)
    assert "audit immutability trigger audit_events_no_update_delete" in failed(results)
    assert "audit rows refuse UPDATE" in failed(results) and "audit rows refuse DELETE" in failed(results)
    assert results["audit rows refuse DELETE"][1].startswith("the statement was accepted")
    assert audit_rows(drill_db) == (1, "allow")   # the probe DELETE ran, then rolled back: the row is still there


def test_a_missing_truncate_trigger_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        owner.execute("DROP TRIGGER audit_events_no_truncate ON audit_events")
        owner.commit()
    assert failed(hardening(drill_db)) == ["audit immutability trigger audit_events_no_truncate"]


def test_a_partition_whose_trigger_is_off_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        partition = owner.execute(
            "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'public.audit_events'::regclass "
            "ORDER BY 1 LIMIT 1").fetchone()[0]
        owner.execute(f"ALTER TABLE {partition} DISABLE TRIGGER audit_events_no_update_delete")
        owner.commit()
    results = hardening(drill_db)
    assert "audit immutability trigger on every partition" in failed(results)
    assert partition in results["audit immutability trigger on every partition"][1]


def test_a_trigger_pointing_at_the_wrong_function_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        owner.execute("CREATE FUNCTION do_nothing() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$")
        owner.execute("DROP TRIGGER audit_events_no_update_delete ON audit_events")
        owner.execute("CREATE TRIGGER audit_events_no_update_delete BEFORE UPDATE OR DELETE ON audit_events "
                      "FOR EACH ROW EXECUTE FUNCTION do_nothing()")
        owner.commit()
    assert "audit immutability trigger audit_events_no_update_delete" in failed(hardening(drill_db))
    assert "audit rows refuse UPDATE" in failed(hardening(drill_db))


@pytest.mark.parametrize("privilege", ["UPDATE", "DELETE", "TRUNCATE"])
def test_a_runtime_grant_that_lets_audit_rows_change_is_caught(drill_db, privilege):
    with psycopg.connect(drill_db) as owner:
        owner.execute(f"GRANT {privilege} ON audit_events TO soc_app")   # database-local: dropped with the scratch db
        owner.commit()
    results = hardening(drill_db)
    assert failed(results) == ["runtime role soc_app cannot change audit_events"]
    assert f"public.audit_events:{privilege}" in results["runtime role soc_app cannot change audit_events"][1]


def test_a_runtime_grant_on_a_partition_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        partition = owner.execute(
            "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'public.audit_events'::regclass "
            "ORDER BY 1 LIMIT 1").fetchone()[0]
        owner.execute(f"GRANT UPDATE ON {partition} TO soc_app")
        owner.commit()
    assert failed(hardening(drill_db)) == ["runtime role soc_app cannot change audit_events"]


@pytest.fixture
def probe_role(drill_db):
    """A throwaway role to stand in for the runtime role, so roles are never granted to soc_app itself."""
    name = "drill_probe_" + uuid.uuid4().hex[:8]
    with psycopg.connect(drill_db, autocommit=True) as owner:
        owner.execute(f'CREATE ROLE "{name}" NOLOGIN')
    yield name
    with psycopg.connect(drill_db, autocommit=True) as owner:
        owner.execute(f'DROP ROLE IF EXISTS "{name}"')


@pytest.mark.parametrize("role", ["pg_read_server_files", "pg_write_server_files", "pg_execute_server_program"])
def test_a_runtime_role_that_can_reach_the_server_filesystem_is_caught(drill_db, probe_role, role):
    with psycopg.connect(drill_db, autocommit=True) as owner:
        owner.execute(f'GRANT {role} TO "{probe_role}"')
    results = hardening(drill_db, probe_role)
    assert f"runtime role {probe_role} has no server file or program access" in failed(results)
    assert role in results[f"runtime role {probe_role} has no server file or program access"][1]


def test_a_runtime_role_that_bypasses_row_security_is_caught(drill_db, probe_role):
    with psycopg.connect(drill_db, autocommit=True) as owner:
        owner.execute(f'ALTER ROLE "{probe_role}" BYPASSRLS')
    assert f"runtime role {probe_role} cannot skip row security" in failed(hardening(drill_db, probe_role))


def test_a_missing_runtime_role_fails_instead_of_crashing(drill_db):
    results = hardening(drill_db, "no_such_role_xyz")
    assert failed(results) == ["runtime role no_such_role_xyz exists"]


def test_pointing_database_url_at_the_owner_is_caught(drill_db):
    with psycopg.connect(drill_db) as owner:
        snap = recovery_drill.snapshot(owner)
    results = {n: (p, d) for n, p, d in recovery_drill.verify(drill_db, drill_db, snap)}
    assert results["DATABASE_URL connects as the runtime role"][0] is False


def test_verify_runs_the_manifest_checks_when_given_one(drill_db):
    assert failed(verify(drill_db, manifest=GOOD)) == []
    assert IMMUTABLE in verify(drill_db, manifest=GOOD)
    assert failed(verify(drill_db, manifest=variant(accessible_by=["soc_app"]))) == sorted([IMMUTABLE, EXPOSED])


def test_the_verify_command_end_to_end(drill_db, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MIGRATE_DATABASE_URL", drill_db)
    monkeypatch.setenv("DATABASE_URL", app_url_for(drill_db))
    assert recovery_drill.main(["snapshot"]) == 0
    snapshot_file = tmp_path / "snapshot.json"
    snapshot_file.write_text(capsys.readouterr().out)

    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(variant(retention_until="2099-01-01T00:00:00Z")))
    assert recovery_drill.main(["verify", str(snapshot_file), "--exact", "--backup-manifest", str(manifest)]) == 0
    out = capsys.readouterr().out
    assert "FAIL" not in out and "force rls alerts" in out and "3-2-1: at least 3 copies" in out

    manifest.write_text(json.dumps(variant(retention_until="2099-01-01T00:00:00Z", accessible_by=["soc_app"])))
    assert recovery_drill.main(["verify", str(snapshot_file), "--backup-manifest", str(manifest)]) == 1
    assert "FAIL  3-2-1: an immutable" in capsys.readouterr().out

    with psycopg.connect(drill_db) as owner:
        owner.execute("ALTER TABLE users NO FORCE ROW LEVEL SECURITY")
        owner.commit()
    assert recovery_drill.main(["verify", str(snapshot_file)]) == 1   # the old snapshot also objects
    assert "FAIL  force rls users" in capsys.readouterr().out
    capsys.readouterr()
    assert recovery_drill.main(["verify", str(tmp_path / "missing.json")]) == 1   # a clean FAIL, not a traceback
    assert "FAIL  snapshot readable" in capsys.readouterr().out
    assert recovery_drill.main(["verify"]) == 2
