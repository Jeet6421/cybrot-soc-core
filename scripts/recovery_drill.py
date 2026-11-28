"""Backup and restore verification (PR 13). See docs/STORAGE.md for the full drill.

snapshot: write what the database should contain, as JSON, from the owner role.
verify:   check a restored database against that snapshot and exit 1 on any failure:
          row counts per table and tenant, row-level security flags, unvalidated constraints, the partition catalog,
          the audit append-only triggers, and tenant isolation as the runtime role (soc_app).

    MIGRATE_DATABASE_URL=postgresql://soc:...@db/soc python scripts/recovery_drill.py snapshot > snapshot.json
    MIGRATE_DATABASE_URL=postgresql://soc:...@restored/soc DATABASE_URL=postgresql://soc_app:...@restored/soc \
        python scripts/recovery_drill.py verify snapshot.json [--exact] [--backup-manifest manifest.json]

Without --exact, a restored database may hold MORE rows than the snapshot (a point-in-time restore to a later
moment). It must never hold fewer. With --exact, the counts must match, which is what a quiesced drill can prove.

PR 18 adds two things.

1. Post-restore hardening, always run by `verify` and independent of the snapshot (a snapshot taken from an already
   weakened database would otherwise bless the weakness): FORCE ROW LEVEL SECURITY on every tenant table, the
   audit_events immutability triggers (on the parent and on every monthly partition, enabled, and refusing an UPDATE
   or DELETE when probed), and the runtime role soc_app having no way to change audit rows, bypass row security or
   reach the server's files and programs.

2. 3-2-1 backup verification against a manifest that describes where the copies are (see
   docs/drills/backup-manifest.example.json). It needs no database, so it can run from any host:

    python scripts/recovery_drill.py backups manifest.json [--probe-writes] [--runtime-principal NAME ...]

   It checks: at least 3 copies at distinct locations, at least 2 distinct media, and at least 1 immutable copy
   (WORM with its retention lock still in force, or offline) that the runtime credentials cannot reach. An access
   list that is missing counts as reachable. --probe-writes also tests, for a copy with a local `path`, that the
   current OS user cannot write to it; run it as the runtime user (the soc-core container) to mean something.
"""
import json
import os
import sys
from datetime import datetime, timezone

import psycopg

# Table, the column that holds the tenant, and the snapshot key.
TENANT_TABLES = (
    ("events", "tenant"),
    ("alerts", "tenant"),
    ("assets", "tenant_id"),
    ("audit_events", "tenant_id"),
    ("response_jobs", "tenant_id"),
    ("log_sources", "tenant"),
)
# Read through the runtime role as a hospital admin of each tenant, to prove isolation after the restore.
ISOLATION_TABLES = ("events", "alerts", "assets", "log_sources")
ROLE_FOR_ISOLATION = "hospital_admin"

# PR 18. The runtime role and what must hold after any restore, whatever the snapshot says.
RUNTIME_ROLE = "soc_app"
# Every table that holds hospital data or access state. login_rate and partition_catalog have no row security by design.
FORCE_RLS_TABLES = (
    "alerts", "assets", "audit_events", "audit_log", "break_glass_grants", "events", "handoffs", "ingest_keys",
    "ingest_rate", "log_sources", "response_approvals", "response_jobs", "sessions", "tenants", "users",
)
# name -> (tgtype bits, function). 27 = BEFORE + ROW + DELETE + UPDATE; 34 = BEFORE + TRUNCATE (statement).
AUDIT_TRIGGERS = {
    "audit_events_no_update_delete": (27, "reject_audit_event_mutation"),
    "audit_events_no_truncate": (34, "reject_audit_event_mutation"),
}
SERVER_ACCESS_ROLES = ("pg_read_server_files", "pg_write_server_files", "pg_execute_server_program")
IMMUTABLE_KINDS = ("worm", "offline")
OPEN_TO_ALL = {"*", "public", "everyone", "anonymous", "authenticated"}
MIN_COPIES, MIN_MEDIA = 3, 2


def snapshot(conn):
    tenants = [r[0] for r in conn.execute("SELECT id FROM tenants ORDER BY id").fetchall()]
    counts = {}
    for table, column in TENANT_TABLES:
        for tenant in tenants:
            counts.setdefault(tenant, {})[table] = conn.execute(
                f"SELECT count(*) FROM {table} WHERE {column} = %s", (tenant,)).fetchone()[0]
    rls = {}
    for table, _ in TENANT_TABLES:
        row = conn.execute("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = %s "
                           "AND relnamespace = 'public'::regnamespace", (table,)).fetchone()
        rls[table] = {"enabled": bool(row[0]), "forced": bool(row[1])} if row else None
    partitions = [r[0] for r in conn.execute(
        "SELECT partition_name FROM partition_catalog WHERE dropped_at IS NULL ORDER BY partition_name").fetchall()]
    triggers = [r[0] for r in conn.execute(
        "SELECT tgname FROM pg_trigger WHERE tgrelid = 'public.audit_events'::regclass AND NOT tgisinternal "
        "ORDER BY tgname").fetchall()]
    return {"format": 1, "tenants": tenants, "counts": counts, "rls": rls,
            "partitions": partitions, "audit_triggers": triggers}


def check_restore_hardening(owner, runtime_role=RUNTIME_ROLE):
    """Absolute post-restore checks (PR 18). Returns (name, passed, detail) tuples. Nothing is changed: the one
    write probe runs inside a transaction that is always rolled back."""
    results = []

    def check(name, passed, detail=""):
        results.append((name, bool(passed), detail))

    # 1. FORCE ROW LEVEL SECURITY. Without FORCE the table owner (and the SECURITY DEFINER functions) skip the policies.
    flags = {r[0]: (r[1], r[2], r[3]) for r in owner.execute(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity, "
        "(SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) FROM pg_class c "
        "WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition").fetchall()}
    for table in FORCE_RLS_TABLES:
        found = flags.get(table)
        ok = bool(found) and found[0] and found[1] and found[2] > 0
        check(f"force rls {table}", ok,
              "table is missing" if not found else f"enabled={found[0]} forced={found[1]} policies={found[2]}")
    stray = sorted(t for t, f in flags.items() if t not in FORCE_RLS_TABLES and (f[0] or f[2]) and not (f[0] and f[1]))
    check("force rls on every table that has policies", not stray, f"enabled but not forced: {stray}")

    # 2. The audit_events immutability triggers: present, enabled, the right kind, and on every monthly partition.
    triggers = {r[0]: r[1:] for r in owner.execute(
        "SELECT tgname, tgenabled, tgtype, tgfoid::regproc::text FROM pg_trigger "
        "WHERE tgrelid = 'public.audit_events'::regclass AND NOT tgisinternal").fetchall()}
    for name, (tgtype, function) in AUDIT_TRIGGERS.items():
        found = triggers.get(name)
        ok = bool(found) and found[0] == "O" and found[1] == tgtype and found[2] == function
        check(f"audit immutability trigger {name}", ok,
              "trigger is missing" if not found else f"enabled={found[0]} type={found[1]} function={found[2]}")
    unprotected = [r[0] for r in owner.execute(
        "SELECT i.inhrelid::regclass::text FROM pg_inherits i WHERE i.inhparent = 'public.audit_events'::regclass "
        "AND NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = i.inhrelid AND NOT t.tgisinternal "
        "AND t.tgname = 'audit_events_no_update_delete' AND t.tgenabled = 'O') ORDER BY 1").fetchall()]
    check("audit immutability trigger on every partition", not unprotected, f"without the trigger: {unprotected}")

    # 3. Prove it works: an UPDATE and a DELETE of a real audit row must be refused (SQLSTATE 55000).
    probe_row = owner.execute("SELECT audit_id, occurred_at FROM audit_events ORDER BY audit_id LIMIT 1").fetchone()
    for verb, sql in (("UPDATE", "UPDATE audit_events SET outcome = outcome WHERE audit_id = %s AND occurred_at = %s"),
                      ("DELETE", "DELETE FROM audit_events WHERE audit_id = %s AND occurred_at = %s")):
        name = f"audit rows refuse {verb}"
        if probe_row is None:
            check(name, True, "no audit rows to probe; the trigger definitions above were checked")
            continue
        refused, detail = False, "the statement was accepted: audit rows can be changed"
        try:
            with owner.transaction(force_rollback=True):  # whatever happens, nothing is kept
                owner.execute(sql, probe_row)
        except psycopg.Error as e:
            refused = getattr(e, "sqlstate", None) == "55000"
            detail = "refused (append-only)" if refused else f"failed for another reason: {e.sqlstate} {e}"
        check(name, refused, detail)

    # 4. The runtime role: no way to alter audit rows, skip row security, or reach files and programs via SQL.
    role = owner.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = %s", (runtime_role,)).fetchone()
    check(f"runtime role {runtime_role} exists", role is not None, "" if role else "the role is missing")
    if role is None:
        return results
    check(f"runtime role {runtime_role} cannot skip row security", not (role[0] or role[1]),
          f"superuser={role[0]} bypassrls={role[1]}")
    granted = [r for r in SERVER_ACCESS_ROLES if owner.execute(
        "SELECT pg_has_role(%s, %s, 'member')", (runtime_role, r)).fetchone()[0]]
    check(f"runtime role {runtime_role} has no server file or program access", not granted, f"member of: {granted}")
    audit_tables = ["public.audit_events"] + [r[0] for r in owner.execute(
        "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'public.audit_events'::regclass").fetchall()]
    writable = [f"{t}:{priv}" for t in audit_tables for priv in ("UPDATE", "DELETE", "TRUNCATE")
                if owner.execute("SELECT has_table_privilege(%s, %s, %s)", (runtime_role, t, priv)).fetchone()[0]]
    check(f"runtime role {runtime_role} cannot change audit_events", not writable, f"privileges held: {writable}")
    return results


def _when(value):
    """A timezone-aware datetime from an ISO 8601 string, or None. A trailing Z is accepted."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def check_backup_manifest(manifest, now=None, runtime_principals=(RUNTIME_ROLE,), probe_writes=False):
    """The 3-2-1 check (PR 18) on a manifest that lists every copy of the data. No database needed.

    Returns (name, passed, detail) tuples: manifest valid, copies >= 3, media >= 2, an immutable copy that the runtime
    credentials cannot reach, and no declared-immutable copy that they can reach."""
    now = now or datetime.now(timezone.utc)
    runtime = {p.strip().lower() for p in runtime_principals}
    results = []

    def check(name, passed, detail=""):
        results.append((name, bool(passed), detail))

    problems, copies = [], []
    raw = manifest.get("copies") if isinstance(manifest, dict) else None
    if not isinstance(manifest, dict) or manifest.get("format") != 1:
        problems.append("format must be 1")
    if not isinstance(raw, list) or not raw:
        problems.append("copies must be a non-empty list")
        raw = []
    for n, copy in enumerate(raw, 1):
        if not isinstance(copy, dict):
            problems.append(f"copy {n} is not an object")
            continue
        missing = [k for k in ("name", "medium", "location") if not (isinstance(copy.get(k), str) and copy[k].strip())]
        if missing:
            problems.append(f"copy {copy.get('name') or n} is missing {missing}")
            continue
        copies.append(copy)
    names = [c["name"].strip() for c in copies]
    if len(set(names)) != len(names):
        problems.append("copy names must be unique")
    check("manifest valid", not problems, "; ".join(problems) or f"{len(copies)} copies described")

    # Two entries that point at one location are one copy, and a copy's location is its identity.
    locations = {c["location"].strip().lower() for c in copies}
    check(f"3-2-1: at least {MIN_COPIES} copies", len(locations) >= MIN_COPIES,
          f"{len(locations)} distinct locations")
    media = {c["medium"].strip().lower() for c in copies}
    check(f"3-2-1: at least {MIN_MEDIA} media", len(media) >= MIN_MEDIA, f"media: {sorted(media)}")

    qualifying, declared = [], []
    for copy in copies:
        kind = str(copy.get("immutability", "")).strip().lower()
        if kind not in IMMUTABLE_KINDS:
            continue
        reasons = []
        if kind == "worm":
            until = _when(copy.get("retention_until"))
            if until is None:
                reasons.append("retention_until is missing or has no UTC offset")
            elif until <= now:
                reasons.append(f"the retention lock ended {until.isoformat()}")
        access = copy.get("accessible_by")
        if not isinstance(access, list) or not all(isinstance(a, str) for a in access):
            reasons.append("accessible_by is missing, so access cannot be shown to exclude the runtime role")
        else:
            lowered = {a.strip().lower() for a in access}
            reachable = sorted((lowered & runtime) | (lowered & OPEN_TO_ALL))
            if reachable:
                reasons.append(f"reachable by {reachable}")
        if probe_writes and copy.get("path"):
            path = copy["path"]
            if not os.path.exists(path):
                reasons.append(f"path {path} is not visible from here, so write access cannot be probed")
            elif os.access(path, os.W_OK):
                reasons.append(f"path {path} is writable by the current OS user")
        declared.append((copy["name"].strip(), kind, reasons))
        if not reasons:
            qualifying.append(copy["name"].strip())
    check("3-2-1: an immutable (WORM or offline) copy the runtime credentials cannot reach", bool(qualifying),
          f"qualifying: {qualifying}" if qualifying else
          "no copy qualifies; " + ("; ".join(f"{n} ({k}): {', '.join(r)}" for n, k, r in declared) or
                                   "none is declared with immutability worm or offline"))
    exposed = [f"{n}: {', '.join(r)}" for n, _, r in declared if r]
    check("every declared immutable copy is out of the runtime credentials' reach", not exposed,
          "; ".join(exposed) or f"{len(declared)} immutable copies checked")
    return results


def verify(owner_url, runtime_url, snap, exact=False, manifest=None, probe_writes=False,
           runtime_principals=(RUNTIME_ROLE,)):
    """Return a list of (check name, passed, detail). Each check is independent, so one failure does not hide others."""
    results = []

    def check(name, passed, detail=""):
        results.append((name, bool(passed), detail))

    with psycopg.connect(owner_url) as owner:
        current = snapshot(owner)
        for tenant, tables in snap["counts"].items():
            for table, expected in tables.items():
                actual = current["counts"].get(tenant, {}).get(table, 0)
                ok = actual == expected if exact else actual >= expected
                check(f"rows {table} tenant={tenant}", ok, f"expected {'=' if exact else '>='} {expected}, found {actual}")
        for table, flags in snap["rls"].items():
            check(f"rls {table}", current["rls"].get(table) == flags,
                  f"expected {flags}, found {current['rls'].get(table)}")
        invalid = owner.execute("SELECT conname, conrelid::regclass::text FROM pg_constraint "
                                "WHERE NOT convalidated").fetchall()
        check("constraints validated", not invalid, f"not validated: {invalid}")
        missing = [name for name in snap["partitions"] if owner.execute(
            "SELECT to_regclass(%s) IS NULL", ("public." + name,)).fetchone()[0]]
        check("partitions present", not missing, f"missing: {missing}")
        check("audit append-only triggers", current["audit_triggers"] == snap["audit_triggers"],
              f"expected {snap['audit_triggers']}, found {current['audit_triggers']}")
        # PR 18: checks that do not depend on the snapshot.
        results.extend(check_restore_hardening(owner))

    # Tenant isolation as the runtime role: each tenant sees exactly its own rows, and never another tenant's.
    with psycopg.connect(runtime_url) as runtime:
        who = runtime.execute("SELECT current_user").fetchone()[0]
        check("DATABASE_URL connects as the runtime role", who == RUNTIME_ROLE,
              f"connected as {who}; isolation proved as any other role proves nothing")
        for tenant in snap["tenants"]:
            for table in ISOLATION_TABLES:
                runtime.execute("SELECT set_config('app.tenant_id', %s, false), "
                                "set_config('app.role', %s, false)", (tenant, ROLE_FOR_ISOLATION))
                visible = runtime.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                own = snap["counts"].get(tenant, {}).get(table)
                if own is not None:
                    check(f"isolation {table} sees own rows tenant={tenant}",
                          visible >= own if not exact else visible == own,
                          f"expected {'=' if exact else '>='} {own}, visible {visible}")
                for other in snap["tenants"]:
                    if other == tenant:
                        continue
                    foreign = runtime.execute(f"SELECT count(*) FROM {table} WHERE tenant = %s"
                                              if table != "assets" else
                                              f"SELECT count(*) FROM {table} WHERE tenant_id = %s",
                                              (other,)).fetchone()[0]
                    check(f"isolation {table} hides tenant={other} from tenant={tenant}", foreign == 0,
                          f"{foreign} rows visible")
        runtime.rollback()
    if manifest is not None:
        results.extend(check_backup_manifest(manifest, runtime_principals=runtime_principals, probe_writes=probe_writes))
    return results


def _report(results):
    for name, passed, detail in results:
        print(f"{'PASS' if passed else 'FAIL'}  {name}  {detail}")
    failed = [r for r in results if not r[1]]
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


def _option_values(argv, flag):
    return [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == flag]


def _load_json(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in ("snapshot", "verify", "backups"):
        print(__doc__, file=sys.stderr)
        return 2
    principals = tuple([RUNTIME_ROLE] + _option_values(argv, "--runtime-principal"))
    if argv[0] == "backups":  # 3-2-1 check only: no database
        if len(argv) < 2:
            print(__doc__, file=sys.stderr)
            return 2
        try:
            manifest = _load_json(argv[1])
        except (OSError, ValueError) as e:
            print(f"FAIL  manifest readable  {e}")
            return 1
        return _report(check_backup_manifest(manifest, runtime_principals=principals,
                                             probe_writes="--probe-writes" in argv))
    owner_url = os.environ.get("MIGRATE_DATABASE_URL", "")
    if not owner_url:
        print("set MIGRATE_DATABASE_URL to the owner role", file=sys.stderr)
        return 2
    if argv[0] == "snapshot":
        with psycopg.connect(owner_url) as conn:
            print(json.dumps(snapshot(conn), indent=2, sort_keys=True))
        return 0
    if len(argv) < 2 or argv[1].startswith("--"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        snap = _load_json(argv[1])
    except (OSError, ValueError) as e:
        print(f"FAIL  snapshot readable  {e}")
        return 1
    runtime_url = os.environ.get("DATABASE_URL", "")
    if not runtime_url:
        print("set DATABASE_URL to the runtime role (soc_app) of the restored database", file=sys.stderr)
        return 2
    manifest = None
    manifest_path = next(iter(_option_values(argv, "--backup-manifest")), None)
    if manifest_path:
        try:
            manifest = _load_json(manifest_path)
        except (OSError, ValueError) as e:
            print(f"FAIL  backup manifest readable  {e}")
            return 1
    return _report(verify(owner_url, runtime_url, snap, exact="--exact" in argv, manifest=manifest,
                          probe_writes="--probe-writes" in argv, runtime_principals=principals))


if __name__ == "__main__":
    sys.exit(main())
