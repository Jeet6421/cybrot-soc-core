"""Bootstrap and administration that runs as the OWNER role. Never exposed through the API.

Typical first setup (inside the compose network; see README):

    docker compose run --rm migrate python manage.py create-user platform vendor vendor_admin --email vendor@example.com
    docker compose run --rm migrate python manage.py create-tenant city-hospital "City Hospital"
    docker compose run --rm migrate python manage.py create-user city-hospital admin hospital_admin
    docker compose run --rm migrate python manage.py create-log-source city-hospital ehr-feed --kind wazuh
    docker compose run --rm migrate python manage.py create-ingest-key city-hospital ehr-feed --label wazuh-01

Lost password for a hospital admin (the console cannot reset it):

    docker compose run --rm migrate python manage.py reset-password city-hospital admin

Passwords are read from a prompt and never appear in the command line or the shell history.
"""
import argparse, getpass, hashlib, os, sys, uuid

import psycopg
from psycopg.types.json import Jsonb

import auth, hospital

MIGRATE_ENV = "MIGRATE_DATABASE_URL"


def create_tenant(conn, tid, name):
    if not auth.TENANT_ID_RE.fullmatch(tid or ""):
        raise ValueError("tenant id must be 2 to 63 lowercase letters, digits or hyphens")
    if tid == auth.PLATFORM_TENANT:
        raise ValueError("'platform' is reserved for the vendor")
    if conn.execute("SELECT 1 FROM tenants WHERE id = %s", (tid,)).fetchone():
        raise ValueError("tenant already exists")
    conn.execute("INSERT INTO tenants(id, name) VALUES (%s, %s)", (tid, (name or tid).strip()[:120]))


def create_user(conn, tenant, username, role, password, email):
    if role not in auth.ROLES:
        raise ValueError(f"role must be one of: {', '.join(auth.ROLES)}")
    if (role == "vendor_admin") != (tenant == auth.PLATFORM_TENANT):
        raise ValueError("vendor_admin belongs to the 'platform' tenant; hospital roles belong to a hospital")
    if not auth.USERNAME_RE.fullmatch(username or ""):
        raise ValueError("username must be 3 to 40 lowercase letters, digits, dots, hyphens or underscores")
    email = (email or "").strip().lower()
    problem = auth.email_problem(email)
    if problem:
        raise ValueError(problem)
    problem = auth.password_problem(password)
    if problem:
        raise ValueError(problem)
    if not conn.execute("SELECT 1 FROM tenants WHERE id = %s", (tenant,)).fetchone():
        raise ValueError("tenant not found")
    if conn.execute("SELECT 1 FROM users WHERE lower(email) = %s", (email,)).fetchone():
        raise ValueError("email already belongs to an account")
    tenant_id = None if role == "vendor_admin" else tenant
    account_type = "vendor_support" if role == "vendor_admin" else "hospital_staff"
    if conn.execute("SELECT 1 FROM users WHERE tenant IS NOT DISTINCT FROM %s AND username = %s",
                    (tenant_id, username)).fetchone():
        raise ValueError("user already exists in this tenant")
    row = conn.execute("INSERT INTO users(tenant, username, email, role, account_type, password_hash) "
                       "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                       (tenant_id, username, email, role, account_type, auth.hash_password(password))).fetchone()
    return row[0]


def create_log_source(conn, tenant, name, kind=""):
    name = (name or "").strip()
    if not name or len(name) > 80:
        raise ValueError("log source name must be 1 to 80 characters")
    if not conn.execute("SELECT 1 FROM tenants WHERE id = %s", (tenant,)).fetchone():
        raise ValueError("tenant not found")
    kind = (kind or "").strip() or "custom"
    if kind not in hospital.LOG_SOURCE_KINDS:
        raise ValueError("kind must be one of: " + ", ".join(hospital.LOG_SOURCE_KINDS))
    row = conn.execute("INSERT INTO log_sources(tenant, name, kind) VALUES (%s, %s, %s) RETURNING id",
                       (tenant, name, kind)).fetchone()
    return row[0]


def create_ingest_key(conn, tenant, log_source_name, label=""):
    """Returns the raw key. It is shown once; only its SHA-256 hash is stored."""
    row = conn.execute("SELECT id FROM log_sources WHERE tenant = %s AND name = %s AND disabled_at IS NULL",
                       (tenant, log_source_name)).fetchone()
    if not row:
        raise ValueError("log source not found for this tenant (or it is disabled)")
    key = auth.new_token()
    conn.execute("INSERT INTO ingest_keys(tenant, label, key_hash, log_source_id) VALUES (%s, %s, %s, %s)",
                 (tenant, (label or "")[:80], hashlib.sha256(key.encode()).hexdigest(), row[0]))
    return key


def reset_mfa(conn, tenant, username):
    """Owner recovery for an admin or vendor account that lost its authenticator. Clears MFA, ends the user's sessions
    and writes a high-priority audit row. The owner has no API session, so the row records the CLI as its actor."""
    tenant_id = None if tenant == auth.PLATFORM_TENANT else tenant
    row = conn.execute("SELECT id, mfa_enabled FROM users WHERE tenant IS NOT DISTINCT FROM %s AND username = %s "
                       "AND is_active", (tenant_id, username)).fetchone()
    if not row:
        raise ValueError("user not found or inactive in this tenant")
    if not row[1]:
        raise ValueError("MFA is not enabled for this user")
    conn.execute("UPDATE users SET mfa_enabled = FALSE, mfa_secret_enc = NULL, mfa_last_counter = NULL, "
                 "token_version = token_version + 1 WHERE id = %s", (row[0],))
    conn.execute(
        "INSERT INTO audit_events(tenant_id, actor_id, actor_role, auth_context, action, resource_type, resource_id, "
        "resource_classification, outcome, metadata, request_id) "
        "VALUES (%s, NULL, 'owner_cli', 'system', 'auth.mfa.reset', 'user', %s, 'security_event', 'allow', %s, %s)",
        (tenant, str(row[0]), Jsonb({"priority": "high", "token_version_advanced": True, "via": "owner_cli"}),
         f"owner-cli-{uuid.uuid4().hex}"))
    return row[0]


def reset_password(conn, tenant, username, password):
    """Owner recovery for a lost password. The operator types a temporary password, the user's sessions end, and the
    user must set their own at next sign-in, as with a password the vendor creates. Writes a high-priority audit row."""
    problem = auth.password_problem(password)
    if problem:
        raise ValueError(problem)
    tenant_id = None if tenant == auth.PLATFORM_TENANT else tenant
    row = conn.execute("SELECT id FROM users WHERE tenant IS NOT DISTINCT FROM %s AND username = %s "
                       "AND is_active", (tenant_id, username)).fetchone()
    if not row:
        raise ValueError("user not found or inactive in this tenant")
    conn.execute("UPDATE users SET password_hash = %s, must_change_password = TRUE, "
                 "token_version = token_version + 1 WHERE id = %s", (auth.hash_password(password), row[0]))
    conn.execute("DELETE FROM sessions WHERE user_id = %s", (row[0],))
    conn.execute(
        "INSERT INTO audit_events(tenant_id, actor_id, actor_role, auth_context, action, resource_type, resource_id, "
        "resource_classification, outcome, metadata, request_id) "
        "VALUES (%s, NULL, 'owner_cli', 'system', 'auth.password.reset', 'user', %s, 'security_event', 'allow', %s, %s)",
        (tenant or auth.PLATFORM_TENANT, str(row[0]), Jsonb({"priority": "high", "via": "owner_cli"}),
         f"owner-cli-{uuid.uuid4().hex}"))
    return row[0]


def _owner_connection():
    url = os.environ.get(MIGRATE_ENV, "")
    if not url:
        raise SystemExit(f"set {MIGRATE_ENV} (the owner role)")
    return psycopg.connect(url)


def main(argv=None):
    ap = argparse.ArgumentParser(description="SOC Core administration (owner role).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("create-tenant"); p.add_argument("id"); p.add_argument("name", nargs="?", default="")
    p = sub.add_parser("create-user"); p.add_argument("tenant"); p.add_argument("username"); p.add_argument("role")
    p.add_argument("--email", required=True)
    p = sub.add_parser("create-log-source"); p.add_argument("tenant"); p.add_argument("name")
    p.add_argument("--kind", default="")
    p = sub.add_parser("create-ingest-key"); p.add_argument("tenant"); p.add_argument("log_source")
    p.add_argument("--label", default="")
    p = sub.add_parser("reset-mfa"); p.add_argument("tenant"); p.add_argument("username")
    p = sub.add_parser("reset-password"); p.add_argument("tenant"); p.add_argument("username")
    args = ap.parse_args(argv)
    try:
        with _owner_connection() as conn:
            if args.cmd == "create-tenant":
                create_tenant(conn, args.id, args.name)
                print(f"tenant {args.id} created")
            elif args.cmd == "create-user":
                password = getpass.getpass(f"password for {args.username} (12+ characters): ")
                if getpass.getpass("repeat password: ") != password:
                    raise ValueError("passwords do not match")
                uid = create_user(conn, args.tenant, args.username, args.role, password, args.email)
                print(f"user {args.username} ({args.role}) created with id {uid}")
            elif args.cmd == "create-log-source":
                sid = create_log_source(conn, args.tenant, args.name, args.kind)
                print(f"log source {args.name} created with id {sid}")
            elif args.cmd == "create-ingest-key":
                key = create_ingest_key(conn, args.tenant, args.log_source, args.label)
                print("ingest key (shown once; store it in the log source's config):")
                print(key)
            elif args.cmd == "reset-password":
                password = getpass.getpass(f"temporary password for {args.username} (12+ characters): ")
                if getpass.getpass("repeat password: ") != password:
                    raise ValueError("passwords do not match")
                uid = reset_password(conn, args.tenant, args.username, password)
                print(f"password reset for {args.username} (id {uid}); they must set their own at next sign-in")
            elif args.cmd == "reset-mfa":
                uid = reset_mfa(conn, args.tenant, args.username)
                print(f"MFA reset for {args.username} (id {uid}); their sessions are signed out")
            conn.commit()
    except (ValueError, psycopg.Error) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
