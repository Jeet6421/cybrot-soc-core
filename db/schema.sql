-- SOC Core schema, row-level security and grants.
-- Run by migrate.py as the OWNER role (the schema owner). The app connects as soc_app, which cannot
-- change the schema and cannot bypass RLS. Idempotent: safe to run on every deploy.

-- 1. Runtime role. NOBYPASSRLS is what makes the policies below apply to the app.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_app') THEN
    CREATE ROLE soc_app LOGIN;
  END IF;
END $$;
ALTER ROLE soc_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

-- 2. Tables. Earlier PRs' tables are kept; new columns are added in place.
CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY, name TEXT NOT NULL,
  created TEXT NOT NULL DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS'));
INSERT INTO tenants(id, name) VALUES ('default', 'Default (lab)') ON CONFLICT DO NOTHING;
-- 'platform' is the vendor's own tenant. Vendor admins log in there. It holds no hospital data.
INSERT INTO tenants(id, name) VALUES ('platform', 'Vendor platform') ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS log_sources(id BIGSERIAL PRIMARY KEY, tenant TEXT NOT NULL REFERENCES tenants(id),
  name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS'),
  disabled_at TEXT, UNIQUE (tenant, name));
CREATE INDEX IF NOT EXISTS log_sources_tenant_id_idx ON log_sources(tenant, id);

CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY, tenant TEXT NOT NULL REFERENCES tenants(id),
  username TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('hospital_admin', 'l1', 'l2', 'viewer', 'vendor_admin')),
  account_type TEXT NOT NULL DEFAULT 'hospital_staff'
    CHECK (account_type IN ('hospital_staff', 'vendor_support', 'external_auditor', 'service_principal')),
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  token_version INTEGER NOT NULL DEFAULT 0 CHECK (token_version >= 0),
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created TEXT NOT NULL DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS'),
  UNIQUE (tenant, username));
ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_type TEXT NOT NULL DEFAULT 'hospital_staff';
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ALTER COLUMN tenant DROP NOT NULL;
UPDATE users SET email = 'legacy+' || id::text || '@invalid.local' WHERE email IS NULL;
UPDATE users SET account_type = CASE WHEN role = 'vendor_admin' THEN 'vendor_support' ELSE 'hospital_staff' END;
UPDATE users SET is_active = (status = 'active');
UPDATE users SET tenant = NULL WHERE role = 'vendor_admin';
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
CREATE INDEX IF NOT EXISTS users_tenant_id_idx ON users(tenant, id);
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_account_classification_check;
ALTER TABLE users ADD CONSTRAINT users_account_classification_check CHECK (
  (role = 'vendor_admin' AND account_type = 'vendor_support' AND tenant IS NULL)
  OR (role IN ('hospital_admin', 'l1', 'l2', 'viewer')
      AND account_type IN ('hospital_staff', 'external_auditor', 'service_principal') AND tenant IS NOT NULL));
CREATE UNIQUE INDEX IF NOT EXISTS users_email_uidx ON users(lower(email));

-- Ingest keys are the "credentials" of the design doc. Each key is bound to one log source.
CREATE TABLE IF NOT EXISTS ingest_keys(id BIGSERIAL PRIMARY KEY, tenant TEXT NOT NULL REFERENCES tenants(id),
  label TEXT NOT NULL DEFAULT '', key_hash TEXT NOT NULL UNIQUE,
  created TEXT NOT NULL DEFAULT to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS'), revoked_at TEXT);
ALTER TABLE ingest_keys ADD COLUMN IF NOT EXISTS log_source_id BIGINT REFERENCES log_sources(id);
CREATE INDEX IF NOT EXISTS ingest_keys_tenant_id_idx ON ingest_keys(tenant, id);

CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_version INTEGER NOT NULL,
  created TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL);
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS token_version INTEGER;
UPDATE sessions s SET token_version = u.token_version FROM users u
  WHERE s.user_id = u.id AND s.token_version IS NULL;
ALTER TABLE sessions ALTER COLUMN token_version SET NOT NULL;

CREATE TABLE IF NOT EXISTS audit_log(id BIGSERIAL PRIMARY KEY, at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant TEXT NOT NULL, actor_id BIGINT, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');

-- Append-only, tenant-scoped evidence for authenticated actions. Free-form clinical or credential
-- content must never be placed in metadata; app.py applies a strict metadata allowlist before insert.
CREATE TABLE IF NOT EXISTS audit_events(
  audit_id BIGSERIAL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  actor_id BIGINT,
  actor_role TEXT NOT NULL,
  auth_context TEXT NOT NULL CHECK (auth_context IN ('session', 'break_glass', 'ingest_key', 'system')),
  break_glass_grant_id UUID,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id TEXT,
  resource_classification TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'error')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  request_id TEXT NOT NULL,
  source_ip TEXT,
  device_id TEXT,
  PRIMARY KEY (audit_id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX IF NOT EXISTS audit_events_tenant_time_idx ON audit_events(tenant_id, occurred_at DESC, audit_id DESC);
CREATE INDEX IF NOT EXISTS audit_events_request_id_idx ON audit_events(request_id);

-- Break-glass grants are requested by an individual vendor actor and activated only by the
-- target hospital's administrator. Legacy columns remain for migration compatibility.
CREATE TABLE IF NOT EXISTS break_glass_grants(
  id BIGSERIAL PRIMARY KEY,
  actor_id BIGINT NOT NULL REFERENCES users(id),
  tenant TEXT NOT NULL REFERENCES tenants(id),
  reason TEXT NOT NULL,
  granted_by TEXT NOT NULL,
  created TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  grant_id UUID NOT NULL DEFAULT gen_random_uuid(),
  vendor_actor_id BIGINT REFERENCES users(id),
  tenant_id TEXT REFERENCES tenants(id),
  ticket_id TEXT,
  scope TEXT,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_by BIGINT REFERENCES users(id),
  approved_at TIMESTAMPTZ,
  reviewed_by BIGINT REFERENCES users(id),
  reviewed_at TIMESTAMPTZ,
  requested_ttl_minutes INTEGER NOT NULL DEFAULT 30
);
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS grant_id UUID DEFAULT gen_random_uuid();
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS vendor_actor_id BIGINT REFERENCES users(id);
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS tenant_id TEXT REFERENCES tenants(id);
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS ticket_id TEXT;
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS scope TEXT;
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS requested_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS approved_by BIGINT REFERENCES users(id);
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ;
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS reviewed_by BIGINT REFERENCES users(id);
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMPTZ;
ALTER TABLE break_glass_grants ADD COLUMN IF NOT EXISTS requested_ttl_minutes INTEGER NOT NULL DEFAULT 30;
UPDATE break_glass_grants SET vendor_actor_id=actor_id WHERE vendor_actor_id IS NULL;
UPDATE break_glass_grants SET tenant_id=tenant WHERE tenant_id IS NULL;
UPDATE break_glass_grants SET ticket_id='legacy-' || id::text WHERE ticket_id IS NULL;
UPDATE break_glass_grants SET scope='events:read' WHERE scope IS NULL;
UPDATE break_glass_grants SET requested_at=created WHERE requested_at IS NULL;
-- Old administrator-seeded grants have no named hospital approval, so they must not activate.
UPDATE break_glass_grants SET revoked_at=now()
  WHERE approved_at IS NULL AND revoked_at IS NULL;
ALTER TABLE break_glass_grants ALTER COLUMN grant_id SET NOT NULL;
ALTER TABLE break_glass_grants ALTER COLUMN vendor_actor_id SET NOT NULL;
ALTER TABLE break_glass_grants ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE break_glass_grants ALTER COLUMN ticket_id SET NOT NULL;
ALTER TABLE break_glass_grants ALTER COLUMN scope SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS break_glass_grant_id_uidx ON break_glass_grants(grant_id);
CREATE INDEX IF NOT EXISTS break_glass_tenant_vendor_expiry_idx
  ON break_glass_grants(tenant_id, vendor_actor_id, expires_at DESC);
DO $grant_scope_constraint$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='break_glass_scope_check') THEN
    ALTER TABLE break_glass_grants ADD CONSTRAINT break_glass_scope_check
      CHECK (scope IN ('events:read', 'alerts:read', 'handoffs:read', 'metrics:read'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='break_glass_ttl_check') THEN
    ALTER TABLE break_glass_grants ADD CONSTRAINT break_glass_ttl_check
      CHECK (requested_ttl_minutes BETWEEN 1 AND 60);
  END IF;
END $grant_scope_constraint$;

CREATE TABLE IF NOT EXISTS events(id BIGSERIAL, ts TIMESTAMPTZ, tenant TEXT, source TEXT, type TEXT,
  "user" TEXT, host TEXT, ip TEXT, patient TEXT, detail TEXT, attack_id TEXT,
  destination TEXT, data_classification TEXT, destination_approved BOOLEAN,
  src_zone TEXT, dst_zone TEXT, boundary_violation BOOLEAN, approved_change BOOLEAN,
  log_source_id BIGINT, occurred_at TIMESTAMPTZ NOT NULL, dedupe_key TEXT,
  PRIMARY KEY (id, occurred_at)) PARTITION BY RANGE (occurred_at);
CREATE INDEX IF NOT EXISTS ev_idx ON events(tenant, type, ts);
CREATE INDEX IF NOT EXISTS ev_host_type_idx ON events(tenant, host, type, ts);
-- PR 13: columns must exist before the index that uses them. A legacy table reaches this point without them.
ALTER TABLE events ADD COLUMN IF NOT EXISTS log_source_id BIGINT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS occurred_at TIMESTAMPTZ;
ALTER TABLE events ADD COLUMN IF NOT EXISTS dedupe_key TEXT;
-- PR 13: an identical event (same source id, or same canonical payload) is stored once. The partition key is part of
-- the index, so a replay of the same event (same occurred_at) always lands in the same partition and conflicts there.
CREATE UNIQUE INDEX IF NOT EXISTS events_dedupe_uidx ON events(tenant, (COALESCE(log_source_id, 0)), dedupe_key, occurred_at);
ALTER TABLE events ADD COLUMN IF NOT EXISTS destination TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS data_classification TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS destination_approved BOOLEAN;
ALTER TABLE events ADD COLUMN IF NOT EXISTS src_zone TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS dst_zone TEXT;
ALTER TABLE events ADD COLUMN IF NOT EXISTS boundary_violation BOOLEAN;
ALTER TABLE events ADD COLUMN IF NOT EXISTS approved_change BOOLEAN;

CREATE TABLE IF NOT EXISTS alerts(id BIGSERIAL PRIMARY KEY, created TIMESTAMPTZ, event_ts TIMESTAMPTZ, tenant TEXT, rule TEXT,
  rule_version TEXT, severity TEXT, summary TEXT, dkey TEXT, owner TEXT, step TEXT, status TEXT DEFAULT 'new',
  ack_at TIMESTAMPTZ, verdict TEXT, attack_id TEXT, source TEXT DEFAULT 'builtin', detail TEXT);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS detail TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolution TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS rule_version TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS acknowledged_by BIGINT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS acknowledged_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS verdict_by BIGINT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS verdict_at TIMESTAMPTZ;
CREATE UNIQUE INDEX IF NOT EXISTS users_id_tenant_uidx ON users(id, tenant);
DO $constraint$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_acknowledged_by_tenant_fk') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_acknowledged_by_tenant_fk
      FOREIGN KEY (acknowledged_by, tenant) REFERENCES users(id, tenant);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_verdict_by_tenant_fk') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_verdict_by_tenant_fk
      FOREIGN KEY (verdict_by, tenant) REFERENCES users(id, tenant);
  END IF;
END $constraint$;
CREATE UNIQUE INDEX IF NOT EXISTS alerts_id_tenant_uidx ON alerts(id, tenant);
CREATE INDEX IF NOT EXISTS alerts_tenant_id_idx ON alerts(tenant, id);

-- PR 12: which log source produced the alert (NULL = unattributed, e.g. older alerts or break-glass alerts).
-- The composite key makes an alert unable to name another hospital's log source.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS log_source_id BIGINT;
CREATE UNIQUE INDEX IF NOT EXISTS log_sources_id_tenant_uidx ON log_sources(id, tenant);
DO $alert_source$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_log_source_tenant_fk') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_log_source_tenant_fk
      FOREIGN KEY (log_source_id, tenant) REFERENCES log_sources(id, tenant);
  END IF;
END $alert_source$;

-- PR 12: standard analytical verdicts. Legacy labels (tp, fp, unclear) are migrated once; an unlabeled
-- alert keeps verdict NULL and is never stored under a label of its own.
UPDATE alerts SET verdict = CASE verdict WHEN 'tp' THEN 'true_positive_malicious'
                                         WHEN 'fp' THEN 'false_positive'
                                         WHEN 'unclear' THEN 'inconclusive' END
  WHERE verdict IN ('tp', 'fp', 'unclear');
DO $verdict_check$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_verdict_check') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_verdict_check
      CHECK (verdict IS NULL OR verdict IN ('true_positive_malicious', 'true_positive_benign',
                                            'false_positive', 'inconclusive'));
  END IF;
END $verdict_check$;

CREATE TABLE IF NOT EXISTS handoffs(id BIGSERIAL PRIMARY KEY, alert_id BIGINT, at TIMESTAMPTZ, from_owner TEXT,
  to_owner TEXT, note TEXT);
ALTER TABLE handoffs ADD COLUMN IF NOT EXISTS tenant TEXT;
CREATE INDEX IF NOT EXISTS ho_idx ON handoffs(alert_id);
CREATE INDEX IF NOT EXISTS handoffs_tenant_alert_id_idx ON handoffs(tenant, alert_id, id);

-- PR L: event, alert and handoff times are TIMESTAMPTZ. A database created before this holds them as UTC text
-- ('YYYY-MM-DDTHH:MM:SS', or with a zone). Each such column is converted once, in place. Text with no zone is read as
-- UTC, the same rule as scripts/partition_migrate.py. A column already converted is skipped, so this block is a no-op
-- on every later run. A value that cannot be read as a time stops the migration with an error; nothing is guessed.
DO $timestamptz$
DECLARE
  target record;
BEGIN
  FOR target IN SELECT * FROM (VALUES ('events', 'ts'), ('alerts', 'created'), ('alerts', 'event_ts'),
                                      ('alerts', 'ack_at'), ('handoffs', 'at')) AS t(table_name, column_name)
  LOOP
    IF EXISTS (SELECT 1 FROM information_schema.columns c
               WHERE c.table_schema = current_schema() AND c.table_name = target.table_name
                 AND c.column_name = target.column_name AND c.data_type = 'text') THEN
      EXECUTE format(
        'ALTER TABLE %I ALTER COLUMN %I TYPE TIMESTAMPTZ USING CASE WHEN %I ~ %L THEN %I::timestamptz '
        'ELSE %I::timestamp AT TIME ZONE ''UTC'' END',
        target.table_name, target.column_name, target.column_name, '(Z|[+-][0-9]{2}:?[0-9]{2})$',
        target.column_name, target.column_name);
    END IF;
  END LOOP;
END
$timestamptz$;

-- Response approvals record a human approval decision. They never execute an action themselves.
CREATE TABLE IF NOT EXISTS response_approvals(
  id BIGSERIAL PRIMARY KEY,
  tenant TEXT NOT NULL REFERENCES tenants(id),
  alert_id BIGINT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('isolate_host', 'disable_account', 'block_ip')),
  target TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  requested_by BIGINT NOT NULL,
  requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_by BIGINT,
  decided_at TIMESTAMPTZ,
  decision_note TEXT NOT NULL DEFAULT '',
  FOREIGN KEY (alert_id, tenant) REFERENCES alerts(id, tenant),
  FOREIGN KEY (requested_by, tenant) REFERENCES users(id, tenant),
  FOREIGN KEY (approved_by, tenant) REFERENCES users(id, tenant),
  CHECK (length(btrim(target)) BETWEEN 1 AND 200),
  CHECK (length(btrim(reason)) BETWEEN 1 AND 500),
  CHECK ((status = 'pending' AND approved_by IS NULL AND decided_at IS NULL)
      OR (status IN ('approved', 'rejected') AND approved_by IS NOT NULL AND decided_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS response_approvals_tenant_alert_idx ON response_approvals(tenant, alert_id, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS response_approvals_one_pending_idx
  ON response_approvals(alert_id, action, target) WHERE status = 'pending';

-- 3. Request context helpers. The app sets these with set_config(..., true), which is transaction-local:
--    they vanish at COMMIT or ROLLBACK, so a pooled connection never carries one request's context into
--    the next. An unset or empty value makes app_tenant() NULL, and NULL matches no row (fail closed).
CREATE OR REPLACE FUNCTION app_tenant() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT COALESCE(NULLIF(current_setting('app.current_tenant_id', true), ''),
                        NULLIF(current_setting('app.tenant_id', true), '')) $$;
CREATE OR REPLACE FUNCTION app_role() RETURNS text LANGUAGE sql STABLE
  AS $$ SELECT COALESCE(NULLIF(current_setting('app.current_actor_role', true), ''),
                        NULLIF(current_setting('app.role', true), '')) $$;
CREATE OR REPLACE FUNCTION app_actor_id() RETURNS bigint LANGUAGE sql STABLE
  AS $$ SELECT COALESCE(NULLIF(current_setting('app.current_actor_id', true), ''),
                        NULLIF(current_setting('app.actor_id', true), ''))::bigint $$;

-- Is there an unrevoked, unexpired break-glass grant for this actor and this hospital? SECURITY DEFINER so
-- that the check does not depend on the caller's row access to break_glass_grants.
CREATE OR REPLACE FUNCTION break_glass_active(p_tenant text) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT p_tenant IS NOT NULL AND EXISTS (
    SELECT 1 FROM break_glass_grants g
    WHERE g.tenant_id = p_tenant AND g.vendor_actor_id = app_actor_id()
      AND g.approved_at IS NOT NULL AND g.revoked_at IS NULL AND g.expires_at > now())
$$;

CREATE OR REPLACE FUNCTION break_glass_scope_active(p_tenant text, p_scope text) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT p_tenant IS NOT NULL AND EXISTS (
    SELECT 1 FROM break_glass_grants g
    WHERE g.tenant_id = p_tenant AND g.vendor_actor_id = app_actor_id()
      AND g.scope = p_scope AND g.approved_at IS NOT NULL
      AND g.revoked_at IS NULL AND g.expires_at > now())
$$;

-- Lookups that must run before any tenant is known (login, session check, ingest key check).
-- They return one narrow row and run as the owner, so they are the only reads that cross tenants.
CREATE OR REPLACE FUNCTION auth_user_for_login(p_tenant text, p_username text)
  RETURNS TABLE(user_id bigint, user_tenant text, user_role text, user_account_type text,
                user_password_hash text, user_status text, user_is_active boolean, user_token_version integer)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.id, u.tenant, u.role, u.account_type, u.password_hash, u.status, u.is_active, u.token_version
  FROM users u
  WHERE u.username = p_username AND (
    (u.tenant = p_tenant AND u.role <> 'vendor_admin')
    OR (p_tenant = 'platform' AND u.role = 'vendor_admin' AND u.tenant IS NULL))
$$;

CREATE OR REPLACE FUNCTION auth_session(p_token_hash text)
  RETURNS TABLE(user_id bigint, user_tenant text, user_role text, user_name text, user_status text,
                user_account_type text, user_is_active boolean, session_token_version integer,
                user_token_version integer)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.id, u.tenant, u.role, u.username, u.status, u.account_type, u.is_active,
         s.token_version, u.token_version
  FROM sessions s JOIN users u ON u.id = s.user_id
  WHERE s.token_hash = p_token_hash AND s.expires_at > now()
    AND s.token_version = u.token_version AND u.is_active
$$;

CREATE OR REPLACE FUNCTION auth_ingest_key(p_key_hash text)
  RETURNS TABLE(key_id bigint, key_tenant text, key_log_source_id bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT k.id, k.tenant, k.log_source_id
  FROM ingest_keys k JOIN log_sources ls ON ls.id = k.log_source_id
  WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
    AND ls.disabled_at IS NULL AND ls.tenant = k.tenant
$$;

REVOKE ALL ON FUNCTION auth_user_for_login(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_session(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_ingest_key(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION break_glass_active(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION break_glass_scope_active(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_user_for_login(text, text) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_session(text) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_ingest_key(text) TO soc_app;
GRANT EXECUTE ON FUNCTION break_glass_active(text) TO soc_app;
GRANT EXECUTE ON FUNCTION break_glass_scope_active(text, text) TO soc_app;

-- 4. Row-level security. ENABLE turns RLS on, FORCE makes it apply to the table owner too.
--    Each policy is dropped and created again, so a changed policy takes effect on the next deploy.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenants_read ON tenants;
CREATE POLICY tenants_read ON tenants FOR SELECT
  USING (id = app_tenant() OR app_role() = 'vendor_admin');
DROP POLICY IF EXISTS tenants_create ON tenants;
CREATE POLICY tenants_create ON tenants FOR INSERT
  WITH CHECK (app_role() = 'vendor_admin');
DROP POLICY IF EXISTS tenants_update ON tenants;
CREATE POLICY tenants_update ON tenants FOR UPDATE
  USING (id = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (id = app_tenant() AND app_role() = 'hospital_admin');

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS users_read ON users;
CREATE POLICY users_read ON users FOR SELECT
  USING (tenant = app_tenant() AND app_role() = 'hospital_admin');
DROP POLICY IF EXISTS users_write ON users;
CREATE POLICY users_write ON users FOR ALL
  USING (tenant = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (tenant = app_tenant() AND app_role() = 'hospital_admin');

ALTER TABLE log_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE log_sources FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS log_sources_read ON log_sources;
CREATE POLICY log_sources_read ON log_sources FOR SELECT
  USING (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer'));
DROP POLICY IF EXISTS log_sources_write ON log_sources;
CREATE POLICY log_sources_write ON log_sources FOR ALL
  USING (tenant = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (tenant = app_tenant() AND app_role() = 'hospital_admin');

ALTER TABLE ingest_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ingest_keys_admin ON ingest_keys;
CREATE POLICY ingest_keys_admin ON ingest_keys FOR ALL
  USING (tenant = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (tenant = app_tenant() AND app_role() = 'hospital_admin');

-- Hospital data. Reads: hospital roles and the ingest key (which needs its own tenant's history for
-- detection). A vendor admin reads only with an active break-glass grant. Nobody updates or deletes events.
ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS events_read ON events;
CREATE POLICY events_read ON events FOR SELECT
  USING (tenant = app_tenant() AND (
    app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer', 'ingest')
    OR (app_role() = 'vendor_admin' AND break_glass_scope_active(app_tenant(), 'events:read'))));
DROP POLICY IF EXISTS events_ingest ON events;
CREATE POLICY events_ingest ON events FOR INSERT
  WITH CHECK (tenant = app_tenant() AND app_role() = 'ingest');

ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS alerts_read ON alerts;
CREATE POLICY alerts_read ON alerts FOR SELECT
  USING (tenant = app_tenant() AND (
    app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer', 'ingest')
    OR (app_role() = 'vendor_admin' AND (break_glass_scope_active(app_tenant(), 'alerts:read')
      OR break_glass_scope_active(app_tenant(), 'metrics:read')))));
DROP POLICY IF EXISTS alerts_ingest ON alerts;
CREATE POLICY alerts_ingest ON alerts FOR INSERT
  WITH CHECK (tenant = app_tenant() AND app_role() = 'ingest');
DROP POLICY IF EXISTS alerts_break_glass_activation ON alerts;
CREATE POLICY alerts_break_glass_activation ON alerts FOR INSERT
  WITH CHECK (tenant = app_tenant() AND app_role() = 'hospital_admin'
      AND rule = 'VENDOR_BREAK_GLASS_ACTIVATED' AND severity = 'critical' AND source = 'security'
      AND dkey LIKE 'break-glass:%');
DROP POLICY IF EXISTS alerts_triage ON alerts;
CREATE POLICY alerts_triage ON alerts FOR UPDATE
  USING (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2'))
  WITH CHECK (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2'));

ALTER TABLE handoffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE handoffs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS handoffs_read ON handoffs;
CREATE POLICY handoffs_read ON handoffs FOR SELECT
  USING (tenant = app_tenant() AND (
    app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer')
    OR (app_role() = 'vendor_admin' AND (break_glass_scope_active(app_tenant(), 'handoffs:read')
      OR break_glass_scope_active(app_tenant(), 'alerts:read')))));
DROP POLICY IF EXISTS handoffs_write ON handoffs;
CREATE POLICY handoffs_write ON handoffs FOR INSERT
  WITH CHECK (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2'));

ALTER TABLE response_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_approvals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS response_approvals_read ON response_approvals;
CREATE POLICY response_approvals_read ON response_approvals FOR SELECT
  USING (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2'));
DROP POLICY IF EXISTS response_approvals_request ON response_approvals;
CREATE POLICY response_approvals_request ON response_approvals FOR INSERT
  WITH CHECK (tenant = app_tenant()
    AND app_role() IN ('hospital_admin', 'l1', 'l2')
    AND requested_by = app_actor_id()
    AND status = 'pending'
    AND approved_by IS NULL AND decided_at IS NULL);
DROP POLICY IF EXISTS response_approvals_decide ON response_approvals;
CREATE POLICY response_approvals_decide ON response_approvals FOR UPDATE
  USING (tenant = app_tenant()
    AND app_role() IN ('hospital_admin', 'l2')
    AND status = 'pending'
    AND requested_by <> app_actor_id())
  WITH CHECK (tenant = app_tenant()
    AND app_role() IN ('hospital_admin', 'l2')
    AND status IN ('approved', 'rejected')
    AND approved_by = app_actor_id()
    AND decided_at IS NOT NULL);

-- A session belongs to one user. The app only sees and changes its own sessions.
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sessions_own ON sessions;
CREATE POLICY sessions_own ON sessions FOR ALL
  USING (user_id = app_actor_id())
  WITH CHECK (user_id = app_actor_id());

-- Audit rows are written by the app and read by hospital admins. The app cannot change or delete them.
CREATE OR REPLACE FUNCTION reject_audit_event_mutation() RETURNS trigger
LANGUAGE plpgsql AS $audit$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = '55000';
END $audit$;
DROP TRIGGER IF EXISTS audit_events_no_update_delete ON audit_events;
CREATE TRIGGER audit_events_no_update_delete
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION reject_audit_event_mutation();
DROP TRIGGER IF EXISTS audit_events_no_truncate ON audit_events;
CREATE TRIGGER audit_events_no_truncate
  BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION reject_audit_event_mutation();

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_read ON audit_events;
CREATE POLICY audit_events_read ON audit_events FOR SELECT
  USING (tenant_id = app_tenant() AND app_role() = 'hospital_admin');
DROP POLICY IF EXISTS audit_events_insert ON audit_events;
CREATE POLICY audit_events_insert ON audit_events FOR INSERT
  WITH CHECK (tenant_id = app_tenant()
    AND actor_id IS NOT DISTINCT FROM app_actor_id()
    AND actor_role = app_role());

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_read ON audit_log;
CREATE POLICY audit_read ON audit_log FOR SELECT
  USING (tenant = app_tenant() AND app_role() = 'hospital_admin');
DROP POLICY IF EXISTS audit_write ON audit_log;
CREATE POLICY audit_write ON audit_log FOR INSERT
  WITH CHECK (tenant = app_tenant());

ALTER TABLE break_glass_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE break_glass_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS break_glass_read ON break_glass_grants;
CREATE POLICY break_glass_read ON break_glass_grants FOR SELECT
  USING ((vendor_actor_id = app_actor_id() AND app_role() = 'vendor_admin')
      OR (tenant_id = app_tenant() AND app_role() = 'hospital_admin'));
DROP POLICY IF EXISTS break_glass_request ON break_glass_grants;
CREATE POLICY break_glass_request ON break_glass_grants FOR INSERT
  WITH CHECK (vendor_actor_id = app_actor_id() AND app_role() = 'vendor_admin'
      AND approved_by IS NULL AND approved_at IS NULL AND revoked_at IS NULL);
DROP POLICY IF EXISTS break_glass_hospital_update ON break_glass_grants;
CREATE POLICY break_glass_hospital_update ON break_glass_grants FOR UPDATE
  USING (tenant_id = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (tenant_id = app_tenant() AND app_role() = 'hospital_admin');

-- 5. Grants. soc_app gets only what the app uses. No CREATE, no TRUNCATE, no DDL.
GRANT USAGE ON SCHEMA public TO soc_app;
GRANT SELECT, INSERT ON tenants TO soc_app;
GRANT UPDATE (name) ON tenants TO soc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, log_sources, ingest_keys, events, alerts, handoffs, sessions TO soc_app;
GRANT SELECT, INSERT ON audit_log TO soc_app;
REVOKE ALL ON audit_events FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM soc_app;
GRANT SELECT, INSERT ON audit_events TO soc_app;
GRANT SELECT, INSERT ON break_glass_grants TO soc_app;
GRANT UPDATE (approved_by, approved_at, expires_at, revoked_at, reviewed_by, reviewed_at)
  ON break_glass_grants TO soc_app;
GRANT SELECT, INSERT ON response_approvals TO soc_app;
GRANT UPDATE (status, approved_by, decided_at, decision_note) ON response_approvals TO soc_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO soc_app;

-- ===== PR 9: asset inventory, onboarding, intra-tenant handoffs, offboarding =====

-- Asset inventory (IEC 80001 / NIST CSF). Clinical equipment must be monitored agentlessly: no EDR agent and
-- no intrusive scan can run on a device that a patient depends on.
CREATE TABLE IF NOT EXISTS assets(
  asset_id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  device_name TEXT NOT NULL,
  ip_address TEXT NOT NULL DEFAULT '',
  mac_address TEXT NOT NULL DEFAULT '',
  department TEXT NOT NULL DEFAULT '',
  asset_class TEXT NOT NULL DEFAULT 'workstation',
  monitoring_mode TEXT NOT NULL
    CHECK (monitoring_mode IN ('edr_managed', 'agentless_medical', 'network_infra', 'unmanaged')),
  criticality TEXT NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
  last_seen_at TIMESTAMPTZ,
  created TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, device_name),
  CONSTRAINT assets_medical_is_agentless CHECK (
    asset_class NOT IN ('mri', 'ct', 'x_ray', 'ultrasound', 'ventilator', 'patient_monitor', 'infusion_pump')
    OR monitoring_mode = 'agentless_medical'));
CREATE INDEX IF NOT EXISTS assets_tenant_idx ON assets(tenant_id, asset_id);

-- Hospital lifecycle: active -> offboarding -> archived -> purged. Only the steps below are allowed.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'active';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS lifecycle_changed TEXT;
DO $lifecycle$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_lifecycle_check') THEN
    ALTER TABLE tenants ADD CONSTRAINT tenants_lifecycle_check
      CHECK (lifecycle_state IN ('active', 'offboarding', 'archived', 'purged'));
  END IF;
END $lifecycle$;

-- Ingest credentials: a short prefix for humans to recognise a key, and the hash for checking it. The raw key is
-- never stored. retire_after keeps a rotated key valid for an overlap window, then it stops on its own.
ALTER TABLE ingest_keys ADD COLUMN IF NOT EXISTS key_prefix TEXT NOT NULL DEFAULT '';
ALTER TABLE ingest_keys ADD COLUMN IF NOT EXISTS retire_after TIMESTAMPTZ;

-- Handoffs name real users (actor ids), not analyst name strings.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS owner_user_id BIGINT;
ALTER TABLE handoffs ADD COLUMN IF NOT EXISTS from_user_id BIGINT;
ALTER TABLE handoffs ADD COLUMN IF NOT EXISTS to_user_id BIGINT;
DO $owner_fk$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_owner_user_tenant_fk') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_owner_user_tenant_fk FOREIGN KEY (owner_user_id, tenant)
      REFERENCES users(id, tenant);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'handoffs_to_user_tenant_fk') THEN
    ALTER TABLE handoffs ADD CONSTRAINT handoffs_to_user_tenant_fk FOREIGN KEY (to_user_id, tenant)
      REFERENCES users(id, tenant);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'handoffs_from_user_tenant_fk') THEN
    ALTER TABLE handoffs ADD CONSTRAINT handoffs_from_user_tenant_fk FOREIGN KEY (from_user_id, tenant)
      REFERENCES users(id, tenant);
  END IF;
END $owner_fk$;

-- Who may own or receive an alert: an active hospital analyst (admin, L1 or L2) of that hospital.
CREATE OR REPLACE FUNCTION handoff_target_name(p_tenant text, p_user bigint) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.username FROM users u
  WHERE p_tenant IS NOT NULL AND u.id = p_user AND u.tenant = p_tenant
    AND u.is_active AND u.status = 'active' AND u.role IN ('hospital_admin', 'l1', 'l2')
    AND u.account_type = 'hospital_staff'
$$;

CREATE OR REPLACE FUNCTION handoff_target_active(p_tenant text, p_user bigint) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT handoff_target_name(p_tenant, p_user) IS NOT NULL
$$;

CREATE OR REPLACE FUNCTION hospital_analysts(p_tenant text)
  RETURNS TABLE(user_id bigint, username text, user_role text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.id, u.username, u.role FROM users u
  WHERE u.tenant = p_tenant AND u.is_active AND u.status = 'active'
    AND u.role IN ('hospital_admin', 'l1', 'l2') AND u.account_type = 'hospital_staff'
  ORDER BY u.id
$$;

-- The only way a hospital's lifecycle changes. The update is a compare-and-set on the current state.
CREATE OR REPLACE FUNCTION set_tenant_lifecycle(p_tenant text, p_from text, p_to text) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF p_tenant IS NULL OR p_tenant = 'platform' THEN
    RETURN false;
  END IF;
  IF (p_from, p_to) NOT IN (('active', 'offboarding'), ('offboarding', 'archived')) THEN
    RAISE EXCEPTION 'illegal lifecycle step % -> %', p_from, p_to;
  END IF;
  UPDATE tenants SET lifecycle_state = p_to,
    lifecycle_changed = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS')
    WHERE id = p_tenant AND lifecycle_state = p_from;
  RETURN FOUND;
END $$;

-- ---- PR 10/11: durable response jobs (the outbox) ---------------------------------------------------------
-- A response is one row from the moment it is requested. A disruptive one waits in 'pending_approval' until a
-- second person approves it (maker-checker), then becomes 'queued'. Workers claim queued rows (see below).
-- Alerts, owners, status and handoffs are never written here.
CREATE TABLE IF NOT EXISTS response_jobs(
  job_id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  alert_id BIGINT NOT NULL,
  action_type TEXT NOT NULL CHECK (action_type IN ('isolate_host', 'disable_account', 'block_ip')),
  risk_tier TEXT NOT NULL DEFAULT 'disruptive' CHECK (risk_tier IN ('read_only', 'disruptive')),
  playbook_id TEXT NOT NULL DEFAULT '',
  playbook_version TEXT NOT NULL DEFAULT '',
  playbook_digest TEXT NOT NULL DEFAULT '',
  target_asset_id BIGINT,
  target_host TEXT NOT NULL CHECK (length(btrim(target_host)) BETWEEN 1 AND 200),
  idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 120),
  status TEXT NOT NULL DEFAULT 'pending_approval'
    CHECK (status IN ('pending_approval', 'rejected', 'queued', 'running', 'succeeded', 'dead')),
  requested_by BIGINT NOT NULL,
  approved_by BIGINT,
  approved_at TIMESTAMPTZ,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 20),
  next_run_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_by TEXT,
  lease_expires_at TIMESTAMPTZ,
  result JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(result) = 'object'),
  errors JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(errors) = 'array'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (alert_id, tenant_id) REFERENCES alerts(id, tenant),
  FOREIGN KEY (requested_by, tenant_id) REFERENCES users(id, tenant),
  FOREIGN KEY (approved_by, tenant_id) REFERENCES users(id, tenant),
  CHECK ((status = 'running') = (locked_by IS NOT NULL AND lease_expires_at IS NOT NULL)),
  CHECK (approved_by IS NULL OR approved_by <> requested_by),
  CHECK (status <> 'pending_approval' OR approved_by IS NULL),
  CHECK (status NOT IN ('queued', 'running', 'succeeded', 'dead') OR risk_tier = 'read_only' OR approved_by IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS response_jobs_due_idx ON response_jobs(next_run_at)
  WHERE status IN ('queued', 'running');

ALTER TABLE response_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE response_jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS response_jobs_read ON response_jobs;
CREATE POLICY response_jobs_read ON response_jobs FOR SELECT
  USING (tenant_id = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer'));
-- Requesting: any analyst role, in their own hospital, as themselves. A disruptive job starts pending.
DROP POLICY IF EXISTS response_jobs_request ON response_jobs;
CREATE POLICY response_jobs_request ON response_jobs FOR INSERT
  WITH CHECK (tenant_id = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2')
    AND attempts = 0 AND requested_by = app_actor_id() AND approved_by IS NULL AND approved_at IS NULL
    AND (status = 'pending_approval' OR (status = 'queued' AND risk_tier = 'read_only')));
-- Deciding: a hospital admin or an L2 analyst, never the requester (maker-checker). Only two outcomes exist.
DROP POLICY IF EXISTS response_jobs_decide ON response_jobs;
CREATE POLICY response_jobs_decide ON response_jobs FOR UPDATE
  USING (tenant_id = app_tenant() AND app_role() IN ('hospital_admin', 'l2')
    AND status = 'pending_approval' AND requested_by <> app_actor_id())
  WITH CHECK (tenant_id = app_tenant() AND app_role() IN ('hospital_admin', 'l2')
    AND ((status = 'queued' AND approved_by = app_actor_id() AND approved_at IS NOT NULL
          AND requested_by <> approved_by)
      OR (status = 'rejected' AND approved_by IS NULL)));

GRANT SELECT, INSERT ON response_jobs TO soc_app;
GRANT UPDATE (status, approved_by, approved_at, updated_at) ON response_jobs TO soc_app;
GRANT USAGE, SELECT ON SEQUENCE response_jobs_job_id_seq TO soc_app;

-- Row counts of everything a hospital holds. Used by the export hook and returned by the purge.
CREATE OR REPLACE FUNCTION tenant_export_counts(p_tenant text) RETURNS jsonb
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT jsonb_build_object(
    'events', (SELECT count(*) FROM events WHERE tenant = p_tenant),
    'alerts', (SELECT count(*) FROM alerts WHERE tenant = p_tenant),
    'handoffs', (SELECT count(*) FROM handoffs WHERE tenant = p_tenant),
    'response_approvals', (SELECT count(*) FROM response_approvals WHERE tenant = p_tenant),
    'response_jobs', (SELECT count(*) FROM response_jobs WHERE tenant_id = p_tenant),
    'assets', (SELECT count(*) FROM assets WHERE tenant_id = p_tenant),
    'log_sources', (SELECT count(*) FROM log_sources WHERE tenant = p_tenant),
    'ingest_keys', (SELECT count(*) FROM ingest_keys WHERE tenant = p_tenant),
    'users', (SELECT count(*) FROM users WHERE tenant = p_tenant))
$$;

-- Purge an archived hospital. Operational data is deleted. Users are deactivated and their personal fields are
-- replaced, because audit rows point at them. Audit rows and the tenant row stay, so the record of what happened remains.
CREATE OR REPLACE FUNCTION purge_tenant_data(p_tenant text) RETURNS jsonb
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE before_counts jsonb;
BEGIN
  IF p_tenant IS NULL OR p_tenant = 'platform' THEN
    RAISE EXCEPTION 'this tenant cannot be purged';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM tenants WHERE id = p_tenant AND lifecycle_state = 'archived') THEN
    RAISE EXCEPTION 'tenant must be archived before it is purged';
  END IF;
  before_counts := tenant_export_counts(p_tenant);
  DELETE FROM response_jobs WHERE tenant_id = p_tenant;
  DELETE FROM response_approvals WHERE tenant = p_tenant;
  DELETE FROM handoffs WHERE tenant = p_tenant;
  DELETE FROM alerts WHERE tenant = p_tenant;
  DELETE FROM events WHERE tenant = p_tenant;
  DELETE FROM assets WHERE tenant_id = p_tenant;
  DELETE FROM ingest_rate WHERE tenant_id = p_tenant;  -- before log_sources: its foreign key refers to them
  DELETE FROM ingest_keys WHERE tenant = p_tenant;
  DELETE FROM log_sources WHERE tenant = p_tenant;
  DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE tenant = p_tenant);
  UPDATE users SET username = 'purged-' || id::text, email = 'purged+' || id::text || '@invalid.local',
    is_active = FALSE, status = 'disabled', token_version = token_version + 1, password_hash = 'purged'
    WHERE tenant = p_tenant;
  UPDATE tenants SET lifecycle_state = 'purged',
    lifecycle_changed = to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS')
    WHERE id = p_tenant;
  RETURN before_counts;
END $$;

-- Ingest keys stop when their hospital is not active, and a rotated key stops after its overlap window.
CREATE OR REPLACE FUNCTION auth_ingest_key(p_key_hash text)
  RETURNS TABLE(key_id bigint, key_tenant text, key_log_source_id bigint)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT k.id, k.tenant, k.log_source_id
  FROM ingest_keys k
  JOIN log_sources ls ON ls.id = k.log_source_id
  JOIN tenants t ON t.id = k.tenant
  WHERE k.key_hash = p_key_hash AND k.revoked_at IS NULL
    AND (k.retire_after IS NULL OR k.retire_after > now())
    AND ls.disabled_at IS NULL AND ls.tenant = k.tenant AND t.lifecycle_state = 'active'
$$;

-- Why a presented ingest key was refused, for the audit trail. Matches only a key that auth_ingest_key refuses for a
-- stored reason. It returns ids and a reason, never key material. The runtime role cannot see other tenants' keys, so
-- the lookup runs with the owner's rights.
CREATE OR REPLACE FUNCTION ingest_key_denial(p_key_hash text)
  RETURNS TABLE(key_id bigint, key_tenant text, key_log_source_id bigint, reason text)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT k.id, k.tenant, k.log_source_id,
         CASE WHEN k.revoked_at IS NOT NULL THEN 'revoked'
              WHEN k.retire_after IS NOT NULL AND k.retire_after <= now() THEN 'retired'
              WHEN ls.disabled_at IS NOT NULL THEN 'source_disabled'
              ELSE 'tenant_inactive' END
  FROM ingest_keys k
  JOIN log_sources ls ON ls.id = k.log_source_id
  JOIN tenants t ON t.id = k.tenant
  WHERE k.key_hash = p_key_hash AND ls.tenant = k.tenant
    AND (k.revoked_at IS NOT NULL OR (k.retire_after IS NOT NULL AND k.retire_after <= now())
         OR ls.disabled_at IS NOT NULL OR t.lifecycle_state IS DISTINCT FROM 'active')
$$;

-- Has this tenant and source address already had an ingest denial in the last 10 minutes? Used to cap audit writes, so
-- a flood of refused requests from one address writes one record per window. Returns a boolean only.
CREATE OR REPLACE FUNCTION ingest_auth_failure_recent(p_tenant text, p_source_ip text)
  RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT EXISTS (SELECT 1 FROM audit_events
    WHERE action = 'ingest.auth_failed' AND tenant_id = p_tenant
      AND source_ip IS NOT DISTINCT FROM p_source_ip
      AND occurred_at > now() - interval '10 minutes')
$$;

REVOKE ALL ON FUNCTION ingest_key_denial(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION ingest_auth_failure_recent(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ingest_key_denial(text) TO soc_app;
GRANT EXECUTE ON FUNCTION ingest_auth_failure_recent(text, text) TO soc_app;

-- Row-level security for the new and changed tables.
ALTER TABLE assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE assets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS assets_read ON assets;
CREATE POLICY assets_read ON assets FOR SELECT
  USING (tenant_id = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2', 'viewer'));
DROP POLICY IF EXISTS assets_admin ON assets;
CREATE POLICY assets_admin ON assets FOR ALL
  USING (tenant_id = app_tenant() AND app_role() = 'hospital_admin')
  WITH CHECK (tenant_id = app_tenant() AND app_role() = 'hospital_admin');

-- A handoff is written by the acting analyst, to an active analyst of the same hospital.
DROP POLICY IF EXISTS handoffs_write ON handoffs;
CREATE POLICY handoffs_write ON handoffs FOR INSERT
  WITH CHECK (tenant = app_tenant() AND app_role() IN ('hospital_admin', 'l1', 'l2')
    AND from_user_id = app_actor_id() AND handoff_target_active(app_tenant(), to_user_id));

GRANT SELECT, INSERT, UPDATE, DELETE ON assets TO soc_app;
-- The blanket sequence grant above runs before this table exists, so grant its sequence explicitly.
GRANT USAGE, SELECT ON SEQUENCE assets_asset_id_seq TO soc_app;
REVOKE ALL ON FUNCTION handoff_target_name(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION handoff_target_active(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION hospital_analysts(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION set_tenant_lifecycle(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION tenant_export_counts(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION purge_tenant_data(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION handoff_target_name(text, bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION handoff_target_active(text, bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION hospital_analysts(text) TO soc_app;
GRANT EXECUTE ON FUNCTION set_tenant_lifecycle(text, text, text) TO soc_app;
GRANT EXECUTE ON FUNCTION tenant_export_counts(text) TO soc_app;
GRANT EXECUTE ON FUNCTION purge_tenant_data(text) TO soc_app;

-- Whether a hospital's records were exported. Archive and purge require it. The vendor cannot read audit rows
-- directly (they are visible to the hospital admin only), so this check runs with the owner's rights.
CREATE OR REPLACE FUNCTION tenant_exported(p_tenant text) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = p_tenant AND action = 'tenant.export')
$$;
REVOKE ALL ON FUNCTION tenant_exported(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tenant_exported(text) TO soc_app;


-- Claim up to p_limit due jobs for one worker. A job is due when it is queued and its time has come, or when it is
-- running under a lease that has expired (the worker crashed). A crashed job that has used its last attempt is
-- dead-lettered instead of retried forever. Each claim writes its audit row in the same transaction.
CREATE OR REPLACE FUNCTION claim_response_jobs(p_worker text, p_limit integer, p_lease_seconds integer)
  RETURNS SETOF response_jobs
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE j response_jobs%ROWTYPE;
BEGIN
  IF p_worker IS NULL OR length(p_worker) NOT BETWEEN 1 AND 120 THEN
    RAISE EXCEPTION 'worker id must be 1 to 120 characters' USING ERRCODE = '22023';
  END IF;
  IF p_limit NOT BETWEEN 1 AND 100 THEN
    RAISE EXCEPTION 'limit must be 1 to 100' USING ERRCODE = '22023';
  END IF;
  IF p_lease_seconds NOT BETWEEN 5 AND 3600 THEN
    RAISE EXCEPTION 'lease must be 5 to 3600 seconds' USING ERRCODE = '22023';
  END IF;
  UPDATE response_jobs SET status = 'dead', locked_by = NULL, lease_expires_at = NULL, updated_at = now(),
    errors = errors || jsonb_build_array(jsonb_build_object('at', now(), 'error', 'lease expired after the last attempt'))
  WHERE status = 'running' AND lease_expires_at < now() AND attempts >= max_attempts;
  FOR j IN
    UPDATE response_jobs SET status = 'running', locked_by = p_worker,
      lease_expires_at = now() + make_interval(secs => p_lease_seconds),
      attempts = response_jobs.attempts + 1, updated_at = now()
    WHERE job_id IN (
      SELECT c.job_id FROM response_jobs c
      WHERE (c.status = 'queued' AND c.next_run_at <= now())
         OR (c.status = 'running' AND c.lease_expires_at < now())
      ORDER BY c.next_run_at, c.job_id
      LIMIT p_limit
      FOR UPDATE SKIP LOCKED)
    RETURNING response_jobs.*
  LOOP
    INSERT INTO audit_events(tenant_id, actor_id, actor_role, auth_context, action, resource_type, resource_id,
      resource_classification, outcome, metadata, request_id)
    VALUES (j.tenant_id, NULL, 'worker', 'system', 'response_job.start', 'response_job', j.job_id::text,
      'security_event', 'allow',
      jsonb_build_object('attempt', j.attempts, 'action_type', j.action_type,
        'playbook_id', j.playbook_id, 'playbook_version', j.playbook_version),
      'response-job-' || j.job_id || '-start-' || j.attempts);
    RETURN NEXT j;
  END LOOP;
  RETURN;
END $$;

-- Record one attempt's outcome, with its audit row, in one transaction. Only the worker that holds the job's lease may
-- write it; if the lease was taken over the call returns 'lost_lease' and changes nothing.
-- outcome: succeeded | retry (back off, dead-letter when out of attempts) | dead (permanent) | defer (not run here;
-- the attempt is not counted).
CREATE OR REPLACE FUNCTION finish_response_job(p_job bigint, p_worker text, p_outcome text, p_result jsonb,
    p_error text, p_retry_seconds integer)
  RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE r response_jobs%ROWTYPE;
  err jsonb := NULL;
  final_status text;
BEGIN
  IF p_outcome NOT IN ('succeeded', 'retry', 'dead', 'defer') THEN
    RAISE EXCEPTION 'unknown outcome' USING ERRCODE = '22023';
  END IF;
  SELECT * INTO r FROM response_jobs
    WHERE job_id = p_job AND status = 'running' AND locked_by = p_worker AND lease_expires_at >= now()
    FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'lost_lease';
  END IF;
  IF p_error IS NOT NULL THEN
    err := jsonb_build_array(jsonb_build_object('at', now(), 'error', left(p_error, 300)));
  END IF;
  IF p_outcome = 'succeeded' THEN
    UPDATE response_jobs SET status = 'succeeded', result = COALESCE(p_result, '{}'::jsonb), locked_by = NULL,
      lease_expires_at = NULL, updated_at = now() WHERE job_id = p_job;
  ELSIF p_outcome = 'retry' AND r.attempts < r.max_attempts THEN
    UPDATE response_jobs SET status = 'queued', locked_by = NULL, lease_expires_at = NULL,
      next_run_at = now() + make_interval(secs => GREATEST(p_retry_seconds, 1)),
      errors = errors || COALESCE(err, '[]'::jsonb), updated_at = now() WHERE job_id = p_job;
  ELSIF p_outcome = 'defer' THEN
    UPDATE response_jobs SET status = 'queued', locked_by = NULL, lease_expires_at = NULL,
      next_run_at = now() + make_interval(secs => GREATEST(p_retry_seconds, 1)),
      attempts = GREATEST(attempts - 1, 0), updated_at = now() WHERE job_id = p_job;
  ELSE
    UPDATE response_jobs SET status = 'dead', locked_by = NULL, lease_expires_at = NULL,
      errors = errors || COALESCE(err, '[]'::jsonb), updated_at = now() WHERE job_id = p_job;
  END IF;
  SELECT status INTO final_status FROM response_jobs WHERE job_id = p_job;
  INSERT INTO audit_events(tenant_id, actor_id, actor_role, auth_context, action, resource_type, resource_id,
    resource_classification, outcome, metadata, request_id)
  VALUES (r.tenant_id, NULL, 'worker', 'system', 'response_job.finish', 'response_job', p_job::text,
    'security_event', CASE WHEN p_outcome = 'succeeded' THEN 'allow' ELSE 'error' END,
    jsonb_build_object('result', p_outcome, 'status', final_status, 'attempt', r.attempts),
    'response-job-' || p_job || '-finish-' || r.attempts);
  RETURN 'ok';
END $$;

-- The asset a job targets, resolved inside the job's own hospital. Used by the executor before it runs anything, so
-- the check cannot be skipped and never sees another hospital's inventory. Returns NULL when nothing matches.
CREATE OR REPLACE FUNCTION resolve_job_target(p_job bigint) RETURNS jsonb
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT CASE WHEN count(a.asset_id) = 0 THEN NULL ELSE jsonb_build_object(
    'asset_id', min(a.asset_id),
    'device_name', min(a.device_name),
    'medical', bool_or(a.asset_class IN ('mri', 'ct', 'x_ray', 'ultrasound', 'ventilator', 'patient_monitor', 'infusion_pump')
      OR a.monitoring_mode = 'agentless_medical')) END
  FROM response_jobs j
  LEFT JOIN assets a ON a.tenant_id = j.tenant_id AND (a.device_name = j.target_host OR a.ip_address = j.target_host)
  WHERE j.job_id = p_job
$$;

REVOKE ALL ON FUNCTION claim_response_jobs(text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION finish_response_job(bigint, text, text, jsonb, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION resolve_job_target(bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_response_jobs(text, integer, integer) TO soc_app;
GRANT EXECUTE ON FUNCTION finish_response_job(bigint, text, text, jsonb, text, integer) TO soc_app;
GRANT EXECUTE ON FUNCTION resolve_job_target(bigint) TO soc_app;

-- ---- PR 13: time partitions, 180-day retention, ingest rate windows -----------------------------------------------
-- events and audit_events are monthly range partitions on occurred_at. Retention never deletes rows: it drops whole
-- partitions once they end before the cutoff, so every row newer than the cutoff is kept. CERT-In Directions 2022
-- require logs to be kept at least 180 days. The retention floor below is enforced in the database too.
CREATE TABLE IF NOT EXISTS partition_catalog(
  parent TEXT NOT NULL CHECK (parent IN ('events', 'audit_events')),
  partition_name TEXT PRIMARY KEY,
  range_start TIMESTAMPTZ NOT NULL,
  range_end TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  dropped_at TIMESTAMPTZ,
  dropped_rows BIGINT);

-- Creates monthly partitions from the start of the retention window (or from p_from when earlier) through two months
-- ahead. Idempotent. Skips a parent that is not partitioned yet (a legacy database; see scripts/partition_migrate.py).
CREATE OR REPLACE FUNCTION ensure_time_partitions(p_from timestamptz DEFAULT NULL) RETURNS integer
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  parent text;
  m timestamptz;
  first_m timestamptz := date_trunc('month', now() - interval '200 days');
  last_m timestamptz := date_trunc('month', now()) + interval '3 months';
  pname text;
  made integer := 0;
BEGIN
  IF p_from IS NOT NULL AND date_trunc('month', p_from) < first_m THEN
    first_m := date_trunc('month', p_from);
  END IF;
  FOREACH parent IN ARRAY ARRAY['events', 'audit_events'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = parent AND relkind = 'p') THEN
      RAISE NOTICE 'skipping partitions for %: the table is not partitioned yet', parent;
      CONTINUE;
    END IF;
    m := first_m;
    WHILE m < last_m LOOP
      pname := parent || '_p' || to_char(m, 'YYYYMM');
      IF to_regclass('public.' || pname) IS NULL THEN
        EXECUTE format('CREATE TABLE public.%I PARTITION OF public.%I FOR VALUES FROM (%L) TO (%L)',
                       pname, parent, m, m + interval '1 month');
        INSERT INTO partition_catalog(parent, partition_name, range_start, range_end)
          VALUES (parent, pname, m, m + interval '1 month') ON CONFLICT (partition_name) DO NOTHING;
        made := made + 1;
      END IF;
      m := m + interval '1 month';
    END LOOP;
  END LOOP;
  RETURN made;
END $$;

-- Drops every catalogued partition that ends at or before now() - p_retention_days, and prunes ingest rate windows
-- older than two days. Refuses any retention below 180 days. Returns each dropped partition and its row count.
CREATE OR REPLACE FUNCTION drop_expired_partitions(p_retention_days integer DEFAULT 180)
  RETURNS TABLE(partition_name text, rows_dropped bigint)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public SET timezone = 'UTC' AS $$
DECLARE
  r record;
  n bigint;
  cutoff timestamptz;
BEGIN
  IF p_retention_days IS NULL OR p_retention_days < 180 THEN
    RAISE EXCEPTION 'retention must be at least 180 days (CERT-In)' USING ERRCODE = '22023';
  END IF;
  cutoff := now() - make_interval(days => p_retention_days);
  FOR r IN SELECT c.partition_name AS pname, c.range_end FROM partition_catalog c
           WHERE c.dropped_at IS NULL AND c.range_end <= cutoff ORDER BY c.range_end LOOP
    EXECUTE format('SELECT count(*) FROM public.%I', r.pname) INTO n;
    EXECUTE format('DROP TABLE public.%I', r.pname);
    UPDATE partition_catalog c SET dropped_at = now(), dropped_rows = n WHERE c.partition_name = r.pname;
    partition_name := r.pname;
    rows_dropped := n;
    RETURN NEXT;
  END LOOP;
  DELETE FROM ingest_rate WHERE window_start < now() - interval '2 days';
  RETURN;
END $$;

-- Ingest quota per (tenant, log source) and minute. Written by the app in the same transaction as the ingest, so one
-- noisy source cannot use another hospital's quota. The row lock is per window.
CREATE TABLE IF NOT EXISTS ingest_rate(
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  log_source_id BIGINT NOT NULL DEFAULT 0,
  window_start TIMESTAMPTZ NOT NULL,
  events BIGINT NOT NULL DEFAULT 0 CHECK (events >= 0),
  payload_bytes BIGINT NOT NULL DEFAULT 0 CHECK (payload_bytes >= 0),
  PRIMARY KEY (tenant_id, log_source_id, window_start));
ALTER TABLE ingest_rate ENABLE ROW LEVEL SECURITY;
ALTER TABLE ingest_rate FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS ingest_rate_tenant ON ingest_rate;
CREATE POLICY ingest_rate_tenant ON ingest_rate FOR ALL
  USING (tenant_id = app_tenant()) WITH CHECK (tenant_id = app_tenant());
-- A quota window must belong to a log source of the same hospital. The window is a transient counter (pruned after two
-- days), so one that points at no such source is dropped before the constraint is added. The default 0 is not a source
-- id, so it goes: a write without a source fails here instead of against some other row.
ALTER TABLE ingest_rate ALTER COLUMN log_source_id DROP DEFAULT;
DO $ingest_rate_fk$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'ingest_rate_log_source_tenant_fk') THEN
    DELETE FROM ingest_rate r WHERE NOT EXISTS (
      SELECT 1 FROM log_sources s WHERE s.id = r.log_source_id AND s.tenant = r.tenant_id);
    ALTER TABLE ingest_rate ADD CONSTRAINT ingest_rate_log_source_tenant_fk
      FOREIGN KEY (log_source_id, tenant_id) REFERENCES log_sources(id, tenant);
  END IF;
END $ingest_rate_fk$;

REVOKE ALL ON ingest_rate FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON ingest_rate TO soc_app;
REVOKE ALL ON FUNCTION ensure_time_partitions(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION drop_expired_partitions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_time_partitions(timestamptz) TO soc_app;
GRANT EXECUTE ON FUNCTION drop_expired_partitions(integer) TO soc_app;

-- PR 14: TOTP MFA state, account lockout and login rate limits. The runtime role never updates these columns
-- directly. Every read and write goes through a SECURITY DEFINER function, which runs as the owner.
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_counter BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0
  CHECK (failed_login_attempts >= 0);
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;

-- One row per (source address, tenant, username): a fixed window, counted on every attempt.
CREATE TABLE IF NOT EXISTS login_rate(ip TEXT NOT NULL, tenant TEXT NOT NULL, username TEXT NOT NULL,
  window_start TIMESTAMPTZ NOT NULL, attempts INTEGER NOT NULL CHECK (attempts >= 0),
  PRIMARY KEY (ip, tenant, username));

CREATE OR REPLACE FUNCTION auth_login_rate_spend(p_ip text, p_tenant text, p_username text,
                                                 p_limit integer, p_window_seconds integer)
  RETURNS TABLE(allowed boolean, retry_after integer)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  w timestamptz;
BEGIN
  INSERT INTO login_rate AS l(ip, tenant, username, window_start, attempts)
  VALUES (p_ip, p_tenant, p_username, now(), 1)
  ON CONFLICT (ip, tenant, username) DO UPDATE
    SET window_start = CASE WHEN l.window_start <= now() - make_interval(secs => p_window_seconds)
                            THEN now() ELSE l.window_start END,
        attempts = CASE WHEN l.window_start <= now() - make_interval(secs => p_window_seconds)
                        THEN 1 ELSE l.attempts + 1 END
    WHERE l.window_start <= now() - make_interval(secs => p_window_seconds) OR l.attempts < p_limit;
  IF FOUND THEN
    RETURN QUERY SELECT true, 0;
    RETURN;
  END IF;
  SELECT l.window_start INTO w FROM login_rate l
    WHERE l.ip = p_ip AND l.tenant = p_tenant AND l.username = p_username;
  RETURN QUERY SELECT false,
    greatest(1, ceil(extract(epoch FROM (w + make_interval(secs => p_window_seconds) - now())))::integer);
END
$$;

CREATE OR REPLACE FUNCTION auth_user_security(p_user_id bigint)
  RETURNS TABLE(mfa_enabled boolean, mfa_secret_enc text, mfa_last_counter bigint, locked boolean,
                lock_seconds integer)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.mfa_enabled, u.mfa_secret_enc, u.mfa_last_counter,
         (u.locked_until IS NOT NULL AND u.locked_until > now()),
         greatest(0, ceil(extract(epoch FROM (u.locked_until - now())))::integer)
  FROM users u WHERE u.id = p_user_id
$$;

-- Counts one failure. The fifth consecutive failure locks the account and resets the count.
CREATE OR REPLACE FUNCTION auth_login_failed(p_user_id bigint, p_max integer, p_lock_seconds integer)
  RETURNS TABLE(locked boolean, failed integer)
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  RETURN QUERY
  UPDATE users u SET
    failed_login_attempts = CASE WHEN u.failed_login_attempts + 1 >= p_max THEN 0
                                 ELSE u.failed_login_attempts + 1 END,
    locked_until = CASE WHEN u.failed_login_attempts + 1 >= p_max
                        THEN now() + make_interval(secs => p_lock_seconds) ELSE u.locked_until END
  WHERE u.id = p_user_id
  RETURNING (u.locked_until IS NOT NULL AND u.locked_until > now()), u.failed_login_attempts;
END
$$;

CREATE OR REPLACE FUNCTION auth_login_succeeded(p_user_id bigint) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE users SET failed_login_attempts = 0, locked_until = NULL
  WHERE id = p_user_id AND (failed_login_attempts <> 0 OR locked_until IS NOT NULL)
$$;

-- Anti-replay: a time step is accepted once. The update is atomic, so two concurrent requests cannot both win.
CREATE OR REPLACE FUNCTION auth_mfa_consume(p_user_id bigint, p_step bigint) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE users SET mfa_last_counter = p_step
    WHERE id = p_user_id AND mfa_enabled AND (mfa_last_counter IS NULL OR mfa_last_counter < p_step)
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done)
$$;

-- Stores a pending (not yet confirmed) secret. Refused once MFA is on, so a stolen session cannot reset it.
CREATE OR REPLACE FUNCTION auth_mfa_store_pending(p_user_id bigint, p_secret_enc text) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE users SET mfa_secret_enc = p_secret_enc, mfa_last_counter = NULL
    WHERE id = p_user_id AND NOT mfa_enabled RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done)
$$;

CREATE OR REPLACE FUNCTION auth_mfa_enable(p_user_id bigint, p_step bigint) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE users SET mfa_enabled = TRUE, mfa_last_counter = p_step
    WHERE id = p_user_id AND NOT mfa_enabled AND mfa_secret_enc IS NOT NULL
      AND (mfa_last_counter IS NULL OR mfa_last_counter < p_step)
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done)
$$;

-- PR H: self-service MFA disable and admin or owner reset. The runtime role never writes MFA columns directly.
CREATE OR REPLACE FUNCTION auth_password_hash(p_user_id bigint) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT password_hash FROM users WHERE id = p_user_id
$$;

-- Self-service disable. The caller has already proved the password and a fresh code. The step is recorded, so the same
-- code cannot turn MFA off after it was used. Disabling does not end the caller's own session.
CREATE OR REPLACE FUNCTION auth_mfa_disable(p_user_id bigint, p_step bigint) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE users SET mfa_enabled = FALSE, mfa_secret_enc = NULL, mfa_last_counter = p_step
    WHERE id = p_user_id AND mfa_enabled AND (mfa_last_counter IS NULL OR mfa_last_counter < p_step)
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done)
$$;

-- Admin or owner reset. Clears MFA and advances token_version, so every existing session of that user stops at once.
-- Scoped to one tenant, so a hospital admin cannot reach another hospital's account.
CREATE OR REPLACE FUNCTION auth_mfa_reset(p_user_id bigint, p_tenant text) RETURNS boolean
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE users SET mfa_enabled = FALSE, mfa_secret_enc = NULL, mfa_last_counter = NULL,
                     token_version = token_version + 1
    WHERE id = p_user_id AND tenant IS NOT DISTINCT FROM p_tenant AND is_active AND mfa_enabled
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done)
$$;

REVOKE ALL ON FUNCTION auth_password_hash(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_mfa_disable(bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_mfa_reset(bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_password_hash(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_mfa_disable(bigint, bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_mfa_reset(bigint, text) TO soc_app;

REVOKE ALL ON FUNCTION auth_login_rate_spend(text, text, text, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_user_security(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_login_failed(bigint, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_login_succeeded(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_mfa_consume(bigint, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_mfa_store_pending(bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_mfa_enable(bigint, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_login_rate_spend(text, text, text, integer, integer) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_user_security(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_login_failed(bigint, integer, integer) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_login_succeeded(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_mfa_consume(bigint, bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_mfa_store_pending(bigint, text) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_mfa_enable(bigint, bigint) TO soc_app;

-- Temporary passwords. A vendor-created hospital admin gets a one-time password and must_change_password = TRUE.
-- Only vendor_create_tenant_admin sets the flag and only auth_change_password clears it. While it is set, the
-- session may reach the password-change and sign-out routes only (app.py PASSWORD_CHANGE_PATHS).
CREATE OR REPLACE FUNCTION auth_password_change_required(p_user_id bigint) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT COALESCE((SELECT u.must_change_password FROM users u WHERE u.id = p_user_id), FALSE)
$$;

CREATE OR REPLACE FUNCTION auth_password_hash(p_user_id bigint) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT u.password_hash FROM users u WHERE u.id = p_user_id
$$;

-- Sets the new password, clears the temporary flag and ends every session the user had. Returns the new token version.
CREATE OR REPLACE FUNCTION auth_change_password(p_user_id bigint, p_hash text) RETURNS integer
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v integer;
BEGIN
  UPDATE users SET password_hash = p_hash, must_change_password = FALSE, token_version = token_version + 1
   WHERE id = p_user_id AND is_active
   RETURNING token_version INTO v;
  IF v IS NULL THEN RAISE EXCEPTION 'user not found or inactive'; END IF;
  DELETE FROM sessions WHERE user_id = p_user_id;
  RETURN v;
END
$$;

-- The vendor cannot write users in another hospital under RLS, so this function creates the hospital's first admin
-- with a temporary password. It refuses anyone but the vendor admin. NULL means the username or email is taken.
CREATE OR REPLACE FUNCTION vendor_create_tenant_admin(p_tenant text, p_username text, p_email text, p_hash text)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE new_id bigint;
BEGIN
  IF app_role() IS DISTINCT FROM 'vendor_admin' THEN RAISE EXCEPTION 'vendor_admin only'; END IF;
  INSERT INTO users(tenant, username, email, role, account_type, is_active, password_hash, must_change_password)
  VALUES (p_tenant, p_username, p_email, 'hospital_admin', 'hospital_staff', TRUE, p_hash, TRUE)
  ON CONFLICT DO NOTHING
  RETURNING id INTO new_id;
  RETURN new_id;
END
$$;

REVOKE ALL ON FUNCTION auth_password_change_required(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_password_hash(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_change_password(bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION vendor_create_tenant_admin(text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_password_change_required(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_password_hash(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION auth_change_password(bigint, text) TO soc_app;
GRANT EXECUTE ON FUNCTION vendor_create_tenant_admin(text, text, text, text) TO soc_app;

-- PR 16: clock-skew tracking per log source (CERT-In NTP check), threat categories on alerts, and the kind an ingest
-- key's source was registered with. Ingest keys cannot read log_sources under RLS, so the reads and writes go through
-- SECURITY DEFINER functions.
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS skew_last_seconds DOUBLE PRECISION;
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS skew_checked_at TIMESTAMPTZ;
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS skew_window_start TIMESTAMPTZ;
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS skew_window_max_seconds DOUBLE PRECISION;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS threat_category TEXT;
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_threat_category_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_threat_category_check
  CHECK (threat_category IS NULL OR threat_category IN ('ransomware', 'phishing', 'credential_abuse_impossible_travel', 'patient_record_snooping', 'medical_device_unexpected_egress', 'unknown_network_asset', 'tampering', 'other'));

CREATE OR REPLACE FUNCTION ingest_source_kind(p_log_source_id bigint) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT kind FROM log_sources WHERE id = p_log_source_id
$$;

-- Records the latest drift and the largest drift in the last 24 hours. The window restarts after 24 hours.
CREATE OR REPLACE FUNCTION record_ingest_skew(p_log_source_id bigint, p_last double precision,
                                             p_batch_max double precision) RETURNS void
  LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE log_sources SET
    skew_last_seconds = p_last,
    skew_checked_at = now(),
    skew_window_max_seconds = CASE WHEN skew_window_start IS NULL OR skew_window_start < now() - interval '24 hours'
                                   THEN p_batch_max
                                   ELSE greatest(skew_window_max_seconds, p_batch_max) END,
    skew_window_start = CASE WHEN skew_window_start IS NULL OR skew_window_start < now() - interval '24 hours'
                             THEN now() ELSE skew_window_start END
  WHERE id = p_log_source_id
$$;

REVOKE ALL ON FUNCTION ingest_source_kind(bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION record_ingest_skew(bigint, double precision, double precision) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ingest_source_kind(bigint) TO soc_app;
GRANT EXECUTE ON FUNCTION record_ingest_skew(bigint, double precision, double precision) TO soc_app;

-- ---- PR 17: service tiers, per-hospital retention, and the five core response playbooks -------------------------
-- service_tier decides which features a hospital has (see tiers.py). Only a vendor admin changes it, through
-- set_tenant_service() below; the hospital's own UPDATE grant still covers the name column only.
-- retention_days is the hospital's agreed log retention. CERT-In Directions 2022 set the floor at 180 days.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS service_tier TEXT NOT NULL DEFAULT 'essential';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS retention_days INTEGER NOT NULL DEFAULT 180;
DO $service$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_service_tier_check') THEN
    ALTER TABLE tenants ADD CONSTRAINT tenants_service_tier_check
      CHECK (service_tier IN ('essential', 'advanced', 'enterprise'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_retention_days_check') THEN
    ALTER TABLE tenants ADD CONSTRAINT tenants_retention_days_check CHECK (retention_days >= 180);
  END IF;
END $service$;

-- The allowlisted response actions (playbooks.py). A new playbook needs a reviewed change here too.
ALTER TABLE response_approvals DROP CONSTRAINT IF EXISTS response_approvals_action_check;
ALTER TABLE response_approvals ADD CONSTRAINT response_approvals_action_check
  CHECK (action IN ('isolate_host', 'disable_account', 'block_ip', 'revoke_sessions',
                    'medical_device_block_egress', 'collect_triage_snapshot'));
ALTER TABLE response_jobs DROP CONSTRAINT IF EXISTS response_jobs_action_type_check;
ALTER TABLE response_jobs ADD CONSTRAINT response_jobs_action_type_check
  CHECK (action_type IN ('isolate_host', 'disable_account', 'block_ip', 'revoke_sessions',
                         'medical_device_block_egress', 'collect_triage_snapshot'));

-- The only way a hospital's tier or retention changes. Vendor admin only; NULL leaves a value as it is.
CREATE OR REPLACE FUNCTION set_tenant_service(p_tenant text, p_tier text, p_retention integer) RETURNS boolean
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
  IF app_role() IS DISTINCT FROM 'vendor_admin' THEN
    RAISE EXCEPTION 'only a vendor admin can change a hospital service tier' USING ERRCODE = '42501';
  END IF;
  IF p_tenant IS NULL OR p_tenant = 'platform' THEN
    RETURN false;
  END IF;
  IF p_tier IS NOT NULL AND p_tier NOT IN ('essential', 'advanced', 'enterprise') THEN
    RAISE EXCEPTION 'unknown service tier' USING ERRCODE = '22023';
  END IF;
  IF p_retention IS NOT NULL AND p_retention < 180 THEN
    RAISE EXCEPTION 'retention must be at least 180 days (CERT-In)' USING ERRCODE = '22023';
  END IF;
  UPDATE tenants SET service_tier = COALESCE(p_tier, service_tier),
                     retention_days = COALESCE(p_retention, retention_days)
    WHERE id = p_tenant AND lifecycle_state = 'active';
  RETURN FOUND;
END $$;

-- Partitions are shared by every hospital, so the storage job may only drop what the longest-retaining hospital
-- has finished with. p_floor is the deployment-wide RETENTION_DAYS; the result is never below it or below 180.
CREATE OR REPLACE FUNCTION effective_retention_days(p_floor integer) RETURNS integer
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT GREATEST(COALESCE(p_floor, 180), 180,
                  COALESCE((SELECT max(retention_days) FROM tenants WHERE lifecycle_state <> 'purged'), 180))
$$;

REVOKE ALL ON FUNCTION set_tenant_service(text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION effective_retention_days(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION set_tenant_service(text, text, integer) TO soc_app;
GRANT EXECUTE ON FUNCTION effective_retention_days(integer) TO soc_app;

-- PR 17 fix: let the executive report count a hospital's refused requests without reading raw audit rows.
-- Returns a number only, and only for the hospital bound to the current request (app.current_tenant_id).
CREATE OR REPLACE FUNCTION executive_refused_count(p_tenant text, p_since timestamptz) RETURNS bigint
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT count(*) FROM audit_events
   WHERE tenant_id = p_tenant
     AND outcome = 'deny'
     AND occurred_at >= p_since
     AND p_tenant = current_setting('app.current_tenant_id', true)
$$;

REVOKE ALL ON FUNCTION executive_refused_count(text, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION executive_refused_count(text, timestamptz) TO soc_app;
-- PR 18: CERT-In 6-hour incident reporting. A reportable alert must be reported within 6 hours of detection.
-- The new columns sit on alerts, so the existing FORCEd row-level security policies already scope them to one hospital.
-- Alerts raised before PR 18 keep detected_at NULL and are not tracked (the owner cannot backfill them: RLS is forced).
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS cert_in_reportable BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS detected_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS cert_in_report_due_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS cert_in_reported_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS cert_in_reference_id TEXT;
DO $cert_in$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_cert_in_reference_check') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_cert_in_reference_check
      CHECK (cert_in_reference_id IS NULL OR cert_in_reference_id ~ '^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$');
  END IF;
  -- A report is a timestamp and a reference together, and only a reportable alert can have one.
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_cert_in_report_pair_check') THEN
    ALTER TABLE alerts ADD CONSTRAINT alerts_cert_in_report_pair_check
      CHECK ((cert_in_reported_at IS NULL) = (cert_in_reference_id IS NULL)
             AND (cert_in_reported_at IS NULL OR cert_in_reportable));
  END IF;
END $cert_in$;
CREATE INDEX IF NOT EXISTS alerts_cert_in_open_idx ON alerts(tenant, cert_in_report_due_at)
  WHERE cert_in_reportable AND cert_in_reported_at IS NULL;

-- The deadline is always detected_at + 6 hours, whatever a client sends. It is a trigger and not a generated
-- column because timestamptz + interval is not immutable. The same trigger is the database's own RBAC and
-- immutability rule for these columns (the alerts_triage policy lets l1 update alert rows):
--   * detected_at never changes once set;
--   * only hospital_admin and l2 may change cert_in_reportable or record a report;
--   * a recorded report is final: it cannot be replaced, cleared or made non-reportable.
-- The owner role (no app role bound) may not record a report either; it goes through the API so it is audited.
CREATE OR REPLACE FUNCTION alerts_cert_in_guard() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.detected_at := COALESCE(NEW.detected_at, now());
    IF NEW.cert_in_reported_at IS NOT NULL OR NEW.cert_in_reference_id IS NOT NULL THEN
      RAISE EXCEPTION 'a new alert cannot already be reported to CERT-In' USING ERRCODE = '55000';
    END IF;
  ELSE
    IF NEW.detected_at IS DISTINCT FROM OLD.detected_at THEN
      RAISE EXCEPTION 'alerts.detected_at is fixed once set' USING ERRCODE = '55000';
    END IF;
    IF OLD.cert_in_reported_at IS NOT NULL AND
       (NEW.cert_in_reported_at IS DISTINCT FROM OLD.cert_in_reported_at
        OR NEW.cert_in_reference_id IS DISTINCT FROM OLD.cert_in_reference_id
        OR NEW.cert_in_reportable IS DISTINCT FROM OLD.cert_in_reportable) THEN
      RAISE EXCEPTION 'a CERT-In report cannot be changed once recorded' USING ERRCODE = '55000';
    END IF;
    IF (NEW.cert_in_reportable IS DISTINCT FROM OLD.cert_in_reportable
        OR NEW.cert_in_reported_at IS DISTINCT FROM OLD.cert_in_reported_at
        OR NEW.cert_in_reference_id IS DISTINCT FROM OLD.cert_in_reference_id)
       AND app_role() IS DISTINCT FROM 'hospital_admin' AND app_role() IS DISTINCT FROM 'l2' THEN
      RAISE EXCEPTION 'only hospital_admin and l2 may change CERT-In reporting fields' USING ERRCODE = '42501';
    END IF;
  END IF;
  NEW.cert_in_report_due_at := NEW.detected_at + interval '6 hours';
  RETURN NEW;
END $guard$;
DROP TRIGGER IF EXISTS alerts_cert_in_guard ON alerts;
CREATE TRIGGER alerts_cert_in_guard
  BEFORE INSERT OR UPDATE ON alerts
  FOR EACH ROW EXECUTE FUNCTION alerts_cert_in_guard();

-- ---- PR I: silent log sources ----------------------------------------------------------------------------------
-- silence_after_minutes overrides the kind's default (hospital.py). NULL uses the default; 0 opts the source out.
ALTER TABLE log_sources ADD COLUMN IF NOT EXISTS silence_after_minutes INTEGER;
DO $silence$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'log_sources_silence_after_minutes_check') THEN
    ALTER TABLE log_sources ADD CONSTRAINT log_sources_silence_after_minutes_check
      CHECK (silence_after_minutes IS NULL OR silence_after_minutes = 0
             OR silence_after_minutes BETWEEN 5 AND 10080);
  END IF;
END $silence$;

-- Active sources that have reported before, with the time each last reported. skew_checked_at is set on every ingest
-- batch that carries events (record_ingest_skew), so the check reads one row per source and never scans events.
-- SECURITY DEFINER because the worker checks every hospital at once, with no hospital bound.
CREATE OR REPLACE FUNCTION silent_log_sources()
  RETURNS TABLE(source_id bigint, source_tenant text, source_name text, source_kind text,
                source_silence_minutes integer, source_last_reported timestamptz)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT ls.id, ls.tenant, ls.name, ls.kind, ls.silence_after_minutes, ls.skew_checked_at
    FROM log_sources ls
   WHERE ls.disabled_at IS NULL AND ls.skew_checked_at IS NOT NULL
$$;
REVOKE ALL ON FUNCTION silent_log_sources() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION silent_log_sources() TO soc_app;

-- ---- PR M: per-hospital detection settings ----------------------------------------------------------------------
-- A hospital's own clock (IANA time zone) and the bounds of its rule thresholds. The defaults are the pilot values in
-- detect.py, and time_zone is UTC, which is what the rules used before. The bounds here match hospital.DETECTION_BOUNDS.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS time_zone TEXT NOT NULL DEFAULT 'UTC';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS offhours_start_hour INTEGER NOT NULL DEFAULT 22;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS offhours_end_hour INTEGER NOT NULL DEFAULT 6;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS hc_end_001_file_threshold INTEGER NOT NULL DEFAULT 50;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS hc_end_001_window_minutes INTEGER NOT NULL DEFAULT 5;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS hc_ops_002_failure_threshold INTEGER NOT NULL DEFAULT 3;
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS hc_ops_002_window_minutes INTEGER NOT NULL DEFAULT 1440;
DO $detection$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'tenants_detection_check') THEN
    ALTER TABLE tenants ADD CONSTRAINT tenants_detection_check CHECK (
      length(time_zone) <= 64 AND time_zone ~ '^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$'
      AND offhours_start_hour BETWEEN 0 AND 23 AND offhours_end_hour BETWEEN 0 AND 23
      AND offhours_start_hour <> offhours_end_hour
      AND hc_end_001_file_threshold BETWEEN 10 AND 1000 AND hc_end_001_window_minutes BETWEEN 1 AND 60
      AND hc_ops_002_failure_threshold BETWEEN 2 AND 20 AND hc_ops_002_window_minutes BETWEEN 60 AND 2880);
  END IF;
END $detection$;
-- The hospital's own admin changes these, through tenants_update (own tenant, hospital_admin only). Column grants only:
-- the hospital cannot touch service_tier or retention_days, which the vendor sets.
GRANT UPDATE (time_zone, offhours_start_hour, offhours_end_hour, hc_end_001_file_threshold,
              hc_end_001_window_minutes, hc_ops_002_failure_threshold, hc_ops_002_window_minutes) ON tenants TO soc_app;

-- Create the partitions this database needs now (idempotent; the worker repeats it hourly).
SELECT ensure_time_partitions();
