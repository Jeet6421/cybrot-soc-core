# Cybrot SOC Core (prototype, merged through PR 20, 29 Nov 2026)

Core pipeline for the hospital/clinic SOC service: **logs in -> detection rules -> alert with severity ->
triage queue with a named owner and response step -> metrics -> exit criteria**. Test data only - never real patient data.

This version follows the internal test plan in the prototype plan document: the four roadmap gates
(Foundation, Detection, Response, Review) are checked by the app and by scripts.

## Run locally
    # PostgreSQL 16 is required. Start one with the owner role (soc) and a database (soc).
    docker run -d --name soc-pg -e POSTGRES_USER=soc -e POSTGRES_PASSWORD=soc -e POSTGRES_DB=soc -p 5432:5432 postgres:16
    pip install -r requirements.txt
    # 1) Apply the schema, row-level security and the runtime role, as the owner:
    MIGRATE_DATABASE_URL=postgresql://soc:soc@localhost:5432/soc SOC_APP_PASSWORD=local-app-pw python migrate.py
    # 2) Run the app as the runtime role soc_app (never as soc):
    DATABASE_URL=postgresql://soc_app:local-app-pw@localhost:5432/soc python app.py    # http://localhost:5000
    # 3) Create the vendor admin and a hospital (see "First-time setup" below). Then sign in and triage.
    python generate.py            # or push synthetic logs with a hospital's ingest key

## Run with Docker
    docker compose up -d --build  # https://localhost (after the TLS setup below)
    # Settings are read from a .env file next to docker-compose.yml. Never commit .env.
    # Services: db (PostgreSQL), migrate (runs once as the owner, then exits), soc-core (runs as soc_app),
    # worker (response jobs) and nginx (the only published service: HTTPS on 443, HTTP on 80 redirects to HTTPS).
    # .env must set POSTGRES_PASSWORD and SOC_APP_PASSWORD (letters and digits only, so they fit in the connection URLs).
    # The database has a named volume (pg-data) and is not published to the host.
    # Networks: soc_internal is internal (no route to the host or the internet) and carries db, migrate, soc-core and
    # worker. soc_edge is the only network with a route in and out, and nginx is the only service on it.
    # Images are pinned (postgres:16.16, nginx:1.28.2-alpine, python:3.12.16-slim). Bump them deliberately, with a test run.
    # The Docker build and `docker compose config` run in GitHub Actions on every push (see .github/workflows/tests.yml).

### TLS for the edge (local or VM)
nginx reads the certificate and key from `nginx/tls/` (git-ignored). Put two files there:
`fullchain.pem` (certificate chain) and `privkey.pem` (private key). The key must be readable by the nginx user
(uid 101 in the image), so set its owner and mode on the host:

    mkdir -p nginx/tls
    # Local test only: a self-signed certificate. Browsers and curl will warn; use curl -k.
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=localhost" \
      -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
      -keyout nginx/tls/privkey.pem -out nginx/tls/fullchain.pem
    # On a VM: use a certificate from your CA or Let's Encrypt (copy its fullchain and key here) instead.
    sudo chown 0:101 nginx/tls/privkey.pem && sudo chmod 0640 nginx/tls/privkey.pem
    docker compose up -d --build

Edge settings are in `nginx/default.conf`: TLS 1.2 and 1.3 only, HSTS, `X-Content-Type-Options`, `X-Frame-Options: DENY`,
a Content-Security-Policy, a 1 MB request body limit (the app's own default), and `server_tokens off`.
The CSP allows scripts and styles only from the app's own files, with no `'unsafe-inline'`. The pages are
`static/index.html` and `static/vendor.html`, with their code in `static/index.js`, `static/vendor.js`, and their styles in
`static/app.css`, `static/vendor.css`, and `static/utilities.css`. Do not add inline `<script>`, `<style>`, `on*=` handlers, or
`style=` attributes: `tests/test_static_csp.py` fails if one appears. The app trusts exactly one proxy hop (`ProxyFix`), so per-source login limits see the
real client address. Do not publish the app or the database on any other port.

Wazuh and other senders: point them at `https://<host>/api/ingest/wazuh` (or `/api/events`). Use a certificate they trust.

## Configuration
| Variable | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | required | The **runtime** connection, as role `soc_app` (e.g. `postgresql://soc_app:<pw>@db:5432/soc`). The app never connects as the owner. |
| `MIGRATE_DATABASE_URL` | required for migrate and admin | The **owner** connection (`soc`). Used by `migrate.py` and `manage.py` only. Never set it on the app container. |
| `SOC_APP_PASSWORD` | required for migrate | The password of the `soc_app` role. Letters and digits only (it goes into a URL). |
| `POSTGRES_PASSWORD` | required in Docker | Password for the owner role `soc` (docker-compose only). Letters and digits only. |
| `SOC_SESSION_HOURS` | `8` | How long a sign-in lasts |
| `LAB_DATABASE_URL` | empty | Owner URL for the lab-only endpoints. Empty = `/api/demo`, `/api/autolabel`, `/api/reset` return 503. **Lab VM only.** |
| `LAB_ENDPOINTS` | `0` | `1` enables `/api/demo`, `/api/autolabel`, `/api/reset` for lab and local demos only. With `0` they return 404 |
| `FP_TARGET` | not set | The false-positive ceiling the team agrees, as a fraction (e.g. `0.10`). Until set, the Review gate is `not_measured`. See [Detection quality](#detection-quality-fp_target). |
| `MIN_LABEL_COVERAGE` | `0.80` | A rule and log source group is judged against `FP_TARGET` only when at least this share of its alerts carry a decisive verdict |
| `MIN_LABELED_SAMPLE` | `30` | ...and only when it has at least this many decisive verdicts |
| `RETENTION_DAYS` | `180` | Days of events and audit history kept (whole monthly partitions are dropped after this). Values below 180 stop the app from starting (CERT-In). See docs/STORAGE.md |
| `INGEST_EVENTS_PER_MINUTE` | `60000` | Events per hospital log source per minute. Over the limit: `429` with `Retry-After` |
| `GUNICORN_WORKERS` | `1` | Gunicorn worker processes in the `soc-core` container. Each worker has its own pool, so keep `GUNICORN_WORKERS` × `DB_POOL_MAX` under PostgreSQL `max_connections` (default 100) |
| `GUNICORN_THREADS` | `1` | Threads per worker. Above 1, Gunicorn runs its `gthread` worker class |
| `DB_POOL_MAX` | `10` | Most database connections one process keeps open. A request waits up to 10 seconds for a free one, then fails |
| `INGEST_BYTES_PER_MINUTE` | `60000000` | Payload bytes per hospital log source per minute |
| `INGEST_MAX_BATCH` | `1000` | Events in one ingest request (`413` above) |
| `INGEST_MAX_BODY_BYTES` | `1000000` | Request body size (`413` above) |
| `SOC_SECRET_KEY` | (unset) | Encrypts TOTP secrets at rest. Required for MFA: without it, MFA setup and sign-in with MFA fail closed (`503`) |
| `SOC_REQUIRE_PRIVILEGED_MFA` | `0` | `1`: `hospital_admin`, `l2` and `vendor_admin` must enrol MFA. Until they do, they can only reach the enrolment routes, sign-out and `/api/me` |
| `MAX_NTP_SKEW_SECONDS` | `5` | Clock check (CERT-In): a source whose events drift further than this from the server clock in the last 24 hours shows `ntp_in_sync: false` in `GET /api/data-flow` |
| `MEDICAL_NET_CIDRS` | (unset) | Comma-separated medical device networks monitored passively by Suricata, e.g. `10.20.0.0/16`. A device sending to a public address is an `medical_device_unexpected_egress` alert |
| `SOC_LOGIN_RATE_LIMIT` | `20` | Sign-in attempts per (source address, tenant, username) per 15 minutes. Over the limit: `429` with `Retry-After` |
| `ALLOW_QUERY_INGEST_TOKEN` | `0` | `1` accepts an ingest key in `?token=` on `/api/ingest/*`. With `0` such a request gets `401`. Turn on only for a sender that cannot send an `Authorization` header |
| `CERT_IN_DUE_SOON_MINUTES` | `120` | How close to its 6-hour CERT-In deadline an unreported alert is listed as `due_soon` in `GET /api/cert-in/sla` (1 to 360; a request can override it with `?due_soon_minutes=`) |
| `STORAGE_MAINTENANCE_SECONDS` | `3600` | How often the worker creates upcoming partitions and drops expired ones |
| `WORKER_POLL_SECONDS` | `5` | Seconds the response worker waits when the queue is empty (`worker.py`) |
| `WORKER_LEASE_SECONDS` | `120` | How long a worker holds a job. If it crashes, the job is retried after this lease expires |
| `WORKER_BATCH` | `10` | Jobs a worker claims per pass |
| `SILENT_SOURCE_CHECK_SECONDS` | `300` | How often the worker looks for log sources that have gone quiet (`SILENT_LOG_SOURCE`, PR I). Defaults per kind are in `hospital.py`; a source's own `silence_after_minutes` overrides them, and `0` opts it out |
| `ANSIBLE_CREDENTIAL_DIR` | `/var/lib/soc/ansible-creds` | Read-only folder of per-hospital keys (`<tenant>/ssh_key`). See docs/ANSIBLE.md |
| `ANSIBLE_WORKSPACE_DIR` | `/var/lib/soc/ansible-work` | Per-job workspaces; removed after each run |
| `ANSIBLE_TIMEOUT_SECONDS` | `600` | Limit for one playbook run |
| `EXECUTIVE_SUMMARY_MIN_TIER` | `advanced` (from the tier table) | Lowest service tier that gets `GET /api/executive-summary`: `essential`, `advanced` or `enterprise` (PR 17) |
| `PORT` | `5000` | HTTP port when running `python app.py` |

`SOC_API_TOKEN` (the shared operator token) was removed in v1.2. Nothing reads it any more.

## Tests
Tests need a PostgreSQL server. Each test session creates its own database, migrates it as the owner, and drops it
at the end, so the tests never touch your data. Access checks connect as `soc_app`, never as the owner.

    pip install -r requirements.txt pytest pyyaml
    TEST_ADMIN_URL=postgresql://soc:soc@localhost:5432/postgres pytest -q tests   # defaults shown
    # optional: TEST_APP_PASSWORD (the soc_app password the tests use; a fixed default is set)

`tests/test_rbac_rls.py` checks isolation inside PostgreSQL itself. `tests/test_identity.py` checks roles through the API.

## Test plan tools (scripts/)
These use only the Python standard library. Run them against an instance with no real data.

- **Attack simulations** (test plan step 3): posts failed-login burst, bulk record access, and suspicious process,
  checks each raises its alert, and checks that one failed login stays quiet.
  ```
  python scripts/attack_sim.py http://localhost:5000 --ingest-key "$INGEST_KEY" --session "$SOC_SESSION"
  ```
- **Load test** (test plan step 2): sends a set number of benign events and checks none are lost.
  Run it on an instance with no other traffic, because the count compares the stored total before and after.
  ```
  python scripts/load_test.py http://localhost:5000 --events 5000 --batch 500 --ingest-key "$INGEST_KEY" --session "$SOC_SESSION"
  ```
- The ingest key sends the events; the session (from `POST /api/login`) reads the results. A key cannot read, and a session cannot send events.

## Exit criteria
`GET /api/exit-criteria` returns each roadmap gate as `pass`, `fail`, or `not_measured`, plus `all_pass`.

| Gate | Passes when |
|---|---|
| Foundation: logs flow end to end | At least one event is stored |
| Detection: all planted attacks detected | Every planted attack has an alert |
| Response: every alert has an owner and a step | Every alert has an owner and a response step |
| Review: false positives within target | Every rule and log source group is eligible for tuning and within `FP_TARGET` even at its worst case (`fp_max`). Any eligible group above target fails the gate. Groups that are not yet eligible keep it `not_measured`. |

The dashboard shows these at the top.

## CERT-In 6-hour reporting (PR 18)

Alerts that are CERT-In reportable carry a 6-hour reporting deadline. The full procedure is in
[docs/RUNBOOKS.md](docs/RUNBOOKS.md#5-report-a-reportable-incident-to-cert-in-within-6-hours-pr-18).

| Endpoint | Roles | What it does |
|---|---|---|
| `GET /api/cert-in/sla` | `hospital_admin`, `l1`, `l2`, `viewer` | Reportable alerts with no report yet: `overdue` (past the deadline) and `due_soon`, plus counts including reports made on time and late |
| `POST /api/alerts/<id>/cert-in-report` | `hospital_admin`, `l2` | Records the CERT-In `reference_id` and when it was submitted (`submitted_at`, default now). Writes an `alert.cert_in.reported` audit event in the same transaction. `409` if the alert is not reportable or already reported |

Alerts also show `cert_in_reportable`, `detected_at`, `cert_in_report_due_at` (always `detected_at + 6 hours`, set by the
database), `cert_in_reported_at` and `cert_in_reference_id`. A recorded report cannot be changed. Which alerts are
flagged is a pilot default that the compliance owner must confirm (`hospital.CERT_IN_REPORTABLE_CATEGORIES`).

## Detection quality (FP_TARGET)

`GET /api/detection-quality` reports one row per **(rule, log source)** for the caller's hospital. Alerts from
before log sources were recorded fall into an `unattributed` group.

Verdicts (set by `hospital_admin` or `l2` with `POST /api/alerts/<id>/verdict`):

| Verdict | Meaning | Counts as |
|---|---|---|
| `true_positive_malicious` | The alert is a real attack | Labeled, not false positive |
| `true_positive_benign` | The alert is accurate, but the activity was allowed or expected | Labeled, not false positive |
| `false_positive` | The alert is wrong | Labeled, false positive |
| `inconclusive` | Review could not decide | Reviewed, not labeled |
| *(no verdict)* | Not reviewed yet | Unlabeled |

The legacy names `tp`, `fp` and `unclear` are no longer accepted. Existing alerts were migrated once.

Each row reports:

- `total_alerts`, `labeled_alerts`, `label_coverage` (`labeled / total_alerts`) and the verdict breakdown.
- `observed_fp_rate` = `false_positive / labeled`. Only labeled alerts are in the denominator.
- `fp_min` = `false_positive / total_alerts`. It assumes every unresolved alert was a true positive.
- `fp_max` = `(false_positive + unlabeled + inconclusive) / total_alerts`. It assumes every unresolved alert was a false positive.
  This is the honest ceiling while review is incomplete. A group with 10% of its alerts labeled and no false
  positives among them still shows `fp_max` of 0.90.
- `eligible_for_tuning`, which is true only when `label_coverage >= MIN_LABEL_COVERAGE` and `labeled_alerts >= MIN_LABELED_SAMPLE`,
  with `eligibility_reasons` listing what is missing.
- `fp_target_status`: `within_target` (`fp_max <= FP_TARGET`), `above_target` (`fp_min > FP_TARGET`), `undetermined`
  (the bounds straddle the target), `not_eligible`, or `no_target`.

Only eligible groups are judged against `FP_TARGET`. An ineligible group never looks clean because its unreviewed
alerts are missing from the count.

`GET /api/soc-visibility` reports the SOC's view of the estate: `monitored_assets`, `edr_coverage`, `unmanaged_assets`,
`unknown_hosts_seen` (event hosts with no matching asset), `unknown_or_unmanaged_assets`, and
`cross_tenant_or_unauthorized_attempts` (refused requests recorded for this hospital).

### Review workflow before tuning a rule

1. Check `label_coverage` and `labeled_alerts` for the rule. If it is not eligible, label more alerts first.
   Do not tune on the observed rate alone.
2. Review the unlabeled alerts in order of severity, and mark the uncertain ones `inconclusive` with a note.
3. Once eligible, compare the bounds with `FP_TARGET`. Tune groups that are `above_target`. Groups that are
   `undetermined` need more review before a decision.
4. After a rule change, bump the rule version and re-check the group. A changed verdict is recorded in the audit
   log with the previous value.
 `GET /api/metrics` also returns `false_positive_rate_by_week`, so the weekly
trend (test plan step 4) can be tracked.

## Layout
- `docs/STORAGE.md`  Partitions, 180-day retention, idempotent ingest, rate limits, backup and PITR, the recovery drill, 3-2-1 / WORM backup verification, Kafka triggers
- `nginx/nginx.conf` and `nginx/default.conf`  TLS edge: HTTPS, security headers, body limit (certificates go in `nginx/tls/`, git-ignored)
- `hospital.py`  log source catalog, threat taxonomy and SLAs, Suricata normalization, clock-check settings (no Flask, no database)
- `routes/telemetry.py`  `POST /api/ingest/suricata`
- `routes/mfa.py`  TOTP enrolment endpoints (`/api/mfa/setup`, `/api/mfa/verify`), registered as a blueprint in `app.py`
- `routes/ops_reads.py`  read APIs for audit events and response jobs (PR 19)
- `routes/executive.py`  service tiers and the executive summary (PR 17)
- `scripts/partition_migrate.py` one-time conversion of an existing database to partitioned tables (owner role)
- `scripts/recovery_drill.py` snapshot and verify a restored database (owner, then runtime role); `backups` checks the 3-2-1 / WORM manifest (PR 18)
- `docs/RUNBOOKS.md`  Operating procedures: 100-bed onboarding, intra-tenant handoffs, vendor break-glass, hospital offboarding
- `playbooks.py` server-side playbook allowlist (digest-pinned), target validation, tenant id rules
- `ansible_runner.py` Ansible executor: per-job workspace, one host, shredded in `finally`
- `ansible/playbooks/` the approved playbooks (they fail until a site configures its modules; see docs/ANSIBLE.md)
- `worker.py`   durable response-job worker (claims `response_jobs`, leases, backoff, dead-letter); compose service `worker`
- `app.py`      Flask API + PostgreSQL (psycopg 3, runtime role `soc_app`): identity, roles, `/api/events`, `/api/ingest/wazuh`, `/api/alerts`, `/api/alerts/<id>/handoff`, `/api/metrics`, `/api/exit-criteria`, `/api/detection-quality`, `/api/soc-visibility`
- `auth.py`    scrypt password hashing and token hashing (standard library)
- `db/schema.sql` tables, row-level security policies, the SECURITY DEFINER lookups and grants (idempotent)
- `migrate.py` applies `db/schema.sql` as the owner and sets the `soc_app` password (compose service `migrate`)
- `manage.py`  owner-only bootstrap and admin: tenants, users, log sources, ingest keys
- `detect.py`   built-in rules and playbooks; Wazuh playbooks by rule id (`WAZUH_PLAYBOOK`), with a level-based fallback
- `generate.py` synthetic clinic logs with 3 planted attacks (ground truth in `attack_id`)
- `scripts/`    attack simulations and load test (see above)
- `static/`     triage dashboard (`index.html`)
- `tests/`      pytest suite: `test_rbac_rls.py` (isolation inside PostgreSQL), `test_identity.py` (roles through the API), `test_tenants.py` (keys and log sources), the rest for detection, handoff, playbook and tools; `support.py` holds shared helpers; `fixtures/` holds a real Wazuh alert (Sysmon rule 92213)
- `wazuh/`      Wazuh rules and webhook config (tuning rules 100200 and 100201: the lab Windows VM test claim is pending team confirmation; see `wazuh/README.md` step 4)
- `.github/workflows/tests.yml`  runs the tests and the Docker build on every push and pull request

## Built-in detection rules
| Rule | Severity | Fires when |
|---|---|---|
| `FAILED_LOGIN_BURST` | high | 5 or more failed logins from one IP within 5 minutes |
| `BULK_RECORD_ACCESS` | high | One user opens 15 or more patient records within 10 minutes |
| `OFFHOURS_ACCESS` | low | Record access between 22:00 and 05:59 on the hospital's own clock (`time_zone`, default UTC; intentionally noisy, for the FP-rate test) |
| `SUSPICIOUS_PROCESS` | critical | A process command line contains `mimikatz`, `certutil -urlcache`, `nc -e`, or `vssadmin delete shadows`, or passes a base64 payload with `-e`, `-ec`, `-enc` or `-EncodedCommand` |
| `HC-END-001` | critical | 50 distinct file paths are renamed, modified, or deleted on one host within 5 minutes |
| `HC-END-004` | high | A normalized endpoint event reports security-agent or EDR tampering outside an approved change |
| `HC-DLP-002` | high | A transfer marked `phi`, `patient_data`, or `sensitive` targets a destination explicitly marked unapproved |
| `HC-OPS-002` | high | A backup repository is deleted, retention changes outside an approved change, or 3 jobs fail for one host within 24 hours |
| `HC-MED-004` | high | A trusted network event marks a flow between clinical zones as a segmentation violation |
| `HC-AUD-001` | high | A normalized event reports audit-log clearing, audit service stop, forwarding disablement, or audit configuration change |

The six `HC-*` rules are a pilot implementation of the P1 items in the healthcare detection report. Their event contract, required fields, tuning risks, and validation approach are in [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md). The file-activity and backup-failure thresholds are starting values only; the rules have not been validated against hospital baselines. They emit alerts and do not perform containment.

## Wazuh integration
- Wazuh alerts arrive at `POST /api/ingest/wazuh` with the hospital's ingest key in an `Authorization: Bearer` header (the shipped Wazuh integration sends it this way). The key sets the hospital; `tenant` in the URL is ignored. Level 12+ is critical, 10+ high, 7+ medium.
- Each alert may retain key facts (file path, process) internally in the `detail` column; API alert responses omit that raw field.
- Rule 92213 (Sysmon file drop) has its own response step. Other Wazuh rules use a level-based step.
- Repeats of the same rule, host, file and process within 10 minutes are suppressed. A different file alerts again.
- Tuning rule 100200 in `wazuh/local_rules.xml` silences the benign PowerShell execution-policy test file. Not yet confirmed on the lab VM (see `wazuh/README.md` step 4).
  Tested on the lab Windows VM (v0.5): the `__PSScriptPolicyTest_*` file is suppressed, and a different file dropped
  in the same folder still raises rule 92213.
- Tuning rule 100201 silences Disk Cleanup (`cleanmgr.exe`) drops of signed Windows DLLs into a temp GUID folder.
  It matches only that exact writer and path. Deployed on the lab VM (v0.5.2); not yet confirmed on a live Disk Cleanup run.
- Encoded PowerShell commands raise critical Wazuh alerts (rules 92057 and 92071), which reach the triage queue.
- The internal test plan's Atomic Red Team test (T1059.001-15) was detected this way on the lab VM.

## Security (before any real data)
- Set `LAB_ENDPOINTS=0` and leave `LAB_DATABASE_URL` empty. The lab buttons then return 404 or 503.
- Every person signs in with their own account (`POST /api/login`, or the dashboard form). There is no shared token.
- The app connects as `soc_app`: no superuser, no `BYPASSRLS`, no DDL, no `TRUNCATE`. Row-level security is `FORCE`d on every hospital table, so the database itself refuses cross-hospital reads and writes, even if the API had a bug.
- The owner password (`POSTGRES_PASSWORD`) is given only to the `migrate` service and to admins running `manage.py`. The app container never gets it.
- Ingest keys are stored as SHA-256 hashes and shown once. Revoke a key that leaks; it stops at once.
- Passwords are hashed with scrypt (N=2^14). Login returns the same error for a wrong password and an unknown user.
- `/api/ingest/*` accepts an ingest key in the URL (`?token=`) only when `ALLOW_QUERY_INGEST_TOKEN=1`. By default such a request gets `401`. The shipped Wazuh integration sends a header, so it does not need this. If you enable it, keep the URL out of logs and the webhook on a private network or behind a reverse proxy: URLs are written to logs and proxy history.
- Serve the app over HTTPS behind a reverse proxy.
- **MFA and login protection (PR 14) are built:** TOTP MFA, per-source login rate limits and account lockout. MFA needs `SOC_SECRET_KEY`. Set `SOC_REQUIRE_PRIVILEGED_MFA=1` so `hospital_admin`, `l2` and `vendor_admin` must enrol. Keep the app on a private network until the pilot review is complete.

## First-time setup (vendor admin and first hospital)
Run these from the Docker host, as the owner role. None of them is an API call, and the password is typed at a prompt.

    docker compose run --rm migrate python manage.py create-user platform vendor vendor_admin --email vendor@example.com
    docker compose run --rm migrate python manage.py create-tenant city-hospital "City Hospital"
    docker compose run --rm migrate python manage.py create-user city-hospital admin hospital_admin --email admin@city-hospital.example
    docker compose run --rm migrate python manage.py create-log-source city-hospital ehr-feed --kind wazuh
    docker compose run --rm migrate python manage.py create-ingest-key city-hospital ehr-feed --label wazuh-01

The hospital admin then signs in, adds analysts with `POST /api/users`, and issues more ingest keys with
`POST /api/credentials` (one key per log source). The vendor admin has no standing access to hospital data. For a
break-glass session the vendor admin requests a grant with `POST /api/break-glass/grants` (a `tenant_id`, `ticket_id`,
`reason`, one `scope` and a `ttl_minutes` of 1–60, default 30). The grant becomes active only when that hospital's admin
approves it (`POST /api/break-glass/grants/<id>/approve`). The same admin can revoke it early and must complete a
post-session review (`POST /api/break-glass/grants/<id>/review`) once it ends. Every read under a grant is audited with
`auth_context = 'break_glass'` and the grant id, and approval raises a critical `VENDOR_BREAK_GLASS_ACTIVATED` alert.

## Accounts, roles and ingest keys (v1.2)
Each hospital is a **tenant**, with a stable id (2 to 63 lowercase letters, digits or hyphens). Vendor support signs in using `platform`, but its user row has no hospital tenant. Each person has a unique email identity; shared usernames or email addresses are rejected. Accounts are classified as `hospital_staff`, `vendor_support`, `external_auditor` or `service_principal`, and can be disabled independently.
The tenant of every request comes from the caller's identity. A `tenant_id` in the request can narrow within that scope; any other value gets `403` before a query runs.

| Role | Can | Cannot |
|---|---|---|
| `hospital_admin` | Manage its hospital's users, log sources, ingest keys and display name; read events and triage alerts; hand off; close alerts; approve response requests; read audit | See another hospital |
| `l1` | Read its events and alerts; acknowledge; hand off; request a response approval | Close alerts (verdict); approve response requests; manage users, keys, log sources or settings |
| `l2` | Everything `l1` can, plus final verdicts (`true_positive_malicious`, `true_positive_benign`, `false_positive`, `inconclusive`) that close alerts and approve or reject response requests | Manage users, keys, log sources or settings |
| `viewer` | Read its hospital's alerts, handoffs and metrics | Change anything |
| `vendor_admin` (platform account) | Create and list tenants; read one hospital's events, alerts and handoffs with a time-limited **break-glass** grant (read-only, audited) | Routine access to hospital data, users, credentials |
| ingest key | `POST /api/events` and `POST /api/ingest/*` for its own hospital and log source | Any read or change |

| Step | Call | Who | Result |
|---|---|---|---|
| Sign in | `POST /api/login` `{"tenant","username","password"}` | anyone | `200` with a session `token` (shown once; send as `Authorization: Bearer`). `401` for any failure |
| Sign out | `POST /api/logout` | user | Ends the session |
| Who am I | `GET /api/me` | user | Tenant, role, username, and `must_change_password` |
| Set my password | `POST /api/me/password` `{"current_password","new_password"}` | user | `200` with a fresh `token`; other sessions of the user end. Required first when `must_change_password` is true, and until then every other route returns `403` |
| Add a user | `POST /api/users` `{"username","email","role","password"}` | hospital_admin | `201`. Roles above, except `vendor_admin`. Email is unique; password 12+ characters |
| Change a user's role | `PATCH /api/users/<id>` `{"role":"l1"}` | hospital_admin | Advances token version; that user's existing sessions stop at once |
| Disable a user | `POST /api/users/<id>/disable` | hospital_admin | Marks inactive and advances token version; their sessions stop at once |
| Add a log source | `POST /api/log-sources` `{"name","kind"}` | hospital_admin | `201` |
| Issue an ingest key | `POST /api/credentials` `{"log_source_id","label"}` | hospital_admin | `201`, with the key. **Shown once** |
| Revoke a key | `POST /api/credentials/<id>/revoke` | hospital_admin | Revoked keys get `401` |
| Create a hospital | `POST /api/tenants` `{"id","name","admin_username","admin_email"}` | vendor_admin | `201`. With the admin fields it also creates the hospital's first admin with a random temporary password, returned **once** in the response. The admin must set their own password at first sign-in. `409` if the hospital or the admin already exists; nothing is created then |

Events and Wazuh alerts sent with a key are stored under that key's hospital and log source. Any `tenant` or `log_source_id` in the body is ignored, or refused if it names another hospital. Event and alert reads expose only telemetry fields: raw usernames, patient identifiers, IPs, free-form details, resolution notes, and attack simulation identifiers are omitted or redacted.

## Row-level security (how the database enforces it)
- `db/schema.sql` turns on `ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on `tenants`, `users`, `log_sources`, `ingest_keys`, `events`, `alerts`, `handoffs`, `sessions`, `audit_log` and `break_glass_grants`.
- `response_approvals` also has forced tenant isolation. Hospital admins can change only their own tenant's display name.
- Every transaction carries the caller's tenant, role and user id in transaction-local settings (`set_config(..., true)`). They end at `COMMIT` or `ROLLBACK`, so a pooled connection never keeps one request's identity. Unset or empty means no rows and no writes.
- Login, session and ingest-key checks run through narrow `SECURITY DEFINER` functions, because they must run before the tenant is known. They return one row each.
- `soc_app` has only `SELECT`, `INSERT`, `UPDATE`, `DELETE` on the app tables (`INSERT`/`SELECT` on `audit_log`, `SELECT` on `break_glass_grants`). It cannot `TRUNCATE`, `CREATE`, or change policies.
- `migrate.py` refuses to run unless the owner is a superuser or has `BYPASSRLS`, because the lookups read across tenants by design.

## Hospital data scope (v1.2)
- `GET /api/alerts`, `/api/metrics`, `/api/exit-criteria`, `/api/analysts` and the handoff history use the caller's hospital.
- `?tenant_id=<id>` (or `?tenant=`) may only name the caller's own hospital; anything else is `403`.
- Acting on another hospital's alert, ingest key, user or log source returns `404`, the same as an id that does not exist.
- Handoff history rows carry the hospital of their alert.

## API
| Endpoint | Who | Purpose |
|---|---|---|
| `POST /api/login`, `POST /api/logout`, `GET /api/me` | users | Sessions |
| `POST /api/events` | ingest key | Ingest events; runs the built-in rules |
| `GET /api/events` | `hospital_admin`, `l1`, `l2`; vendor with break-glass | Read tenant events; supports `limit`, `before_id`, `type` and `host` filters |
| `POST /api/ingest/wazuh` | ingest key | Ingest a Wazuh integration alert |
| `GET /api/alerts` | hospital roles; vendor with break-glass | Newest 200 alerts; filter with `status`, `owner` |
| `GET /api/alerts/<id>` | hospital roles; vendor with break-glass | One tenant-scoped alert with telemetry-safe fields |
| `POST /api/alerts/<id>/ack` | `hospital_admin`, `l1`, `l2` | Acknowledge an alert |
| `POST /api/alerts/<id>/verdict` | `hospital_admin`, `l2` | Close with a standard verdict (see Detection quality), and an optional `note` |
| `POST /api/alerts/<id>/handoff` | `hospital_admin`, `l1`, `l2` | Pass an open alert to an active analyst of the same hospital: `to_actor_id` (a user id from `/api/analysts`), `note`. `to_owner` is retired (400) |
| `GET /api/assets`, `POST /api/assets`, `PATCH /api/assets/<id>` | read: hospital roles; write: `hospital_admin` | Asset inventory. Clinical classes (`mri`, `ct`, `x_ray`, `ultrasound`, `ventilator`, `patient_monitor`, `infusion_pump`) must be `agentless_medical` |
| `GET /api/data-flow` | `hospital_admin` | Last event time, accepted and rejected counts (24 h), per-source status, readiness sample |
| `POST /api/offboarding/start` | `hospital_admin` | Start offboarding: disables all logins, revokes all ingest keys, stops new writes |
| `POST /api/tenants/<id>/offboarding/{export,archive,purge}` | `vendor_admin` | Compliance export, then archive, then purge (each step needs the one before) |
| `GET /api/alerts/<id>/handoffs` | hospital roles; vendor with break-glass | Handoff history for an alert |
| `GET /api/analysts` | hospital roles | Analysts that alerts can be handed to |
| `GET /api/metrics` | hospital roles; vendor with break-glass | Counts, false-positive rate (overall and weekly), detection rate, mean time to ack |
| `GET /api/exit-criteria` | hospital roles; vendor with break-glass | The four roadmap gates, as `pass`, `fail` or `not_measured` |
| `GET /api/detection-quality` | hospital roles; vendor with break-glass | Per (rule, log source) label coverage, observed and bounded false-positive rates, tuning eligibility |
| `GET /api/soc-visibility` | hospital roles; vendor with break-glass | Asset monitoring and EDR coverage, unknown or unmanaged assets, refused requests |
| `GET/POST /api/users`, `PATCH /api/users/<id>`, `POST /api/users/<id>/disable` | `hospital_admin` | Users of one hospital; role changes and disablement revoke existing sessions |
| `GET /api/response-actions` | hospital roles | Each response action with its tier, target and `configured` flag. An unconfigured action is accepted but fails when it runs, so the console labels it before submission. Only a reviewed change in `playbooks.py` sets `configured` |
| `GET/PUT /api/detection-settings` | `hospital_admin` | The hospital's IANA `time_zone` (off-hours are read on its clock) and bounded thresholds for `OFFHOURS_ACCESS`, `HC-END-001` and `HC-OPS-002`. Fields left out keep their value; each change is audited |
| `GET/POST /api/log-sources`, `POST /api/log-sources/<id>/disable` | read: hospital roles; write: `hospital_admin` | Log sources |
| `GET/POST /api/credentials`, `POST /api/credentials/<id>/revoke` | `hospital_admin` | Ingest keys |
| `GET/POST /api/tenants` | `vendor_admin` | Hospitals |
| `GET/PUT /api/settings` | `hospital_admin` | Read or update its hospital display name |
| `GET/POST /api/alerts/<id>/response-approvals` | `hospital_admin`, `l1`, `l2` | List or request an allowlisted response action approval |
| `POST /api/response-approvals/<id>/decision` | `hospital_admin`, `l2` | Approve or reject another user's request; no action is executed |
| `GET /api/executive-summary` | `hospital_admin`, `viewer`; vendor with `metrics:read` break-glass | Monthly RED/AMBER/GREEN report in plain language (advanced tier and up; see below) |
| `GET /api/service-tier` | hospital roles | The hospital's tier, retention days, included features and response actions |
| `PUT /api/tenants/<id>/service` | `vendor_admin` | Set `service_tier` and/or `retention_days` (>= 180) |
| `POST /api/mfa/setup`, `POST /api/mfa/verify` | signed-in users | TOTP enrolment (PR 14). Needs `SOC_SECRET_KEY` |
| `POST /api/ingest/suricata` | ingest key from a `suricata_ids` source | Suricata EVE alert records (PR 16) |
| `POST /api/credentials/<id>/rotate` | `hospital_admin` | New key for the same log source; the old key stops after `overlap_minutes` |
| `GET /api/audit-events` | `hospital_admin` | Immutable audit events for the hospital (PR 19) |
| `GET /api/response-jobs` | hospital roles | Queued, running and finished response jobs (PR 19) |
| `GET /api/break-glass/grants` | `vendor_admin`, `hospital_admin` | Break-glass grants for the hospital |
| `POST /api/break-glass/grants` | `vendor_admin` | Request a break-glass grant |
| `POST /api/break-glass/grants/<id>/approve`, `/revoke`, `/review` | `hospital_admin` | Approve, revoke early, or complete the post-session review |
| `POST /api/demo`, `/api/autolabel`, `/api/reset` | `vendor_admin`, lab only | Synthetic data; need `LAB_DATABASE_URL` |

## Service tiers, response playbooks and the executive report (PR 17)
**Tiers** (`tenants.service_tier`, default `essential`; `tenants.retention_days`, default and minimum 180). Only a vendor
admin changes them. `essential` has detection, triage and the read-only `collect_triage_snapshot`. `advanced` and
`enterprise` add automated containment (maker-checker response approvals, including `medical_device_block_egress`) and
`GET /api/executive-summary`. An `essential` hospital gets `403` for those, and a request waiting for approval is also
refused (`403`) if the hospital is downgraded before it is approved. Set `EXECUTIVE_SUMMARY_MIN_TIER` to `essential`,
`advanced` or `enterprise` to move the report to another tier. The storage job keeps shared partitions for the
longest `retention_days` of any hospital (`effective_retention_days()`).

**Response playbooks** (`playbooks.py`, each pinned by SHA-256, files in `ansible/playbooks/contain/`):

| Scenario | Action | Tier | Medical equipment |
|---|---|---|---|
| Ransomware on a workstation | `isolate_host` | disruptive | refused (409) |
| Phishing or stolen account | `disable_account` | disruptive | n/a (account) |
| Patient data leak or snooping | `revoke_sessions` | disruptive | n/a (account) |
| Unwanted traffic | `block_ip`; `medical_device_block_egress` for a device | disruptive | `block_ip` on a device's address is refused; egress-only block is allowed |
| Triage enrichment | `collect_triage_snapshot` | read_only (no approver) | allowed |

As before, no playbook ships a site module: each fails until the site configures its approved one.

**Executive report.** Six lights over the last 30 days for one hospital: asset and EDR coverage, unmanaged or unknown
assets, critical/high SLA compliance, MTTD and MTTR, refused (unauthorized or cross-hospital) requests, and
`FP_TARGET` review readiness. The overall light is the worst of the six. Thresholds are returned in `methodology`.
The report holds counts, percentages and times only.

## Changes
**Docs and lab default**
- `LAB_ENDPOINTS` now defaults to `0` in the code, as well as in docker-compose. Local demos need `LAB_ENDPOINTS=1`.
- Corrected README and runbook claims that the code contradicts: MFA is built (PR 14); handoffs return from, to and time, not the note; the dashboard does not show closing notes; `docs/MULTITENANT.md` is not in the repository; the hospital-facing portal wording; the offboarding export returns counts and a digest, not the records.

**Essential fixes: approvals from trusted sources only**
- `approved_change` is honoured only from events sent with a `change_management` log source key. From any other source it is cleared, so `HC-END-004`, `HC-OPS-002` and `HC-AUD-001` alert. A sender's own claim can no longer silence them.
- `destination_approved` (`HC-DLP-002`) is still taken from the sender. Changing that needs a design decision, because it would alert on every ordinary feed.
- The dashboard asks for the executive report only for `viewer` and `hospital_admin`, which removes the 403 for `l2`.
- `docker-compose.yml` sets `LAB_ENDPOINTS` to `0` by default.
- The `tiers.py` docstring now matches `FEATURE_MIN_TIER`.

**PR 20: role-scoped hospital dashboard**
- `GET /api/me` returns the user id, which the dashboard uses for the maker-checker check.

**PR 19: vendor control-plane dashboard and read APIs**
- `GET /api/audit-events` (hospital admin) and `GET /api/response-jobs` (hospital roles). The vendor dashboard is served at `/vendor`.

**PR 17: service tiers, playbook scenarios and executive report**
- `essential`, `advanced` and `enterprise` tiers, the five response scenarios in the table above, and `GET /api/executive-summary`. See the section "Service tiers" below.

**PR 2 (deny-by-default RBAC, account classification and telemetry boundaries)**
- API routes are explicitly allowlisted by role; unlisted routes are denied. Vendor accounts have no hospital tenant and need a time-limited break-glass grant for hospital payload reads.
- Unique email identities, account type, active state and token versions are tracked. Role changes and disablement invalidate existing sessions.
- Event and alert payloads omit raw authentication secrets and unnecessary patient/user fields.

**v1.2 (tenant-scoped identity, RBAC and PostgreSQL row-level security; PR 1 of the multi-tenant work)**
- The shared `SOC_API_TOKEN` is gone. Every call is a user session or an ingest key.
- Users, roles (`hospital_admin`, `l1`, `l2`, `viewer`, `vendor_admin`), sessions and scrypt password hashes.
- The app runs as the `soc_app` role. Migrations and bootstrap run as the owner: `migrate.py` (compose service `migrate`) and `manage.py`.
- Row-level security with `FORCE` on every hospital table, transaction-local identity, and fail-closed behaviour when the identity is unset.
- Break-glass grants for the vendor admin: time-limited, read-only, audited.
- Ingest keys are bound to a log source. Keys created before v1.2 have no log source and stop working; issue new ones.
- Scripts take `--ingest-key` and `--session`. The dashboard shows a sign-in form.
- Tests: `tests/test_rbac_rls.py` (isolation as `soc_app`, inside PostgreSQL), `tests/test_identity.py` (roles and break-glass through the API), `tests/test_tenants.py` (keys, log sources, tenants).

**Deviations from the PR 1 spec, and what is not there yet**
- The column is still called `tenant`, and the API also accepts `tenant_id`. `credentials` is the existing `ingest_keys` table, now bound to a log source.
- Credentials: `POST /api/credentials/<id>/rotate` takes `overlap_minutes` (0 to 1440, default 60). The old key keeps working for that window, then stops. Keys are shown once; the list shows `key_prefix` only.
- The design document `docs/MULTITENANT.md` is referenced in older sections but is not in this repository. Its role names (Platform admin, Hospital admin, SOC analyst, Viewer) differ from the roles above, which are the ones in the code.
- Response approvals record an allowlisted action request and an independent `hospital_admin` or `l2` decision. They do not execute isolation, account-disabling or IP-blocking actions.
- The database lets `l1` update alerts (acknowledge, hand off). Only the API stops `l1` from giving a verdict. Column-level rules would move this into the database.
- New alerts, including the alert raised when break-glass access is approved, are owned round-robin by the hospital's active analysts. The owner name and the owner's user id are both stored. A hospital with no active analyst yet gets owner `unassigned`, which a handoff can change. Alerts raised before this change keep their old owner name and have no user id.
- Lab endpoints use the owner role through `LAB_DATABASE_URL`, so the lab VM holds the owner URL. Never set it with real data.
- MFA, login rate limits and lockout were added in PR 14 (see below).

**v1.1 (tenants and ingest keys, Phase 1 of the multi-tenant design)**
- New tables `tenants` (with a `default` lab tenant) and `ingest_keys` (hash only). Handoff history records the hospital.
- Ingest keys: `/api/events` and `/api/ingest/wazuh` accept a key. The tenant comes from the key. A mismatched body tenant gets `403`.
- Keys cannot call any other endpoint. Revoked and unknown keys get `401`.
- Metrics and exit gates take `?tenant=`.
- `/api/demo` stores events directly instead of calling the API through the test client.
- Tests: `tests/test_tenants.py`: cross-hospital writes and reads refused, Wazuh tenant from the key, revocation, hashed keys, scoped metrics.

**v1.0 (PostgreSQL)**
- The database is PostgreSQL 16 (was SQLite). `DATABASE_URL` sets the connection; `docker compose` runs a `db` service with a named volume.
- One connection per request, closed at the end of the request. The schema is created on the first connect to each database.
- Row-level security and per-tenant roles are not in this version. They were the next step (the design document is not in this repository).
- Weekly false-positive labels use ISO weeks (`2026-W47`). The old SQLite labels were `%Y-W%W`, so a week at a year boundary can get a different label.
- SQLite data is not migrated. The prototype data is test data, so start with an empty database.
- Tests create and drop their own PostgreSQL databases. They also check that an old `alerts` table gets the new columns.

**v0.7.1**
- The dashboard shows each alert's latest handoff under the summary ("Handoff: analyst2 -> analyst1").
  The handoff note is saved in the history, but the API does not return it, so the dashboard does not show it.
- `GET /api/alerts` adds a `last_handoff` field (null when the alert was never handed off).

**PR 16: Suricata sources, CERT-In clock check and threat taxonomy**
- `log_sources.kind` must be one of `wazuh`, `suricata_ids`, `ehr_his_audit`, `ad_iam`, `firewall_syslog`, `edr`, `custom`, `change_management`. The API and `manage.py` both refuse other values. Only `change_management` sources can set `approved_change` (see Essential fixes below).
- `POST /api/ingest/suricata` takes Suricata EVE alert records (one or a list). Only a key from a `suricata_ids` source may post. Other EVE record types are counted as ignored. Alerts are `SURICATA:<sid>`, with `source: suricata`.
- Clock check: each ingest keeps the latest drift and the largest drift in the last 24 hours per source. `GET /api/data-flow` returns `ntp_in_sync`, `max_skew_seconds` and the threshold. `ntp_in_sync` is `null` until a source has sent events. This is event age as well as clock error, so a source that batches its logs will show lag as skew.
- Alerts carry `threat_category` (`ransomware`, `phishing`, `credential_abuse_impossible_travel`, `patient_record_snooping`, `medical_device_unexpected_egress`, `unknown_network_asset`, `tampering`, `other`). Alert responses add `sla_target_minutes` (critical 15, high 240, medium 1440, low 10080) and `sla_breached`.
- `unknown_network_asset` is in the catalog but no rule uses it yet: it needs a comparison with the asset inventory.
- Tests: `tests/test_hospital_telemetry.py`.

**PR 15: container and edge hardening (OWASP Docker Cheat Sheet)**
- Compose networks: `soc_internal` is `internal: true` and carries db, migrate, soc-core and worker. `soc_edge` carries nginx only.
- nginx is the only published service: HTTPS (443) and an HTTP redirect (80). The app and database publish no ports.
- Pinned images: `postgres:16.16`, `nginx:1.28.2-alpine`, `python:3.12.16-slim`. Read-only root filesystems, `cap_drop: ALL` and `no-new-privileges` on every app and edge service.
- `app.py` trusts one proxy hop (`ProxyFix`) so the per-source login limit from PR 14 sees real client addresses.
- `.dockerignore` keeps `.env` and TLS keys out of the build context. `tests/test_container_hardening.py` fails on `latest` tags, privileged services, the Docker socket, a root app user, or an externally routed database network.
- Tests: `tests/test_container_hardening.py`. CI runs `docker compose config`.

**PR 14: TOTP MFA, login rate limits and account lockout**
- TOTP secrets are encrypted with `SOC_SECRET_KEY`. `POST /api/mfa/setup` returns a secret and an `otpauth://` URI once; `POST /api/mfa/verify` turns MFA on after a valid code.
- When MFA is on, `POST /api/login` requires `totp_code`. A code works once: the time step is recorded atomically, so a replay fails.
- Five consecutive failures lock the account for 15 minutes (`423` while locked, after the right password). Failures and lockouts are written to `audit_events` with `priority: high`.
- Sign-in attempts are rate-limited per (source address, tenant, username). Every failure gives the same message, so a caller cannot tell which factor was wrong.
- `SOC_REQUIRE_PRIVILEGED_MFA=1` confines unenrolled privileged accounts to enrolment, sign-out and `/api/me`.
- Tests: `tests/test_mfa_lockout.py`.

**PR 13: PostgreSQL boundaries, 180-day retention and the recovery drill (`docs/STORAGE.md`)**
- `events` and `audit_events` are monthly range partitions on `occurred_at`. Retention drops whole partitions older than `RETENTION_DAYS` (default and minimum 180), never individual rows.
- Idempotent ingest: an event is stored once, keyed by its `source_event_id` or a SHA-256 of its canonical payload. `POST /api/events` now reports `stored` and `duplicates`.
- Per (tenant, log source) minute quotas for events and bytes, with `429` and `Retry-After`. A noisy source cannot use another hospital's quota. Batch and body caps return `413`. Events outside the retention window return `400`.
- The worker creates and drops partitions hourly. `scripts/partition_migrate.py` converts an existing database once, in one transaction.
- `scripts/recovery_drill.py` snapshots a database and verifies a restored copy: counts, RLS, constraints, partitions, audit triggers and tenant isolation as the runtime role.
- Kafka is deferred. `docs/STORAGE.md` lists the triggers to measure first.
- Tests: `tests/test_ingest_limits.py`, `tests/test_idempotent_ingest.py`, `tests/test_retention.py`, `tests/test_recovery_drill.py`.

**PR 12: detection quality and SOC visibility**
- Standard verdicts: `true_positive_malicious`, `true_positive_benign`, `false_positive`, `inconclusive`, and unlabeled (no verdict). Legacy `tp`/`fp`/`unclear` are migrated once and no longer accepted.
- Alerts record their log source (`alerts.log_source_id`), enforced to belong to the same hospital.
- `GET /api/detection-quality`: per (rule, log source) coverage, observed FP rate, `fp_min`/`fp_max` bounds, and the `MIN_LABEL_COVERAGE` / `MIN_LABELED_SAMPLE` tuning gate. Only eligible groups are judged against `FP_TARGET`.
- The Review gate now uses this evaluation. Any eligible group above target fails it; any ineligible group keeps it `not_measured`.
- `GET /api/soc-visibility`: monitored assets, EDR coverage, unknown or unmanaged assets, and refused requests for the hospital.
- Tests: `tests/test_detection_quality.py`. Gate tests set `MIN_LABELED_SAMPLE=1` because their data has too few labels per rule for the default.

**PR 11: maker-checker approval and Ansible execution (`docs/ANSIBLE.md`)**
- The server picks the playbook from an allowlist pinned by SHA-256 digest. Clients send an action and a target.
- Disruptive actions wait in `pending_approval`. An L2 analyst or hospital admin approves; the requester cannot.
  Approval queues the job and rejection closes it. An L1 analyst cannot decide.
- Targets are validated and resolved inside the requesting hospital. Disruptive actions are refused for medical
  equipment (IEC 80001) when requested, approved and executed.
- The Ansible executor runs one playbook against one host (`--limit`) in a private workspace that is shredded afterwards.
  Results keep the PLAY RECAP counts, not raw output.
- Every request, approval, rejection, start and finish writes an audit row in the same transaction.
- Tests: `tests/test_response_actions.py`.

**PR 10: durable response queue (`response_jobs`); the outbound webhook is removed**
- Approving a response now queues one job in `response_jobs` (same transaction). A repeat with the same
  `(tenant_id, idempotency_key)` returns the existing job. The response reads `execution: "queued"` and a `job_id`.
- `worker.py` (compose service `worker`) claims due jobs with `FOR UPDATE SKIP LOCKED` through `claim_response_jobs`,
  and records outcomes through `finish_response_job`, which refuses a worker whose lease was taken over.
- A job whose worker crashes is reclaimed when its lease expires. Failures retry with exponential backoff and jitter,
  and a job that runs out of attempts is dead-lettered (`status = dead`) with its errors kept.
- Jobs wait, without using an attempt, when no executor exists for their action. PR 11 adds the executors.
- Removed: the alert webhook, its daemon threads, its three environment settings,
  its signing, and its documentation. Alerts, owners, status and handoffs are still changed only in SOC Core.
- Tests: `tests/test_response_jobs.py` covers restart survival, lease reclaim, the fenced finish, backoff and
  dead-letter, duplicate keys, tenant isolation, and a repository scan that fails if the removed integration or its settings reappear.

**v0.6**
- Simple case queue: `POST /api/alerts/<id>/handoff` passes an open alert to another analyst, and
  `GET /api/alerts/<id>/handoffs` shows the history (from, to, time). The note is stored but not returned. Closed alerts are refused (409).
- `POST /api/alerts/<id>/verdict` takes an optional `note`, kept as the alert's resolution.
- Dashboard: "Hand off" button on open alerts. The closing note is not returned by the API, so it is not shown.
- `GET /api/analysts` lists the analysts for the handoff.
- `/api/reset` also clears handoff history.

**v0.5.2**
- Wazuh rule 100201 suppresses Disk Cleanup DLL drops (exact `cleanmgr.exe` writer and path only).

**v0.5.1**
- `scripts/attack_sim.py` uses unique keys per run and counts only alerts from that run, so it passes on repeat runs.
  Regression test added.

**v0.5**
- `SUSPICIOUS_PROCESS` now catches the PowerShell encoded-command flags `-e`, `-ec`, `-enc` and `-EncodedCommand`
  when followed by a base64 payload. The old `-enc ` check missed the `-E` form that Atomic Red Team uses.
- Tests for the flag forms and for plain text that must not match (`tests/test_detect.py`).
- Wazuh rule 100200: the lab Windows VM test claim is pending team confirmation. `wazuh/README.md` step 4 says it is untested, so do not rely on it until confirmed.

**v0.4**
- Attack simulations (`scripts/attack_sim.py`) and load test (`scripts/load_test.py`) from the test plan.
- `GET /api/exit-criteria` with the four roadmap gates, and the `FP_TARGET` setting.
- Weekly false-positive rate in `/api/metrics`.
- GitHub Actions: tests and Docker build on every push.

**v0.3**
- `SOC_API_TOKEN` gates the `/api/` endpoints. The dashboard prompts for the token.
- `/api/ingest/*` also accepts `?token=` for Wazuh's built-in integration.
- Tests for the token rules.

**v0.2**
- Wazuh alerts store the file path and process in the `detail` column.
- Wazuh alerts get rule-specific response steps and file-aware dedupe.
- Existing databases are migrated automatically (adds the `detail` column).
- `LAB_ENDPOINTS` switch for the lab-only endpoints.
- Wazuh tuning rule 100200 (untested).

## Not built yet (next)
- External case tool (TheHive or Jira Service Management). v0.6 has a simple case queue inside SOC Core instead.
- Fluent Bit log shipping and Kafka buffer
- Live Wazuh connection on the VM (agents, Kali attacker VM)
- Site-approved Ansible modules for each playbook, and per-tenant inventories. The shipped playbooks fail on purpose until a site adds them.
- MISP and Sigma rule conversion
- A richer hospital-facing portal and PDF reports. Hospital staff use the same dashboard today, with role limits. Tier-based gating for the executive report exists (PR 17).
