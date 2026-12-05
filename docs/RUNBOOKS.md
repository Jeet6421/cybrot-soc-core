# Runbooks

These procedures are for the people who run the SOC. Each step names the API route or screen it uses, and the role that may do it. Use the dashboard where it has a control; the API is the same action.

## 1. Onboard a hospital (reference: 100 beds)

Reference profile: one acute-care hospital, about 100 beds, with a radiology department, an ED, an ICU, and an IT team of three to five people.

1. **Create the hospital and its first admin (vendor).** `POST /api/tenants` with `id`, `name`, `admin_username` and `admin_email`. The id is lowercase letters, digits and dashes. The response holds a random temporary password for the admin. The vendor console shows it once. Copy it, pass it to the admin yourself, and do not paste it into a ticket or chat. It cannot be shown again. If it is lost, the server sets a new temporary password with `docker compose run --rm migrate python manage.py reset-password <tenant-id> <username>`. The vendor console cannot reset a hospital admin's password.
   At first sign-in the admin must set their own password. Until they do, the console shows only the password screen.
2. **Create the users (hospital admin).** `POST /api/users` for each person: `hospital_admin` for the IT lead, `l1` and `l2` for analysts, `viewer` for managers. Give each person a unique password. Do not share accounts.
3. **Register log sources (hospital admin).** `POST /api/log-sources` once per feed, for example `ehr-wazuh`, `ad-logins`, `firewall`. Disable a feed you no longer use rather than deleting it.
4. **Inventory the assets (hospital admin).** `POST /api/assets` per device. Use the criteria below:
   - Clinical equipment (`mri`, `ct`, `x_ray`, `ultrasound`, `ventilator`, `patient_monitor`, `infusion_pump`) is **`agentless_medical`**. Never install an agent on it. The API refuses any other mode for these classes.
   - Workstations and servers in corporate networks are `edr_managed` when the agent is installed.
   - Network gear is `network_infra`. Anything else you cannot manage is `unmanaged`, with a note.
   - Set `criticality` (`low` to `critical`). Radiology and ICU devices are `critical`.
   Typical 100-bed inventory: about 6 to 12 imaging devices, 2 to 4 ventilators or monitoring hubs, about 80 to 120 workstations, 10 to 20 servers, and the network estate.
5. **Issue an ingest key per feed (hospital admin).** `POST /api/credentials` with `log_source_id`. The response shows the secret **once**. Copy it into the sender's configuration. Only its hash is stored; the list shows `key_prefix` only.
6. **Verify the data flow (hospital admin).** `GET /api/data-flow`. Confirm each source shows a recent `last_seen_event_ts`, `accepted_24h` is greater than zero, and `readiness.normalized` equals `readiness.checked`. A source that never arrives is a configuration fault, not a quiet day.

**Rotation (every 90 days, or at once after a suspected leak).** `POST /api/credentials/<id>/rotate` with `overlap_minutes`. Use 60 by default, so the sender can switch to the new key without a gap. Then `POST /api/credentials/<old id>/revoke` once the sender uses the new key. Use `overlap_minutes: 0` for a leak: the old key stops at once, and the sender will stop until you give it the new key.

## 2. Intra-tenant handoffs

A handoff passes an open alert to another active analyst **of the same hospital**.

1. Open the alert and choose **Hand off**. The dashboard lists active analysts from `GET /api/analysts`.
2. The request carries `to_actor_id` (the analyst's user id) and a note. The note says what the next owner should do.
3. The API refuses a target that is not an active `l1`, `l2` or `hospital_admin` of this hospital (400). The database enforces the same rule, so a direct write cannot bypass it.
4. A handoff to yourself, to a disabled user, or to a user of another hospital is refused.
5. The alert's owner and the handoff history update together. The history keeps the hospital, both users and the note.

`to_owner` (a name) is retired. Old clients receive 400 and should send `to_actor_id`.

## 3. Vendor break-glass (support access to hospital data)

The vendor cannot see a hospital's data without the hospital's approval. The flow has three steps:

1. **Request (vendor).** The vendor requests a grant for a hospital, with a scope (`alerts:read` by default), a ticket reference, and a time-to-live.
2. **Approve (hospital admin).** The hospital admin reviews the request and approves or rejects it. Approval is the only way a grant becomes active.
3. **Use and revoke.** The vendor reads within the scope until the grant expires. The hospital admin can revoke it at any time. Every read, approval and revocation is written to the audit trail.

Grants do not carry standing access: when the time-to-live passes, the grant stops working without any action. Review active grants in the audit trail at each support ticket's close.

## 4. Offboard a hospital

Offboarding moves a hospital through three states: `active`, then `offboarding`, then `archived`, then `purged`. Each step needs the one before it. The database refuses any other order.

**Step 1: start (hospital admin).** `POST /api/offboarding/start`. This:
- disables every user's login and advances their session version, so existing sessions stop;
- revokes every ingest key, so senders are refused (401);
- stops new writes for the hospital (409 on any change).

Once logins are disabled, nobody at the hospital can read the data. Take any handover copy before you start, or use the export in step 2.

**Step 2: export (vendor).** `POST /api/tenants/<id>/offboarding/export`. This returns only the record counts and a SHA-256 digest, not the records, and writes a `tenant.export` audit row. Give the counts and digest to the hospital's compliance contact and keep the digest. Archive is refused until an export exists. The records themselves come from the handover copy taken before you start.

**Step 3: archive (vendor).** `POST /api/tenants/<id>/offboarding/archive`. The hospital's data is read-only and retained for the agreed period.

**Step 4: purge (vendor).** `POST /api/tenants/<id>/offboarding/purge`, only after the retention period and the hospital's written instruction. Purge removes events, alerts, handoffs, assets, log sources, keys and sessions, and anonymises users. The audit trail is kept: `tenant.offboarding.start`, `tenant.export`, `tenant.archive` and `tenant.purge` remain as the record of what happened. The tenant becomes `purged` and cannot be reused.

Check after each step: `GET /api/tenants` (vendor) shows the `lifecycle_state`. A hospital that is not `purged` must still meet the retention rules in its contract.

## 5. Report a reportable incident to CERT-In within 6 hours (PR 18)

CERT-In expects a reportable cyber incident to be reported within 6 hours of noticing it. The clock starts when the SOC raises the alert (`detected_at`), and the deadline is always `detected_at + 6 hours`. The database computes it, so nobody can move it.

**Which alerts start the clock.** An alert is flagged `cert_in_reportable` when it is raised, if it is `high` or `critical` and its threat category is `ransomware`, `phishing`, `patient_record_snooping`, `medical_device_unexpected_egress` or `tampering`. Failed-login bursts and unknown-network-asset alerts are not flagged: they are noisy, and a wrong flag starts a clock on something nobody has to report. **This list is a pilot default, not legal advice. The hospital's compliance owner must confirm it before go-live** (`hospital.CERT_IN_REPORTABLE_CATEGORIES`). Alerts raised before PR 18 are not tracked.

**Watch the clock.** `GET /api/cert-in/sla` (any hospital role) lists the reportable alerts that still have no report: `overdue` (the deadline has passed, `minutes_remaining` is negative) and `due_soon` (the deadline is within `CERT_IN_DUE_SOON_MINUTES`, default 120; override with `?due_soon_minutes=`). `counts` also shows how many reports went in on time and late. Check it at every shift start, and work the list from the top: it is ordered by deadline.

**Report it.**
1. A `hospital_admin` or `l2` submits the report to CERT-In through its official channel, and notes the reference CERT-In returns.
2. In the same shift, they record it: `POST /api/alerts/<id>/cert-in-report` with `{"reference_id": "<CERT-In reference>"}`. If the report went out earlier than you are recording it, add `"submitted_at": "2026-11-28T10:15:00+05:30"` (ISO 8601 with a UTC offset; not in the future, not before the alert was detected). Otherwise the time is now.
3. The response says `within_sla`. A late report is still recorded, and shows under `reported_late`.

`l1` and `viewer` cannot record a report, and the database refuses it even if the application did not.

**Things to know.**
- Every report writes an `alert.cert_in.reported` audit event in the same transaction as the update. If the audit row cannot be written, the report is not recorded and you will get an error: try again.
- **A recorded report is final.** It cannot be replaced, cleared or edited through the application, or by an ordinary `UPDATE` even from the database owner (a trigger refuses it). This keeps it usable as evidence. Check the reference before you submit. If it was wrong, add a correction to the alert's closing note and tell the vendor admin; do not look for a way to edit it.
- The reference is 3 to 64 letters, digits, `.`, `_`, `/` or `-`. Anything else is refused, never shortened.
- Reporting to CERT-In does not close the alert. Triage and the verdict carry on as usual.

## 6. Backup drill: 3-2-1 and a ransomware-resistant copy (PR 18)

Run this at least quarterly, and after any change to where backups are stored. The reasoning and the manifest format are in [STORAGE.md](STORAGE.md#3-2-1-and-ransomware-resistant-worm-backups).

1. Update the backup manifest (copy `docs/drills/backup-manifest.example.json`): every copy of the data, with its medium and location, and for the immutable copy its lock end date and everyone and everything that can reach it.
2. Check the layout. This needs no database, so run it from any host:

       python scripts/recovery_drill.py backups manifest.json

   It must show `0 failed`: at least 3 copies, at least 2 media, and at least 1 WORM (lock still running) or offline copy that `soc_app` cannot reach.
3. From the soc-core container (the runtime user), also prove the immutable copy cannot be written from the app host: `python scripts/recovery_drill.py backups manifest.json --probe-writes` (set a local `path` on a copy that is mounted there).
4. Restore the latest base backup to a scratch instance and run the restore drill with the manifest. It checks the restored database too:

       MIGRATE_DATABASE_URL=... DATABASE_URL=... python scripts/recovery_drill.py verify snapshot.json \
           --backup-manifest manifest.json

   It must show `0 failed`, including `force rls ...` on every tenant table and the `audit immutability` checks.
5. File the output with the drill record. A failing line is a finding: fix it and run the drill again; do not point the app at a restored database that failed.

## 7. Partition warning or critical (PR D)

Symptom: `docker compose ps` shows the `worker` container as `unhealthy`, and its log has a line such as `partition readiness critical: missing events_p202612; 4.2 days to the month boundary`.

Meaning: ingest writes each event into its month's partition. A **critical** status means the current month is missing (ingest fails now), or next month is missing with 7 days or fewer to the boundary (ingest fails at the boundary). A **warning** means next month is missing with more than 7 days to go. Events for a month that has no partition cannot be stored.

1. Read the missing names: `docker compose logs worker --tail=50`.
2. Check the worker and database are up: `docker compose ps worker db`. If the worker is down, bring it back with `docker compose up -d worker`.
3. Create the partitions by hand. This is idempotent and creates the months ahead: `docker compose run --rm migrate python migrate.py`.
4. Restart the worker so it runs the storage check now: `docker compose restart worker`. The check runs at start and then hourly. Wait for `docker compose ps` to show `healthy`.
5. If the migrate step fails, or the partition is still missing after step 4, treat it as an incident: events for that month are at risk. Record it on the incident log, and follow section 5 if it is reportable.

The repository has no pager integration. The unhealthy state and the log line are the alert. Connect them to the hospital's monitoring if it is not already watched.
