# Console UX decisions

This log records product and design decisions for the hospital console (`static/`). Each entry says what we decided, why, and what it does not change. Policy decisions that touch the data model, the tests or the runbooks are listed under "Needs a team decision" and are not made here.

## Decided in this change

### 1. Triage opens in priority order
- The queue sorts by severity (critical, high, medium, low), then by the alert that has waited longest. "Newest first" remains available in the Sort menu.
- Why: an analyst starting a shift needs the most serious oldest alert first. Newest-first hid aged high-severity alerts under fresh noise.
- Not changed: the server-side alert list and its 200-row window.

### 2. Actions the site has not configured cannot be requested
- When the selected response action is not configured at this site, the "Request response" button is disabled. The warning says no approved module is configured, so the action cannot run, and the analyst should contain the host through hospital IT and record it in the handoff.
- Why: an approved request for an unconfigured action is accepted and then fails when it runs. That costs a second approval and a failed job, and it teaches analysts that response is broken. Disabling it up front, with the reason shown, is the honest state.
- Not changed: the playbooks stay `configured=False`. Turning an action on needs a reviewed playbook, a digest pin update and a site-specific module (see docs/ANSIBLE.md).

### 3. The executive report is shown only to roles that can read it
- The Quality tab renders the executive section only for `viewer` and `hospital_admin`. L1 and L2 do not see an empty or error panel for it.
- When the hospital's service tier does not include the report, the panel says so in a card with the server's reason. It no longer shows a bare error line.
- Why: the API returns 403 to other roles, so the section was an error by design for them.

### 4. The executive report prints with a hospital header
- Printing the report adds a header with the hospital name, the period (last 30 days) and the print time. Board and regulator copies need to say which hospital and when.

### 5. Empty states say what happens next
- "No response jobs yet" now explains that a job appears as soon as a request is submitted. Previously it read as a broken list.

## Not changed, and why

### Handoff notes stay write-only on the dashboard
- The notes are a documented and tested policy (`docs/RUNBOOKS.md`, `tests/test_policy_alignment.py`, `tests/test_handoff.py`): the history shows who handed off to whom and when, and the note text is never returned to other roles. Showing notes on the L2 dashboard reverses that policy.
- The dashboard shows the handoff as "from -> to" and the time. That is the current, tested behaviour.
- Proposal for a decision: a fixed-choice handoff reason (for example "awaiting containment", "needs verdict", "CERT-In clock") that every role can read. It answers what L2 needs without exposing free text. Needs sign-off from the owners of the privacy policy and the tests.

### The executive report is not opened to L2
- The API restricts the report to viewer and hospital_admin. Changing that is an API and policy change, not a UI change.

### Tier upgrades are a commercial action
- The executive summary and automated containment need the `advanced` tier. The console states the gate. Upgrading a hospital is done by the vendor admin, not by the console.

## Needs a team decision

- **Containment modules.** isolate_host, disable_account, block_ip and revoke_sessions need a site-specific module (EDR, firewall, directory). We need the product list for each hospital before any playbook can be set to `configured=True`.
- **Handoff reason field.** See the proposal above.

## Deferred

- **Keyboard shortcuts for triage.** Worth doing after the queue's focus behaviour is verified with a screen reader on the target browsers.
- **Alert age column.** Waits until the timestamp format and time zone handling are verified across the ingest sources.
