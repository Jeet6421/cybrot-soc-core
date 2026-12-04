"""Durable response-job worker (response_jobs).

Approved responses are queued in PostgreSQL by the approval decision. This process claims due jobs,
runs the executor registered for each action type, and records the outcome. The queue is the record:
a job survives a restart, a crashed worker's job is reclaimed when its lease expires, and a job that keeps
failing is dead-lettered instead of retried forever.

Executors must be idempotent: the same job can run again after a crash, and each job carries its
idempotency_key for the downstream system to use. An executor never changes alerts, owners or status.
"""
import os
import random
import socket
import time
import uuid
from datetime import timedelta

import psycopg
from psycopg.types.json import Jsonb

import app as soc
import hospital
import partitions

LEASE_SECONDS = int(os.environ.get("WORKER_LEASE_SECONDS", "120"))
BATCH = int(os.environ.get("WORKER_BATCH", "10"))
POLL_SECONDS = float(os.environ.get("WORKER_POLL_SECONDS", "5"))
MAINTENANCE_SECONDS = float(os.environ.get("STORAGE_MAINTENANCE_SECONDS", "3600"))
BACKOFF_BASE = 5      # seconds before the first retry
BACKOFF_CAP = 900     # longest wait between attempts
# Touched on every loop pass. The compose healthcheck fails when it is stale, which means the loop is stuck.
# /tmp is tmpfs in the container, so the file is never written to disk.
HEARTBEAT_FILE = os.environ.get("WORKER_HEARTBEAT_FILE", "/tmp/worker-heartbeat")
HEARTBEAT_MAX_AGE_SECONDS = 900  # longer than one Ansible job's default 600 s timeout, so a long job is not a hang
# The last storage check's status (ok, warning, critical or unknown), written each maintenance pass. The healthcheck
# reads it, so a missing partition makes the container unhealthy and shows in `docker compose ps`.
READINESS_FILE = os.environ.get("WORKER_READINESS_FILE", "/tmp/partition-readiness")
# How often the silent-source check runs (PR I). A quiet source is reported at most this long after it passes its threshold.
SILENCE_CHECK_SECONDS = float(os.environ.get("SILENT_SOURCE_CHECK_SECONDS", "300"))
SILENT_RULE = "SILENT_LOG_SOURCE"
SILENT_STEP = ("Check that the source and its connector are running and that the hospital is still sending. Restore "
               "the feed, or record why it is paused, then close this alert.")


class Retryable(Exception):
    """A transient failure (network, timeout, busy device). The job is retried after a backoff."""


class Permanent(Exception):
    """A failure that retrying cannot fix (bad target, action refused). The job is dead-lettered at once."""


# action_type -> callable(job_row) -> dict. main() fills this with the Ansible executors (ansible_runner.py).
# With no executor for an action, its jobs wait (deferred) and no attempt is used.
EXECUTORS = {}


def backoff_seconds(attempt, rng=random):
    """Exponential backoff with equal jitter: half the ceiling is fixed, half is random, so retries from many
    jobs spread out instead of arriving together."""
    ceiling = min(BACKOFF_CAP, BACKOFF_BASE * (2 ** max(0, attempt - 1)))
    return ceiling / 2 + rng.uniform(0, ceiling / 2)


def _finish(conn, job_id, worker_id, outcome, result=None, error=None, retry_seconds=0):
    row = conn.execute(
        "SELECT finish_response_job(%s, %s, %s, %s, %s, %s) AS outcome",
        (job_id, worker_id, outcome, Jsonb(result or {}), error, int(retry_seconds))).fetchone()
    conn.commit()
    if row["outcome"] == "lost_lease":
        print(f"job {job_id}: lease was taken over by another worker; this result was not recorded", flush=True)
    return row["outcome"]


def run_once(conn, worker_id, executors=None, limit=None, lease=None, rng=None):
    """Claim due jobs and run them. Returns how many jobs were claimed (0 means nothing was due)."""
    executors = EXECUTORS if executors is None else executors
    rng = rng or random
    rows = conn.execute("SELECT * FROM claim_response_jobs(%s, %s, %s)",
                        (worker_id, limit or BATCH, lease or LEASE_SECONDS)).fetchall()
    conn.commit()  # the lease is recorded before any work starts
    for job in rows:
        executor = executors.get(job["action_type"])
        if executor is None:
            # No executor yet for this action: leave the job queued for a later worker, without counting the attempt.
            _finish(conn, job["job_id"], worker_id, "defer", retry_seconds=POLL_SECONDS * 12)
            continue
        try:
            result = executor(job)
        except Permanent as e:
            _finish(conn, job["job_id"], worker_id, "dead", error=type(e).__name__ + ": " + str(e))
        except Retryable as e:
            _finish(conn, job["job_id"], worker_id, "retry", error=type(e).__name__ + ": " + str(e),
                    retry_seconds=backoff_seconds(job["attempts"], rng))
        except Exception as e:  # an unexpected fault is treated as transient; the error text is not stored
            _finish(conn, job["job_id"], worker_id, "retry", error=type(e).__name__,
                    retry_seconds=backoff_seconds(job["attempts"], rng))
        else:
            _finish(conn, job["job_id"], worker_id, "succeeded", result=result)
    return len(rows)


def maintain_storage(conn):
    """Create the upcoming monthly partitions, then drop partitions that have passed the retention window. Both are
    SECURITY DEFINER functions, so the runtime role can call them and nothing else. Returns what changed."""
    created = conn.execute("SELECT ensure_time_partitions()").fetchone()[0]
    # Partitions are shared, so keep them as long as the longest-retaining hospital needs (tenants.retention_days).
    dropped = conn.execute("SELECT partition_name, rows_dropped "
                           "FROM drop_expired_partitions(effective_retention_days(%s))",
                           (soc.RETENTION_DAYS,)).fetchall()
    conn.commit()
    return created, [(row[0], row[1]) for row in dropped]


def check_silent_sources(now=None, connect=None):
    """Raise a SILENT_LOG_SOURCE alert for each active source that has gone quiet past its threshold (PR I).

    A source that has never reported is not checked, and a disabled one is not either. While a source's earlier alert is
    still open it gets no second one. Once that alert is closed, a source that is still quiet gets a new one. Each alert
    is written under its hospital's own ingest identity, so row-level security applies to it. Returns the ids raised."""
    now = now or soc.utc_now()
    connect = connect or soc.connect
    with connect() as conn:
        sources = conn.execute("SELECT * FROM silent_log_sources()").fetchall()
    raised = []
    for src in sources:
        minutes = hospital.silence_after_minutes(src["source_kind"], src["source_silence_minutes"])
        quiet = now - src["source_last_reported"]
        if minutes is None or quiet <= timedelta(minutes=minutes):
            continue
        sid, tenant = src["source_id"], src["source_tenant"]
        with connect() as conn:
            soc._bind(conn, tenant, "ingest", None)
            open_alert = conn.execute(
                "SELECT 1 FROM alerts WHERE tenant=%s AND rule=%s AND log_source_id=%s AND status <> 'closed'",
                (tenant, SILENT_RULE, sid)).fetchone()
            if open_alert:
                continue
            alert_id = soc.raise_alert(
                conn, tenant, SILENT_RULE, hospital.silence_severity(src["source_kind"]),
                f"{src['source_name']} has sent no events for {int(quiet.total_seconds() // 60)} minutes "
                f"(threshold {minutes})",
                f"silent-source:{sid}", now,
                detail=f"last report {src['source_last_reported']:%Y-%m-%d %H:%M} UTC",
                step=SILENT_STEP, log_source_id=sid)
        if alert_id:
            raised.append(alert_id)
    return raised


def heartbeat():
    """Record that the loop is still turning. Writing it must never stop the worker."""
    try:
        with open(HEARTBEAT_FILE, "a"):
            pass
        os.utime(HEARTBEAT_FILE, None)
    except OSError:
        pass


def record_readiness(status):
    """Keep the last storage status where the healthcheck can read it. Never stops the worker."""
    try:
        with open(READINESS_FILE, "w") as f:
            f.write(status)
    except OSError:
        pass


def healthy():
    """Compose healthcheck: the loop turned recently, and the last storage check found every partition it needs."""
    try:
        age = time.time() - os.path.getmtime(HEARTBEAT_FILE)
        with open(READINESS_FILE) as f:
            status = f.read().strip()
    except OSError:
        return False
    return age < HEARTBEAT_MAX_AGE_SECONDS and status == partitions.OK


def main():
    # Register the Ansible executors. Imported here, after the exception classes exist, to avoid a cycle.
    import ansible_runner
    EXECUTORS.update(ansible_runner.executors())
    worker_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
    print(f"worker {worker_id} started", flush=True)
    next_maintenance = 0.0
    next_silence_check = 0.0
    while True:
        heartbeat()
        if time.monotonic() >= next_silence_check:
            try:
                for alert_id in check_silent_sources():
                    print(f"silent log source: alert {alert_id} raised", flush=True)
                next_silence_check = time.monotonic() + SILENCE_CHECK_SECONDS
            except Exception as e:  # a failed check must never stop the worker; retry in five minutes
                print(f"silent-source check failed: {type(e).__name__}; retrying in 300 seconds", flush=True)
                next_silence_check = time.monotonic() + 300
        if time.monotonic() >= next_maintenance:
            try:
                with soc.connect() as conn:
                    created, dropped = maintain_storage(conn)
                    readiness = partitions.check(conn)  # after creating: a partition made just now counts
                print(f"storage maintenance: {created} partitions created; dropped {dropped}", flush=True)
                record_readiness(readiness["status"])
                if readiness["status"] != partitions.OK:
                    print(f"partition readiness {readiness['status']}: missing {', '.join(readiness['missing'])}; "
                          f"{readiness['days_to_boundary']} days to the month boundary", flush=True)
                next_maintenance = time.monotonic() + MAINTENANCE_SECONDS
            except Exception as e:  # maintenance must never stop the worker; retry in five minutes
                record_readiness("unknown")
                print(f"storage maintenance failed: {type(e).__name__}; retrying in 300 seconds", flush=True)
                next_maintenance = time.monotonic() + 300
        try:
            with soc.connect() as conn:
                claimed = run_once(conn, worker_id)
        except psycopg.OperationalError as e:
            print(f"worker database error: {type(e).__name__}; retrying", flush=True)
            time.sleep(POLL_SECONDS)
            continue
        if claimed == 0:
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    # Run through the importable module, so the exception classes are the same objects ansible_runner imports.
    import worker
    worker.main()
