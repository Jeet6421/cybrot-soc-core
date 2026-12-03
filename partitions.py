"""Partition readiness for the monthly events and audit_events tables (PR D).

Ingest writes each event into the partition for its own month. If the current month's partition is missing, ingest
fails now. ensure_time_partitions() creates partitions two months ahead, and it runs at migrate, at worker start and
hourly. If next month's partition is missing, that job has not run for a while (usually the worker has been down), so
ingest will fail at the month boundary. The severity rises as the boundary gets close.
"""
from datetime import datetime, timezone

PARENTS = ("events", "audit_events")
OK, WARNING, CRITICAL = "ok", "warning", "critical"
CRITICAL_WITHIN_DAYS = 7  # a missing next-month partition is critical once the boundary is this close


def month_start(moment):
    return moment.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def next_month(moment):
    first = month_start(moment)
    if first.month == 12:
        return first.replace(year=first.year + 1, month=1)
    return first.replace(month=first.month + 1)


def partition_name(parent, start):
    return f"{parent}_p{start:%Y%m}"


def status_for(missing_current, missing_next, days_to_boundary):
    """The severity rule, kept apart from the database read so every boundary can be tested."""
    if missing_current:
        return CRITICAL  # ingest into this month fails now
    if missing_next:
        return CRITICAL if days_to_boundary <= CRITICAL_WITHIN_DAYS else WARNING
    return OK


def check(conn, now=None):
    """Which partitions exist for this month and the next. to_regclass needs no grant, so the runtime role can call it
    and no schema change is needed."""
    now = now or datetime.now(timezone.utc)
    current, upcoming = month_start(now), next_month(now)
    missing_current, missing_next = [], []
    for parent in PARENTS:
        for start, bucket in ((current, missing_current), (upcoming, missing_next)):
            name = partition_name(parent, start)
            if not conn.execute("SELECT to_regclass(%s) IS NOT NULL", (f"public.{name}",)).fetchone()[0]:
                bucket.append(name)
    days = (upcoming - now).total_seconds() / 86400
    return {"status": status_for(missing_current, missing_next, days),
            "missing": missing_current + missing_next,
            "days_to_boundary": round(days, 2)}
