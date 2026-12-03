"""ingest_rate is tied to the log source and hospital it counts for (PR E). A quota window that names another hospital's
source, or no source at all, is refused by the database, not left to application code."""
import psycopg
import pytest

from support import CITY

WINDOW = "2099-01-03T00:00:00Z"  # far from any real minute, so these rows never collide with ingest


def _source_id(owner, tenant, name):
    return owner.execute("SELECT id FROM log_sources WHERE tenant = %s AND name = %s", (tenant, name)).fetchone()[0]


def test_the_composite_foreign_key_names_both_columns(world):
    with psycopg.connect(world.owner_url) as owner:
        definition = owner.execute(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'ingest_rate_log_source_tenant_fk'"
        ).fetchone()[0]

    assert "FOREIGN KEY (log_source_id, tenant_id) REFERENCES log_sources(id, tenant)" in definition


def test_a_window_for_another_hospitals_source_is_refused(world):
    with psycopg.connect(world.owner_url) as owner:
        city_source = _source_id(owner, CITY, "ehr-feed")

    with pytest.raises(psycopg.errors.ForeignKeyViolation), psycopg.connect(world.owner_url) as owner:
        owner.execute("INSERT INTO ingest_rate(tenant_id, log_source_id, window_start) VALUES (%s, %s, %s)",
                      ("ortho-clinic", city_source, WINDOW))


def test_a_window_with_no_source_is_refused(world):
    with pytest.raises(psycopg.errors.ForeignKeyViolation), psycopg.connect(world.owner_url) as owner:
        owner.execute("INSERT INTO ingest_rate(tenant_id, log_source_id, window_start) VALUES (%s, 0, %s)",
                      (CITY, WINDOW))


def test_a_window_for_the_hospitals_own_source_is_accepted(world):
    with psycopg.connect(world.owner_url) as owner:
        city_source = _source_id(owner, CITY, "ehr-feed")
        owner.execute("INSERT INTO ingest_rate(tenant_id, log_source_id, window_start) VALUES (%s, %s, %s)",
                      (CITY, city_source, WINDOW))
        owner.execute("DELETE FROM ingest_rate WHERE tenant_id = %s AND log_source_id = %s AND window_start = %s",
                      (CITY, city_source, WINDOW))
        owner.commit()
