"""A hospital admin created by the vendor gets a one-time temporary password, and must set their own before use.

The vendor sees the temporary password once, in the POST /api/tenants response. It is never stored in plain text,
never written to the audit trail, and the account cannot use the console until it is replaced.
"""
import uuid

import psycopg

from support import PASSWORD

NEW_PASSWORD = "a brand new passphrase"


def _tid():
    return "tp-" + uuid.uuid4().hex[:10]


def _email():
    return f"admin-{uuid.uuid4().hex[:10]}@tp.example.test"


def _login(world, tenant, username, password):
    return world.client.post("/api/login", json={"tenant": tenant, "username": username, "password": password})


def _owner_rows(world, sql, params=()):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(sql, params).fetchall()


def _create_hospital(world, tid, username="admin", email=None):
    return world.client.post("/api/tenants", headers=world.vendor(), json={
        "id": tid, "name": "Temp Password Hospital", "admin_username": username,
        "admin_email": email or _email()})


def test_vendor_creates_the_admin_with_a_temporary_password_shown_once(world):
    tid = _tid()
    r = _create_hospital(world, tid)
    assert r.status_code == 201, r.get_json()
    admin = r.get_json()["admin"]
    assert admin["username"] == "admin" and admin["role"] == "hospital_admin"
    assert admin["must_change_password"] is True
    assert len(admin["temporary_password"]) >= 16

    # The response is the only place the value appears. The database keeps a hash, not the password.
    stored = _owner_rows(world, "SELECT password_hash FROM users WHERE tenant = %s AND username = 'admin'", (tid,))
    assert stored and stored[0][0].startswith("scrypt$")
    assert admin["temporary_password"] not in stored[0][0]
    # And the audit trail never holds it.
    leaked = _owner_rows(world, "SELECT count(*) FROM audit_log WHERE detail LIKE %s",
                         (f"%{admin['temporary_password']}%",))
    assert leaked[0][0] == 0


def test_temporary_password_signs_in_but_nothing_works_until_it_is_replaced(world):
    tid = _tid()
    temp = _create_hospital(world, tid).get_json()["admin"]["temporary_password"]

    r = _login(world, tid, "admin", temp)
    assert r.status_code == 200, r.get_json()
    assert r.get_json()["must_change_password"] is True
    old_token = {"Authorization": f"Bearer {r.get_json()['token']}"}

    # Everything except identity, sign-out and the password change is refused.
    blocked = world.client.get("/api/alerts", headers=old_token)
    assert blocked.status_code == 403
    assert "new password is required" in blocked.get_json()["error"]
    me = world.client.get("/api/me", headers=old_token).get_json()
    assert me["must_change_password"] is True

    # A wrong current password is refused, and it is not a 401 (the console would read that as a dead session).
    wrong = world.client.post("/api/me/password", headers=old_token,
                              json={"current_password": "not the temporary one", "new_password": NEW_PASSWORD})
    assert wrong.status_code == 400
    short = world.client.post("/api/me/password", headers=old_token,
                              json={"current_password": temp, "new_password": "short"})
    assert short.status_code == 400
    same = world.client.post("/api/me/password", headers=old_token,
                             json={"current_password": temp, "new_password": temp})
    assert same.status_code == 400

    changed = world.client.post("/api/me/password", headers=old_token,
                                json={"current_password": temp, "new_password": NEW_PASSWORD})
    assert changed.status_code == 200, changed.get_json()
    new_token = {"Authorization": f"Bearer {changed.get_json()['token']}"}
    assert changed.get_json()["must_change_password"] is False

    # The new session works; the old one and the temporary password do not.
    assert world.client.get("/api/me", headers=new_token).get_json()["must_change_password"] is False
    assert world.client.get("/api/me", headers=old_token).status_code == 401
    assert _login(world, tid, "admin", temp).status_code == 401
    assert _login(world, tid, "admin", NEW_PASSWORD).status_code == 200


def test_the_temporary_password_cannot_be_reused_after_the_change(world):
    tid = _tid()
    temp = _create_hospital(world, tid).get_json()["admin"]["temporary_password"]
    old_token = {"Authorization": f"Bearer {_login(world, tid, 'admin', temp).get_json()['token']}"}
    assert world.client.post("/api/me/password", headers=old_token,
                             json={"current_password": temp, "new_password": NEW_PASSWORD}).status_code == 200
    # The session that made the change has ended with it, so the same token is refused now.
    again = world.client.post("/api/me/password", headers=old_token,
                              json={"current_password": temp, "new_password": "yet another passphrase"})
    assert again.status_code == 401


def test_a_normal_hospital_user_is_not_forced_to_change_anything(world):
    # City's seeded admin was created with a password the operator chose. It has no temporary flag.
    r = _login(world, "city-hospital", "admin", PASSWORD)
    assert r.status_code == 200
    assert r.get_json()["must_change_password"] is False
    headers = {"Authorization": f"Bearer {r.get_json()['token']}"}
    assert world.client.get("/api/alerts", headers=headers).status_code == 200


def test_a_hospital_is_created_with_its_admin_or_not_at_all(world):
    shared_email = _email()
    first = _create_hospital(world, _tid(), email=shared_email)
    assert first.status_code == 201

    tid = _tid()
    clash = _create_hospital(world, tid, email=shared_email)
    assert clash.status_code == 409
    # The hospital row was rolled back with the refused admin.
    assert _owner_rows(world, "SELECT count(*) FROM tenants WHERE id = %s", (tid,))[0][0] == 0


def test_the_admin_fields_are_checked_before_anything_is_written(world):
    tid = _tid()
    bad_user = world.client.post("/api/tenants", headers=world.vendor(),
                                 json={"id": tid, "admin_username": "A!", "admin_email": _email()})
    assert bad_user.status_code == 400
    bad_mail = world.client.post("/api/tenants", headers=world.vendor(),
                                 json={"id": tid, "admin_username": "admin", "admin_email": "not-an-email"})
    assert bad_mail.status_code == 400
    assert _owner_rows(world, "SELECT count(*) FROM tenants WHERE id = %s", (tid,))[0][0] == 0


def test_a_hospital_without_an_admin_is_still_created_as_before(world):
    tid = _tid()
    r = world.client.post("/api/tenants", headers=world.vendor(), json={"id": tid, "name": "Bare"})
    assert r.status_code == 201
    assert "admin" not in r.get_json()


def test_only_the_vendor_can_create_a_hospital_admin(world):
    tid = _tid()
    r = world.client.post("/api/tenants", headers=world.session("city-hospital", "hospital_admin"),
                          json={"id": tid, "admin_username": "sneaky", "admin_email": _email()})
    assert r.status_code == 403


def test_the_owner_command_line_resets_a_lost_password_and_the_admin_must_change_it(world):
    import manage

    tid = _tid()
    temp = _create_hospital(world, tid).get_json()["admin"]["temporary_password"]
    old = {"Authorization": f"Bearer {_login(world, tid, 'admin', temp).get_json()['token']}"}
    typed = "operator typed this one"
    with psycopg.connect(world.owner_url) as conn:
        manage.reset_password(conn, tid, "admin", typed)
        conn.commit()

    assert world.client.get("/api/me", headers=old).status_code == 401  # sessions ended
    r = _login(world, tid, "admin", typed)
    assert r.status_code == 200 and r.get_json()["must_change_password"] is True
    assert world.client.get("/api/alerts", headers={"Authorization": f"Bearer {r.get_json()['token']}"}).status_code == 403


def test_a_vendor_admin_reset_by_the_owner_must_change_before_the_control_plane(world):
    import manage

    # A separate vendor account, so the shared vendor fixture's password is never changed here.
    username = "vend-" + uuid.uuid4().hex[:8]
    temp = "temporary vendor passphrase"
    with psycopg.connect(world.owner_url) as conn:
        manage.create_user(conn, "platform", username, "vendor_admin", PASSWORD, _email())
        manage.reset_password(conn, "platform", username, temp)
        conn.commit()

    r = _login(world, "platform", username, temp)
    assert r.status_code == 200 and r.get_json()["must_change_password"] is True
    old = {"Authorization": f"Bearer {r.get_json()['token']}"}
    assert world.client.get("/api/tenants", headers=old).status_code == 403

    changed = world.client.post("/api/me/password", headers=old,
                                json={"current_password": temp, "new_password": NEW_PASSWORD})
    assert changed.status_code == 200, changed.get_json()
    new = {"Authorization": f"Bearer {changed.get_json()['token']}"}
    assert world.client.get("/api/tenants", headers=new).status_code == 200
