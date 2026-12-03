"""Login protection (PR 14): TOTP enrolment and sign-in, anti-replay, lockout, rate limits and the MFA gate.

Each test creates its own user, so a lockout or rate limit in one test cannot reach another."""
import time
import uuid

import psycopg

import auth
import manage
from support import CITY, ORTHO, PASSWORD

SECRET_KEY = "test-secret-key-for-pr14"


def new_username(world):
    username = f"mfa-{uuid.uuid4().hex[:8]}"
    r = world.client.post("/api/users", json={"username": username, "email": f"{username}@example.test",
                                              "role": "l1", "password": PASSWORD},
                          headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 201, r.get_json()
    return username


def sign_in(world, username, password=PASSWORD, code=None):
    body = {"tenant": CITY, "username": username, "password": password}
    if code is not None:
        body["totp_code"] = code
    return world.client.post("/api/login", json=body)


def enrol(world, username, monkeypatch):
    """Turns MFA on for the user through the real endpoints. Returns the secret."""
    monkeypatch.setenv("SOC_SECRET_KEY", SECRET_KEY)
    token = sign_in(world, username).get_json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    setup = world.client.post("/api/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.get_json()
    secret = setup.get_json()["secret"]
    assert setup.get_json()["otpauth_uri"].startswith("otpauth://totp/")
    ok = world.client.post("/api/mfa/verify", json={"code": auth.totp(secret)}, headers=headers)
    assert ok.status_code == 200 and ok.get_json() == {"mfa_enabled": True}
    return secret


def high_priority_audit(world, username, action):
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(
            "SELECT count(*) FROM audit_events a JOIN users u ON u.id = a.actor_id "
            "WHERE u.tenant = %s AND u.username = %s AND a.action = %s AND a.metadata->>'priority' = 'high'",
            (CITY, username, action)).fetchone()[0]


# ---- TOTP enrolment and sign-in --------------------------------------------------------------------

def next_step(secret):
    """A code for the next 30-second step. Enrolment used the current step, so sign-in needs a later one."""
    return auth.totp(secret, at=time.time() + auth.TOTP_STEP)


def test_enrolment_then_sign_in_needs_a_code_and_a_code_works_once(world, monkeypatch):
    username = new_username(world)
    secret = enrol(world, username, monkeypatch)

    no_code = sign_in(world, username)
    assert no_code.status_code == 401 and no_code.get_json()["mfa_required"] is True

    used = next_step(secret)
    assert sign_in(world, username, code=used).status_code == 200
    replay = sign_in(world, username, code=used)
    assert replay.status_code == 401, "the same code must not work twice"


def test_enrolment_is_refused_once_mfa_is_on(world, monkeypatch):
    username = new_username(world)
    secret = enrol(world, username, monkeypatch)
    signed = sign_in(world, username, code=next_step(secret))
    assert signed.status_code == 200
    headers = {"Authorization": f"Bearer {signed.get_json()['token']}"}
    again = world.client.post("/api/mfa/setup", headers=headers)
    assert again.status_code == 409


def test_wrong_code_is_refused_with_the_same_message_as_a_wrong_password(world, monkeypatch):
    username = new_username(world)
    enrol(world, username, monkeypatch)
    wrong_code = sign_in(world, username, code="abcdef")
    wrong_password = sign_in(world, username, password="not the password", code="123456")
    assert wrong_code.status_code == wrong_password.status_code == 401
    assert wrong_code.get_json() == wrong_password.get_json()


def test_mfa_secret_is_stored_encrypted_not_as_base32(world, monkeypatch):
    username = new_username(world)
    secret = enrol(world, username, monkeypatch)
    with psycopg.connect(world.owner_url) as owner:
        stored = owner.execute("SELECT mfa_secret_enc FROM users WHERE username = %s", (username,)).fetchone()[0]
    assert stored and secret not in stored
    assert auth.decrypt_secret(stored, SECRET_KEY) == secret


def test_mfa_fails_closed_without_the_secret_key(world, monkeypatch):
    monkeypatch.delenv("SOC_SECRET_KEY", raising=False)
    r = world.client.post("/api/mfa/setup", headers=world.session(CITY, "viewer"))
    assert r.status_code == 503


# ---- Lockout ---------------------------------------------------------------------------------------

def test_five_wrong_passwords_lock_the_account_even_for_the_right_password(world):
    username = new_username(world)
    for _ in range(5):
        r = sign_in(world, username, password="wrong password here")
        assert r.status_code == 401
    locked = sign_in(world, username)
    assert locked.status_code == 423
    assert "locked" in locked.get_json()["error"]
    assert high_priority_audit(world, username, "auth.lockout") >= 1


def test_a_successful_sign_in_resets_the_failure_count(world):
    username = new_username(world)
    for _ in range(4):
        assert sign_in(world, username, password="wrong password here").status_code == 401
    assert sign_in(world, username).status_code == 200
    for _ in range(4):
        assert sign_in(world, username, password="wrong password here").status_code == 401
    assert sign_in(world, username).status_code == 200, "four failures after a success must not lock"


def test_wrong_codes_count_toward_the_lockout(world, monkeypatch):
    username = new_username(world)
    secret = enrol(world, username, monkeypatch)
    for _ in range(5):
        assert sign_in(world, username, code="abcdef").status_code == 401
    assert sign_in(world, username, code=auth.totp(secret)).status_code == 423
    assert high_priority_audit(world, username, "auth.mfa.fail") >= 1


# ---- Rate limit ------------------------------------------------------------------------------------

def test_login_rate_limit_returns_429_with_retry_after_and_other_users_are_unaffected(world, monkeypatch):
    monkeypatch.setenv("SOC_LOGIN_RATE_LIMIT", "3")
    username = new_username(world)
    other = new_username(world)
    for _ in range(3):
        assert sign_in(world, username, password="wrong password here").status_code == 401
    limited = sign_in(world, username)
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0
    assert sign_in(world, other).status_code == 200


# ---- Privileged MFA gate ---------------------------------------------------------------------------

def test_privileged_account_without_mfa_is_confined_to_enrolment_when_required(world, monkeypatch):
    # The seeded admin is not enrolled, so the gate would refuse it too: create the account before the flag is on.
    username = f"adm-{uuid.uuid4().hex[:8]}"
    r = world.client.post("/api/users", json={"username": username, "email": f"{username}@example.test",
                                              "role": "hospital_admin", "password": PASSWORD},
                          headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 201
    monkeypatch.setenv("SOC_REQUIRE_PRIVILEGED_MFA", "1")
    headers = {"Authorization": f"Bearer {sign_in(world, username).get_json()['token']}"}
    assert world.client.get("/api/users", headers=headers).status_code == 403
    assert world.client.get("/api/me", headers=headers).status_code == 200


def test_non_privileged_account_is_not_affected_by_the_mfa_requirement(world, monkeypatch):
    username = new_username(world)  # role l1
    monkeypatch.setenv("SOC_REQUIRE_PRIVILEGED_MFA", "1")
    headers = {"Authorization": f"Bearer {sign_in(world, username).get_json()['token']}"}
    assert world.client.get("/api/alerts", headers=headers).status_code == 200


# ---- Self-service disable, admin reset and the owner CLI -------------------------------------------

def enrol_session(world, username, monkeypatch):
    """Like enrol(), but also returns the session headers from before MFA was on, so a test can keep using them."""
    monkeypatch.setenv("SOC_SECRET_KEY", SECRET_KEY)
    token = sign_in(world, username).get_json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    setup = world.client.post("/api/mfa/setup", headers=headers)
    assert setup.status_code == 200, setup.get_json()
    secret = setup.get_json()["secret"]
    ok = world.client.post("/api/mfa/verify", json={"code": auth.totp(secret)}, headers=headers)
    assert ok.status_code == 200 and ok.get_json() == {"mfa_enabled": True}
    return secret, headers


def user_id(world, tenant, username):
    with psycopg.connect(world.owner_url) as owner:
        row = owner.execute("SELECT id FROM users WHERE tenant IS NOT DISTINCT FROM %s AND username = %s",
                            (None if tenant == "platform" else tenant, username)).fetchone()
    return row[0]


def audit_count(world, actor_id, action, outcome=None):
    """Audit rows written by this actor (the user themself) for one action."""
    sql = "SELECT count(*) FROM audit_events WHERE actor_id = %s AND action = %s"
    params = [actor_id, action]
    if outcome is not None:
        sql += " AND outcome = %s"
        params.append(outcome)
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(sql, params).fetchone()[0]


def reset_audit_count(world, uid):
    """High-priority auth.mfa.reset rows that name this user as the resource (the actor is the admin or the CLI)."""
    with psycopg.connect(world.owner_url) as owner:
        return owner.execute(
            "SELECT count(*) FROM audit_events WHERE tenant_id = %s AND action = 'auth.mfa.reset' "
            "AND resource_id::text = %s AND metadata->>'priority' = 'high'",
            (CITY, str(uid))).fetchone()[0]


def mfa_required_at_sign_in(world, username):
    r = sign_in(world, username)
    return r.status_code == 401 and r.get_json().get("mfa_required") is True


# ---- Self-service disable --------------------------------------------------------------------------

def test_disable_needs_the_current_password_and_a_valid_code(world, monkeypatch):
    username = new_username(world)
    secret, headers = enrol_session(world, username, monkeypatch)
    uid = user_id(world, CITY, username)

    wrong_password = world.client.post("/api/mfa/disable", json={"password": "not the password",
                                                                 "totp_code": next_step(secret)}, headers=headers)
    wrong_code = world.client.post("/api/mfa/disable", json={"password": PASSWORD, "totp_code": "abcdef"},
                                   headers=headers)
    assert wrong_password.status_code == wrong_code.status_code == 401
    assert wrong_password.get_json() == wrong_code.get_json(), "a wrong password and a wrong code look the same"
    assert mfa_required_at_sign_in(world, username), "MFA must still be on after refused attempts"
    assert audit_count(world, uid, "auth.mfa.disable.refused", "deny") >= 2


def test_disable_turns_mfa_off_and_the_caller_keeps_their_session(world, monkeypatch):
    username = new_username(world)
    secret, headers = enrol_session(world, username, monkeypatch)
    uid = user_id(world, CITY, username)

    off = world.client.post("/api/mfa/disable", json={"password": PASSWORD, "totp_code": next_step(secret)},
                            headers=headers)
    assert off.status_code == 200 and off.get_json() == {"mfa_enabled": False}
    assert world.client.get("/api/me", headers=headers).status_code == 200
    assert sign_in(world, username).status_code == 200, "sign-in no longer asks for a code"
    assert audit_count(world, uid, "auth.mfa.disable", "allow") >= 1


def test_a_code_used_at_sign_in_cannot_be_reused_to_disable(world, monkeypatch):
    username = new_username(world)
    secret, headers = enrol_session(world, username, monkeypatch)
    code = next_step(secret)
    assert sign_in(world, username, code=code).status_code == 200

    replay = world.client.post("/api/mfa/disable", json={"password": PASSWORD, "totp_code": code}, headers=headers)
    assert replay.status_code == 401, "a code already accepted at sign-in must not turn MFA off"


def test_disable_is_refused_when_mfa_is_not_on(world, monkeypatch):
    monkeypatch.setenv("SOC_SECRET_KEY", SECRET_KEY)
    username = new_username(world)
    headers = {"Authorization": f"Bearer {sign_in(world, username).get_json()['token']}"}
    r = world.client.post("/api/mfa/disable", json={"password": PASSWORD, "totp_code": "123456"}, headers=headers)
    assert r.status_code == 409


def test_privileged_admin_cannot_turn_off_their_own_mfa_when_it_is_required(world, monkeypatch):
    username = f"adm-{uuid.uuid4().hex[:8]}"
    r = world.client.post("/api/users", json={"username": username, "email": f"{username}@example.test",
                                              "role": "hospital_admin", "password": PASSWORD},
                          headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 201
    secret, headers = enrol_session(world, username, monkeypatch)
    monkeypatch.setenv("SOC_REQUIRE_PRIVILEGED_MFA", "1")

    refused = world.client.post("/api/mfa/disable", json={"password": PASSWORD, "totp_code": next_step(secret)},
                                headers=headers)
    assert refused.status_code == 403 and "cannot be turned off" in refused.get_json()["error"]
    assert mfa_required_at_sign_in(world, username), "MFA must still be on"


# ---- Admin reset (hospital_admin, other user, same hospital) ---------------------------------------

def test_admin_reset_turns_mfa_off_and_ends_the_users_old_sessions(world, monkeypatch):
    username = new_username(world)
    _, old_headers = enrol_session(world, username, monkeypatch)
    uid = user_id(world, CITY, username)

    r = world.client.post(f"/api/users/{uid}/mfa/reset", headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 200
    assert r.get_json() == {"ok": True, "mfa_enabled": False, "token_version_advanced": True}
    assert world.client.get("/api/me", headers=old_headers).status_code == 401, "old sessions must end"
    assert sign_in(world, username).status_code == 200, "the user can sign in again without a code"
    assert reset_audit_count(world, uid) >= 1


def test_admin_reset_refuses_the_admins_own_account(world):
    uid = user_id(world, CITY, "admin")
    r = world.client.post(f"/api/users/{uid}/mfa/reset", headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 400
    assert "/api/mfa/disable" in r.get_json()["error"]


def test_admin_reset_refuses_a_user_without_mfa(world):
    username = new_username(world)
    uid = user_id(world, CITY, username)
    r = world.client.post(f"/api/users/{uid}/mfa/reset", headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 409


def test_only_hospital_admins_can_reset_mfa(world, monkeypatch):
    username = new_username(world)
    enrol_session(world, username, monkeypatch)
    uid = user_id(world, CITY, username)
    for role in ("l1", "l2", "viewer"):
        r = world.client.post(f"/api/users/{uid}/mfa/reset", headers=world.session(CITY, role))
        assert r.status_code == 403, role
    assert mfa_required_at_sign_in(world, username), "a refused reset must leave MFA on"


def test_admin_reset_cannot_reach_another_hospitals_user(world):
    username = f"ortho-{uuid.uuid4().hex[:8]}"
    r = world.client.post("/api/users", json={"username": username, "email": f"{username}@example.test",
                                              "role": "l1", "password": PASSWORD},
                          headers=world.session(ORTHO, "hospital_admin"))
    assert r.status_code == 201, r.get_json()
    uid = user_id(world, ORTHO, username)
    r = world.client.post(f"/api/users/{uid}/mfa/reset", headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 404, "the reset must be scoped to the caller's own hospital"


# ---- Owner CLI recovery (manage.py reset-mfa) ------------------------------------------------------

def test_owner_cli_resets_a_locked_out_admin_and_records_who_did_it(world, monkeypatch, capsys):
    username = f"adm-{uuid.uuid4().hex[:8]}"
    r = world.client.post("/api/users", json={"username": username, "email": f"{username}@example.test",
                                              "role": "hospital_admin", "password": PASSWORD},
                          headers=world.session(CITY, "hospital_admin"))
    assert r.status_code == 201
    _, old_headers = enrol_session(world, username, monkeypatch)
    uid = user_id(world, CITY, username)

    assert manage.main(["reset-mfa", CITY, username]) == 0
    assert f"MFA reset for {username}" in capsys.readouterr().out
    assert world.client.get("/api/me", headers=old_headers).status_code == 401
    assert sign_in(world, username).status_code == 200

    with psycopg.connect(world.owner_url) as owner:
        row = owner.execute(
            "SELECT actor_id, actor_role, auth_context, metadata->>'via', metadata->>'priority', "
            "metadata->>'token_version_advanced' FROM audit_events "
            "WHERE tenant_id = %s AND action = 'auth.mfa.reset' AND resource_id::text = %s "
            "ORDER BY occurred_at DESC LIMIT 1", (CITY, str(uid))).fetchone()
    assert row == (None, "owner_cli", "system", "owner_cli", "high", "true")


def test_owner_cli_refuses_a_second_reset_and_unknown_users(world, monkeypatch, capsys):
    username = new_username(world)
    enrol_session(world, username, monkeypatch)
    assert manage.main(["reset-mfa", CITY, username]) == 0
    capsys.readouterr()

    assert manage.main(["reset-mfa", CITY, username]) == 1
    assert "MFA is not enabled" in capsys.readouterr().err
    assert manage.main(["reset-mfa", CITY, f"nobody-{uuid.uuid4().hex[:6]}"]) == 1
    assert "user not found" in capsys.readouterr().err


def test_owner_cli_only_looks_in_the_tenant_it_is_given(world, monkeypatch, capsys):
    username = new_username(world)
    enrol_session(world, username, monkeypatch)
    assert manage.main(["reset-mfa", ORTHO, username]) == 1
    assert "user not found" in capsys.readouterr().err
    assert mfa_required_at_sign_in(world, username), "the wrong tenant must not reset the account"


def test_owner_cli_maps_the_platform_tenant_to_the_vendor_account(world, capsys):
    # The vendor has no MFA in the shared fixtures, so the refusal proves the account was found under 'platform'.
    assert manage.main(["reset-mfa", "platform", "vendor"]) == 1
    assert "MFA is not enabled" in capsys.readouterr().err
