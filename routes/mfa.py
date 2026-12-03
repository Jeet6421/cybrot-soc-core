"""TOTP enrolment for the signed-in account (PR 14). The code check at sign-in lives in app.py's login().

POST /api/mfa/setup   starts enrolment: a new secret, returned once, with an otpauth:// URI for authenticator apps.
POST /api/mfa/verify  checks the first code and turns MFA on. Each time step is accepted once (anti-replay).

Both need a user session and fail closed (503) without SOC_SECRET_KEY. Once MFA is on, setup is refused, so a
stolen session cannot replace the second factor. Wrong codes count toward the account lockout."""
import os

from flask import Blueprint, g, jsonify

import auth

bp = Blueprint("mfa", __name__)


def _soc():
    # app.py registers this blueprint after its own helpers are defined, so importing it here at request time is safe.
    import app
    return app


@bp.post("/api/mfa/setup")
def setup():
    soc = _soc()
    key = soc.mfa_key()
    uid = g.identity["actor_id"]
    c = soc.db()
    state = c.execute("SELECT * FROM auth_user_security(%s)", (uid,)).fetchone()
    if state["mfa_enabled"]:
        raise soc.Refuse(409, "MFA is already enabled for this account")
    secret = auth.new_totp_secret()
    c.execute("SELECT auth_mfa_store_pending(%s, %s)", (uid, auth.encrypt_secret(secret, key)))
    soc._auth_event(c, g.identity["tenant"], g.identity["role"], uid, "auth.mfa.setup", "allow")
    soc.commit()
    return jsonify(secret=secret, otpauth_uri=auth.provisioning_uri(g.identity["name"], secret))


@bp.post("/api/mfa/verify")
def verify():
    soc = _soc()
    key = soc.mfa_key()
    body = soc._body(required=True)
    code = body.get("code") if isinstance(body.get("code"), str) else ""
    uid = g.identity["actor_id"]
    tenant, role = g.identity["tenant"], g.identity["role"]
    c = soc.db()
    state = c.execute("SELECT * FROM auth_user_security(%s)", (uid,)).fetchone()
    if state["mfa_enabled"]:
        raise soc.Refuse(409, "MFA is already enabled for this account")
    if not state["mfa_secret_enc"]:
        raise soc.Refuse(409, "start enrolment with POST /api/mfa/setup first")
    if state["locked"]:
        raise soc.Refuse(423, f"account is locked after repeated failures; try again in {state['lock_seconds']} seconds")
    secret = auth.decrypt_secret(state["mfa_secret_enc"], key)
    if secret is None:
        raise soc.Refuse(503, "MFA secret cannot be read: SOC_SECRET_KEY does not match the key it was saved with")
    step = auth.verify_totp(secret, code, last_counter=state["mfa_last_counter"])
    if step is None:
        c.execute("SELECT locked, failed FROM auth_login_failed(%s, %s, %s)",
                  (uid, soc.LOCKOUT_FAILURES, soc.LOCKOUT_SECONDS))
        soc._auth_event(c, tenant, role, uid, "auth.mfa.fail", "deny", "enrolment")
        soc.commit()
        raise soc.Refuse(400, "the code is not valid")
    if not c.execute("SELECT auth_mfa_enable(%s, %s)", (uid, step)).fetchone()[0]:
        raise soc.Refuse(409, "MFA state changed while enrolling; start again with POST /api/mfa/setup")
    soc._auth_event(c, tenant, role, uid, "auth.mfa.verify", "allow", "enrolment")
    soc.commit()
    return jsonify(mfa_enabled=True)


@bp.post("/api/mfa/disable")
def disable():
    """Turns off the caller's own MFA. Needs the current password and a fresh code, so a stolen session alone cannot do
    it. Refused for privileged roles while SOC_REQUIRE_PRIVILEGED_MFA=1: the requirement would force enrolment again."""
    soc = _soc()
    key = soc.mfa_key()
    body = soc._body(required=True)
    password = body.get("password") if isinstance(body.get("password"), str) else ""
    code = body.get("totp_code") if isinstance(body.get("totp_code"), str) else ""
    if not password or not code.strip():
        raise soc.Refuse(400, "password and totp_code are required")
    uid = g.identity["actor_id"]
    tenant, role = g.identity["tenant"], g.identity["role"]
    if os.environ.get("SOC_REQUIRE_PRIVILEGED_MFA") == "1" and role in soc.PRIVILEGED_MFA_ROLES:
        raise soc.Refuse(403, "MFA is required for this role and cannot be turned off")
    c = soc.db()
    state = c.execute("SELECT * FROM auth_user_security(%s)", (uid,)).fetchone()
    if not state["mfa_enabled"]:
        raise soc.Refuse(409, "MFA is not enabled for this account")
    if state["locked"]:
        raise soc.Refuse(423, f"account is locked after repeated failures; try again in {state['lock_seconds']} seconds")
    stored = c.execute("SELECT auth_password_hash(%s) AS h", (uid,)).fetchone()["h"]
    password_ok = auth.verify_password(password, stored or auth.DUMMY_HASH)
    secret = auth.decrypt_secret(state["mfa_secret_enc"] or "", key)
    if secret is None:
        raise soc.Refuse(503, "MFA secret cannot be read: SOC_SECRET_KEY does not match the key it was saved with")
    step = auth.verify_totp(secret, code, last_counter=state["mfa_last_counter"])
    if not password_ok or step is None:
        c.execute("SELECT locked, failed FROM auth_login_failed(%s, %s, %s)",
                  (uid, soc.LOCKOUT_FAILURES, soc.LOCKOUT_SECONDS))
        reason = "password" if not password_ok else "mfa"
        soc._auth_event(c, tenant, role, uid, "auth.mfa.disable.refused", "deny", reason)
        soc.commit()
        raise soc.Refuse(401, "the password or code is not valid")
    if not c.execute("SELECT auth_mfa_disable(%s, %s)", (uid, step)).fetchone()[0]:
        raise soc.Refuse(409, "MFA state changed; try again")
    soc._auth_event(c, tenant, role, uid, "auth.mfa.disable", "allow")
    soc.commit()
    return jsonify(mfa_enabled=False)
