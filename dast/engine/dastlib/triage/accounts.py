"""Manage triage accounts and access."""

from __future__ import annotations

import hashlib
import hmac
import os

from dastlib import kernel as kernel_mod


def pw_hash(pw, salt=None):
    salt = salt or os.urandom(16).hex()
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200000).hex()
    return f"pbkdf2$200000${salt}${h}"


def pw_check(stored, pw):
    try:
        _, it, salt, h = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it)).hex()
        return hmac.compare_digest(calc, h)   # constant-time; no timing oracle on the hash
    except Exception:
        return False


def password_strength_error(pw):
    """Return a human message if pw is too weak for a triage account, else '' (acceptable).

    Strength is scored by zxcvbn (Dropbox's estimator: dictionary words, l33t, keyboard
    patterns, dates, repeats) — no hand-maintained password blocklist. We require score >= 3
    ('safely unguessable') on top of a hard 12-char floor.
    """
    if len(pw) < 12:
        return "must be at least 12 characters"
    from zxcvbn import zxcvbn  # local import: only the `triage useradd` path needs it

    result = zxcvbn(pw)
    if result["score"] < 3:
        feedback = result.get("feedback") or {}
        hint = feedback.get("warning") or next(iter(feedback.get("suggestions") or []), "choose a longer passphrase")
        return f"too weak (zxcvbn score {result['score']}/4) — {hint}"
    return ""


def authenticate(c, username, password):
    """Whether these credentials may start a session: the account exists, is active, and the hash matches."""
    row = c.execute(
        "SELECT pw_hash, active FROM triage_users WHERE username=?", (username,)
    ).fetchone()
    return bool(row and row[1] and pw_check(row[0], password))


def is_active(c, username):
    """Return whether an account with a session may still act."""
    row = c.execute("SELECT active FROM triage_users WHERE username=?", (username,)).fetchone()
    return bool(row and row[0])


def add_user(c, username, password):
    """Provision an account, or reset the password of one that exists. Commits.

    The password is hashed here rather than by the caller, so no caller holds a hash format and the one
    write to this table cannot receive a plaintext by mistake.
    """
    c.execute(
        "INSERT OR REPLACE INTO triage_users (username, pw_hash, active, created_at) VALUES (?,?,?,?)",
        (username, pw_hash(password), 1, kernel_mod.now_utc_z()),
    )
    c.commit()


def list_users(c):
    """List accounts and their sign-in state, oldest first."""
    return [
        (username, bool(active), created_at or "")
        for username, active, created_at in c.execute(
            "SELECT username, active, created_at FROM triage_users ORDER BY created_at, username"
        )
    ]


def deactivate_user(c, username):
    """Withdraw an account's access, keeping its row. Commits. Returns whether a row changed.

    The login check requires `active`, so clearing it is what ends access. Returning the row count rather
    than nothing is what lets the caller tell "deactivated" from "no such account" — without it, a typo in
    the username reports success and the account keeps working.
    """
    cursor = c.execute("UPDATE triage_users SET active=0 WHERE username=? AND active=1", (username,))
    c.commit()
    return cursor.rowcount > 0
