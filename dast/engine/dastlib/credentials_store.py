"""Installation credential storage; tolerant reads and atomic, conflict-checked updates."""

from __future__ import annotations

import fcntl
import json
import os
import stat
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from dastlib import kernel

#: Credential values in the installation store; shared by availability checks and redaction.
CREDENTIAL_FIELDS = frozenset({
    "secret", "password", "passwd", "token", "token_read_only", "token_read_write", "token_expired",
    "api_key", "apikey", "authkey", "mailbox_password", "cookie",
})


def has_credential_material(record) -> bool:
    """A named secret has a value; this does not claim it authenticates or has the required role."""
    if not isinstance(record, dict):
        return False
    return any(
        has_credential_material(value) if isinstance(value, dict)
        else str(key).lower() in CREDENTIAL_FIELDS and isinstance(value, str) and bool(value.strip())
        for key, value in record.items()
    )


#: Where the records of removed accounts are kept: under store metadata no reference can name, so the key is
#: free for the next account while the redactor, which walks every record, still knows the old secret.
_RETIRED = "_retired"


class CredentialConflict(ValueError):
    """A credential changed since the caller read it, or its reference is already occupied."""


class CredentialsUnavailable(RuntimeError):
    """The configured store cannot be safely read or written."""


class CredentialChanges(BaseModel):
    """Secret input for a trusted host operation, never an onboarding display/command payload."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    updates: dict[str, dict[str, JsonValue]] = Field(min_length=1)
    expected: dict[str, dict[str, JsonValue]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _references(self):
        if any(not ref.strip() or ref != ref.strip() or ref.startswith("_") for ref in self.updates):
            raise ValueError("credential references must be nonempty and cannot name store metadata")
        if any(not value for value in self.updates.values()):
            raise ValueError("credential records must be nonempty")
        if not self.expected.keys() <= self.updates.keys():
            raise ValueError("expected records must belong to the requested updates")
        # JSON's non-finite extension is not a portable secret-store value.
        json.dumps(self.model_dump(), allow_nan=False)
        return self


class CredentialsStoreState(StrEnum):
    """Whether the store answered. An unreadable one says nothing about which credentials exist."""

    READ = "read"
    UNREADABLE = "unreadable"


def load_credentials_store(creds_path):
    """Return the credential mapping, or ``None`` when it is absent, unreadable, or invalid."""
    try:
        with open(os.path.expanduser(str(creds_path or "")), encoding="utf-8") as creds_file:
            payload = json.load(creds_file)
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def absent_credentials(keys, creds_path) -> tuple[tuple[str, ...], CredentialsStoreState]:
    """Which of `keys` the store holds no credential for: every one of them when it cannot be read."""
    store = load_credentials_store(creds_path) if creds_path else None
    if store is None:
        return tuple(keys), CredentialsStoreState.UNREADABLE
    return tuple(key for key in keys if not has_credential_material(store.get(key))), CredentialsStoreState.READ


def stored_records(refs, creds_path) -> dict:
    """The record of every one of `refs`. An unreadable store and an absent record are refused as what they are.

    A caller that needs none is answered without a store: the first registered account is what creates it.
    """
    if not refs:
        return {}
    store = load_credentials_store(_configured(creds_path))
    if store is None:
        raise CredentialsUnavailable("the credentials store cannot be read")
    if missing := sorted(set(refs) - store.keys()):
        raise CredentialsUnavailable(f"the credentials store holds no record for {', '.join(missing)}")
    if malformed := sorted(ref for ref in refs if not isinstance(store[ref], dict)):
        raise CredentialsUnavailable(f"the credentials store's record is not a mapping for {', '.join(malformed)}")
    return {ref: store[ref] for ref in refs}


def stored_secret(ref, creds_path) -> str:
    """The `secret` of the record `ref` names. Raises `CredentialsUnavailable` when there is none to use."""
    secret = str(stored_records([ref], creds_path)[ref].get("secret") or "").strip()
    if not secret:
        raise CredentialsUnavailable(f"the credentials store's record {ref} holds no `secret`")
    return secret


def _configured(creds_path):
    if not str(creds_path or "").strip():
        raise CredentialsUnavailable(
            "credential store is not configured: the configuration in use names no creds_path; "
            "DAST_ORG_CONFIG selects the installation's org.yaml")
    return creds_path


def _read_for_update(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as handle:
            payload = json.load(handle)
        if not isinstance(payload, dict):
            raise ValueError("credential store is not an object")
        json.dumps(payload, allow_nan=False)
        return payload
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        raise CredentialsUnavailable("credential store is unreadable or invalid; it was not replaced") from error


def _update(creds_path, change: Callable[[dict], int]) -> int:
    """Run `change` on the stored records under the store's lock and save them when it changed any.

    Every writer goes through here; direct file edits do not take the lock. A configured symlink is resolved
    once so readers keep its identity.
    """
    creds_path = _configured(creds_path)
    try:
        path = Path(creds_path).expanduser().resolve()
        descriptor = os.open(str(path) + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(descriptor, "wb") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise CredentialsUnavailable("credential lock is not a regular file")
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            payload = _read_for_update(path)
            changed = change(payload)
            if changed:
                kernel.atomic_jdump(str(path), payload, mode=0o600, durable=True)
            return changed
    except OSError as error:
        raise CredentialsUnavailable(
            "credential storage operation failed; reconcile the stored result before retrying",
        ) from error


def apply_credentials(creds_path, changes: CredentialChanges) -> int:
    """Merge authorized records and return their changed count without returning any secrets.

    Authorization belongs to the caller: this is a host storage operation, not an API grant.
    A new reference is create-only; replacing a record requires its exact expected old value.
    Repeating an identical create is harmless.
    """
    changes = CredentialChanges.model_validate(changes.model_dump())

    def merge(payload):
        for ref, value in changes.updates.items():
            if ref in changes.expected:
                if ref not in payload or payload[ref] != changes.expected[ref]:
                    raise CredentialConflict("credential changed; reload the authorized record before updating")
            elif ref in payload and payload[ref] != value:
                raise CredentialConflict("credential reference already exists; an expected value is required")
        changed = sum(ref not in payload or payload[ref] != value for ref, value in changes.updates.items())
        payload.update(changes.updates)
        return changed

    return _update(creds_path, merge)


def retire_credentials(creds_path, refs, *, run_id) -> int:
    """Set aside the records of accounts `run_id` created and removed, and return how many it moved.

    Once per run and reference: a close that runs again must not take the record a later run stored.
    """

    def set_aside(payload):
        retired = payload.get(_RETIRED, {})
        if not isinstance(retired, dict):
            raise CredentialsUnavailable(f"`{_RETIRED}` in the credentials store is not an object")
        moved = {f"{ref}@{run_id}": payload[ref] for ref in refs if ref in payload and f"{ref}@{run_id}" not in retired}
        for ref in refs:
            if f"{ref}@{run_id}" in moved:
                del payload[ref]
        if moved:
            payload[_RETIRED] = {**retired, **moved}
        return len(moved)

    return _update(creds_path, set_aside)
