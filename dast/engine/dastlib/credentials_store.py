"""Installation credential storage; tolerant reads and atomic, conflict-checked updates."""

from __future__ import annotations

import fcntl
import json
import os
import stat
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


def load_credentials_store(creds_path):
    """Return the credential mapping, or ``None`` when it is absent, unreadable, or invalid."""
    try:
        with open(os.path.expanduser(str(creds_path or "")), encoding="utf-8") as creds_file:
            payload = json.load(creds_file)
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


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


def apply_credentials(creds_path, changes: CredentialChanges) -> int:
    """Merge authorized records and return their changed count without returning any secrets.

    Authorization belongs to the caller: this is a host storage operation, not an API grant.
    A new reference is create-only; replacing a record requires its exact expected old value.
    Repeating an identical create is harmless. All writers must use this lock; direct file
    edits do not participate. Resolve a configured symlink once so readers keep its identity.
    """
    if not str(creds_path or "").strip():
        raise CredentialsUnavailable("credential store is not configured")
    changes = CredentialChanges.model_validate(changes.model_dump())
    try:
        path = Path(creds_path).expanduser().resolve()
        descriptor = os.open(str(path) + ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(descriptor, "wb") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise CredentialsUnavailable("credential lock is not a regular file")
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            payload = _read_for_update(path)
            for ref, value in changes.updates.items():
                if ref in changes.expected:
                    if ref not in payload or payload[ref] != changes.expected[ref]:
                        raise CredentialConflict("credential changed; reload the authorized record before updating")
                elif ref in payload and payload[ref] != value:
                    raise CredentialConflict("credential reference already exists; an expected value is required")
            changed = sum(ref not in payload or payload[ref] != value for ref, value in changes.updates.items())
            if changed:
                payload.update(changes.updates)
                kernel.atomic_jdump(str(path), payload, mode=0o600, durable=True)
            return changed
    except OSError as error:
        raise CredentialsUnavailable(
            "credential storage operation failed; reconcile the stored result before retrying",
        ) from error
