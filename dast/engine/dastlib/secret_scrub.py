"""Write-time redaction for recorded commands, responses, evidence, and reports.

Credential-store values are replaced exactly. Recognized token shapes retain only a
non-replayable prefix so evidence can distinguish presented tokens without exposing them.
"""

from __future__ import annotations

import functools
import hashlib
import json
import os
import re
import sqlite3
import string
import threading
from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel as kernel_mod
from dastlib.credentials_store import (
    CREDENTIAL_FIELDS as CREDENTIAL_FIELDS,
    CredentialsStoreState,
    load_credentials_store as load_credentials_store,
)
from dastlib.domain.claude_models import ClaudeSettings
from dastlib.domain.domain_base import redacted_value


class RedactionStatus(StrEnum):
    """Whether the credential store was readable when a value was written.

    Declared because it is published verbatim wherever a record carries its redaction state, and
    compared where the engine decides whether to warn. Spelled as a bare string, a misspelling at a
    comparison turns the warning that an artifact went out unredacted into silence. The places are not
    counted here: a count in a comment is a second register, and the one this replaced was wrong on
    both halves — it named four publication sites of five and three comparisons of two.
    """

    APPLIED = "applied"
    UNAVAILABLE = "unavailable"

#: Account identifiers remain visible in evidence and are not credential values.
IDENTIFIER_FIELDS = frozenset(
    (
        "email",
        "user",
        "provider",
        "host",
        "repo",
        "key",
        "root",
        "listener_unit",
        "ntlm_logs",
        "channel_partner_id",
        "parent_channel_partner_id",
        "cloud_account_id",
        "system_id",
        "mailbox_id",
    )
)

#: Prefix for operator notes; nested credential fields are still classified independently.
DOCUMENTATION_PREFIX = "_"

#: Name markers for credential sources without an engine-owned schema.
_SECRET_KEY_MARKERS = ("secret", "password", "passwd", "token", "cookie", "authkey", "api_key", "apikey")
#: Shorter values are reported as uncovered rather than substituted inside ordinary words.
_MIN_SECRET_LENGTH = 6

#: Shapes for external credentials whose exact values are unavailable.
_TOKEN_PATTERNS = (
    # JWT: three base64url segments. Matches the access tokens the cloud APIs issue.
    re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}"),
)


class RedactionSettings(BaseModel):
    """Instance-owned credential shapes, supplementing exact values from the credential store."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    token_prefixes: tuple[Annotated[str, Field(min_length=1)], ...] = ()

    def patterns(self) -> tuple[re.Pattern[str], ...]:
        return tuple(re.compile(re.escape(prefix) + r"[A-Za-z0-9_.\-]{20,}") for prefix in self.token_prefixes)


def redaction_settings(project_root: str) -> RedactionSettings:
    from dastlib.org_config import load_org_config

    return RedactionSettings.model_validate((load_org_config(project_root) or {}).get("redaction") or {})
#: Non-replayable prefix retained for shape-matched external tokens.
_TOKEN_KEEP_CHARS = 12
#: What replaces the rest of a token-shaped string, on both paths that truncate one.
_TOKEN_TRUNCATED = "…" + kernel_mod.engine_note("token-truncated")


def _walk_secrets(node, path, found):
    """Collect credential-like leaves from sources without an engine-owned schema."""
    if isinstance(node, dict):
        for key, value in node.items():
            _walk_secrets(value, f"{path}.{key}" if path else str(key), found)
        return
    if not isinstance(node, str) or len(node) < _MIN_SECRET_LENGTH:
        return
    leaf = path.rsplit(".", 1)[-1].lower()
    if any(marker in leaf for marker in _SECRET_KEY_MARKERS):
        found.append((node, path))


def secrets_from_payload(payload, *, label):
    """Identify credential-like leaves of an external provider's authentication document."""
    found = []
    _walk_secrets(payload, label, found)
    return tuple(sorted(set(found), key=lambda pair: len(pair[0]), reverse=True))


def external_credential_secrets(path):
    payload = load_credentials_store(path)
    return secrets_from_payload(payload, label="provider-auth") if payload is not None else None


class _Classified:
    """Credential-store leaves classified as redactable or uncovered."""

    def __init__(self):
        self.secrets = []
        #: A declared credential whose value is too short to replace without hitting ordinary words.
        self.too_short = []
        #: `entry.field` for every field this engine did not classify: not declared, not an operator's
        #: note. The shape a credential arrives in when an entry gains one the declaration does not name.
        self.unclassified = []


def _classify(node, path, into):
    if isinstance(node, dict):
        for key, value in node.items():
            _classify(value, f"{path}.{key}" if path else str(key), into)
        return
    leaf = path.rsplit(".", 1)[-1].lower()
    if leaf.startswith(DOCUMENTATION_PREFIX) or leaf in IDENTIFIER_FIELDS:
        return
    if leaf not in CREDENTIAL_FIELDS:
        into.unclassified.append(path)
        return
    if not isinstance(node, str) or not node:
        return
    (into.secrets if len(node) >= _MIN_SECRET_LENGTH else into.too_short).append((node, path))


def _classified(payload):
    classified = _Classified()
    for entry, value in (payload or {}).items():
        _classify(value, str(entry), classified)
    return classified


def load_credential_secrets(creds_path):
    """Every secret string in the credentials store, longest first, with the ref that names it.

    Longest first so a value that contains another is replaced whole, instead of leaving a fragment
    of the longer one behind.
    """
    payload = load_credentials_store(creds_path)
    if payload is None:
        return None
    found = list(_classified(payload).secrets)
    found.sort(key=lambda pair: len(pair[0]), reverse=True)
    return found


def credential_coverage(creds_path):
    """Report redactable and uncovered credential-store fields for Phase 0."""
    payload = load_credentials_store(creds_path)
    if payload is None:
        return {"state": CredentialsStoreState.UNREADABLE.value, "redacted_fields": [], "unprotected_fields": []}
    classified = _classified(payload)
    return {
        "state": CredentialsStoreState.READ.value,
        #: Field names replaced by the redactor.
        "redacted_fields": sorted({path.rsplit(".", 1)[-1] for _value, path in classified.secrets}),
        #: Unclassified or too-short fields written unchanged, named as ``entry.field``.
        "unprotected_fields": sorted([*classified.unclassified, *(path for _value, path in classified.too_short)]),
    }


@functools.cache
def _spellings(value):
    """The spellings redaction looks for: the value itself, and as JSON escapes it."""
    return tuple(dict.fromkeys((value, json.dumps(value, ensure_ascii=True)[1:-1],
                                json.dumps(value, ensure_ascii=False)[1:-1])))


def redact(text, secrets, *, token_patterns: tuple[re.Pattern[str], ...] = ()):
    """Return `text` with known credentials removed and token-shaped strings truncated."""
    if not text:
        return text
    for value, path in secrets or ():
        for spelling in _spellings(value):
            if spelling in text:
                text = text.replace(spelling, kernel_mod.engine_note(f"redacted:{path}"))
    for pattern in (*_TOKEN_PATTERNS, *token_patterns):
        text = pattern.sub(lambda match: match.group(0)[:_TOKEN_KEEP_CHARS] + _TOKEN_TRUNCATED, text)
    return text


def credential_store_path(project_root):
    """Return the expanded ``org.yaml`` credential-store path, or ``""``."""
    try:
        from dastlib import org_config as org_config_mod

        creds_path = (org_config_mod.load_org_config(project_root) or {}).get("creds_path") or ""
    except Exception:
        return ""
    return os.path.expanduser(str(creds_path)) if creds_path else ""


def credential_store_is_present(project_root):
    """Whether a credentials store is declared and its file is there to be read.

    This separates a broken redactor from an absent one. An installation that declares no store has
    none by design, and the network-facing gateway reads the shared organisation file while
    deliberately not carrying the store; neither is a fault. A store that is present and still
    unreadable is.
    """
    path = credential_store_path(project_root)
    return bool(path) and os.path.exists(path)


def secrets_for_project(project_root):
    """The credentials to redact for this installation, or None when the store cannot be read.

    None means "redaction unavailable", which the caller records so an unscrubbed log is visible
    rather than assumed clean.
    """
    creds_path = credential_store_path(project_root)
    if not creds_path:
        return None
    return load_credential_secrets(creds_path)


def _project_process_secrets(project_root):
    """Known exact secrets visible to this process, folded into the existing redactor input."""
    credential_secrets = secrets_for_project(project_root)
    found = list(credential_secrets or ())
    _walk_secrets(dict(os.environ), "environment", found)
    deduped = {(value, path) for value, path in found}
    combined = tuple(sorted(deduped, key=lambda pair: len(pair[0]), reverse=True)) or None
    return combined, credential_secrets is not None


def _model_credentials_loader(project_root):
    """Follow configured provider credentials, including refreshes made by the native CLI."""
    from dastlib.org_config import load_org_config

    settings = ClaudeSettings.model_validate((load_org_config(project_root) or {}).get("claude") or {})
    directories = {Path.home() / ".claude"}
    if os.environ.get("CLAUDE_CONFIG_DIR"):
        directories.add(Path(os.environ["CLAUDE_CONFIG_DIR"]).expanduser())
    directories.update(Path(profile.auth_directory).expanduser() for profile in settings.backends.values()
                       if profile.auth_directory)
    files = {directory / ".credentials.json" for directory in directories}
    files.add(Path.home() / ".claude.json")
    names = {profile.auth_token_env for profile in settings.backends.values() if profile.auth_token_env}

    def read():
        found = [(os.environ[name], f"environment.{name}") for name in names if os.environ.get(name)]
        for path in files:
            found.extend(external_credential_secrets(path) or ())
        return found

    return read


#: Characters admitted in minted ``<public_id>.<secret>`` tokens.
_TOKEN_CHARACTERS = frozenset(string.ascii_letters + string.digits + "._-")
#: Printable token-delimiting characters used by ``str.strip``.
_AROUND_A_TOKEN = "".join(sorted(set(string.printable) - _TOKEN_CHARACTERS - set(string.whitespace)))


def hash_token_secret(secret):
    """Return the digest stored for a minted token without importing gateway runtime code."""
    return hashlib.sha256(secret.encode()).hexdigest()


def _candidate_tokens(text):
    """Yield punctuation-trimmed words shaped as ``<public_id>.<secret>``."""
    for word in text.split():
        # Strip external punctuation before token-internal edge dots.
        candidate = word.strip(_AROUND_A_TOKEN).strip(".")
        if candidate.count(".") == 1:
            yield candidate


def redact_minted_tokens(text, token_secret_hashes):
    """Truncate digest-matched minted tokens while retaining their public-id half."""
    if not text or not token_secret_hashes:
        return text
    for candidate in set(_candidate_tokens(text)):
        public_id, _, secret = candidate.partition(".")
        if hash_token_secret(secret) in token_secret_hashes:
            text = text.replace(candidate, public_id + _TOKEN_TRUNCATED)
    return text


def minted_token_hashes(db_path):
    """Read token-secret digests without raising; ``None`` means identification unavailable."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    except sqlite3.Error:
        return None
    try:
        rows = conn.execute("SELECT token_secret_hash FROM integrators").fetchall()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    return frozenset(row[0] for row in rows if row[0])


class ProjectRedactor:
    """Apply credential-value and minted-token redaction as one operation.

    ``status`` reports only whether the credential store was readable. Target-issued
    secrets absent from both stores cannot be recognized by this redactor.

    Credentials are created and rotated while a run writes, so their values are read again for each operation:
    one text, one payload, one record, one stream frame. Minted-token digests are fixed at construction.
    """

    def __init__(self, secrets, minted_hashes, *, credential_store_read=None, credential_path="",
                 additional_loader=None, token_patterns: tuple[re.Pattern[str], ...] = ()):
        self._secrets = secrets
        self._minted_hashes = minted_hashes
        self._credential_path = credential_path
        self._additional_loader = additional_loader
        self._token_patterns = token_patterns
        # The engine's own store replaces its file atomically, so an unchanged stat means unchanged content.
        # `additional_loader` has no such signature: a provider can overwrite in place, twice within one tick.
        self._credential_signature = object()
        self._refresh_lock = threading.Lock()
        store_read = secrets is not None if credential_store_read is None else credential_store_read
        self.status = RedactionStatus.APPLIED if store_read else RedactionStatus.UNAVAILABLE

    def __call__(self, text):
        return self.operation()(text) if text else text

    def operation(self):
        """The redaction of everything one write holds, with the credential sources read once, here."""
        self._refresh_credentials()
        secrets = self._secrets

        def scrub(text):
            return redact_minted_tokens(redact(text, secrets, token_patterns=self._token_patterns), self._minted_hashes)

        return scrub

    def including(self, secrets, *, credential_path=""):
        """This redactor with one session's own model credentials as a further source."""
        def load():
            found = self._additional_loader() if self._additional_loader else ()
            return [*found, *(external_credential_secrets(credential_path) or () if credential_path else ())]

        return ProjectRedactor(
            (*(self._secrets or ()), *secrets), self._minted_hashes,
            credential_store_read=self.status == RedactionStatus.APPLIED,
            credential_path=self._credential_path, additional_loader=load, token_patterns=self._token_patterns,
        )

    def _refresh_credentials(self):
        """Notice account creation/rotation before the next write, retaining old values for late output."""
        with self._refresh_lock:
            if self._additional_loader:
                self._retain_credentials(self._additional_loader())
            if not self._credential_path:
                return
            try:
                info = os.stat(self._credential_path)
                signature = (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)
            except OSError:
                signature = None
            if signature == self._credential_signature:
                return
            current = load_credential_secrets(self._credential_path)
            self._credential_signature = signature
            if current is None:
                self.status = RedactionStatus.UNAVAILABLE
                return
            self._retain_credentials(current)
            self.status = RedactionStatus.APPLIED

    def _retain_credentials(self, current):
        self._secrets = tuple(sorted(set(self._secrets or ()) | set(current), key=lambda pair: len(pair[0]),
                                     reverse=True))

    def announce(self, artifact_name):
        """Say when `artifact_name` was written without the credential store.

        Invisible in the artifact itself: these files carry no `redaction` field, so a reader cannot
        tell a payload that went in verbatim from one that was scrubbed and had nothing to remove.
        """
        if self.status != RedactionStatus.APPLIED:
            print(
                f"  warning: the credentials store could not be read, so {artifact_name} was written "
                "unredacted — check it before publishing."
            )

    def payload(self, value):
        """Redact every string leaf before serialization can hide escaped credential characters."""
        return redacted_value(value, self.operation())

    def contains_known_secret(self, source):
        """Inspect an artifact without loading it into memory or corrupting its binary content."""
        self._refresh_credentials()
        patterns = {spelling.encode() for value, _path in self._secrets or ()
                    for spelling in _spellings(value) if spelling}
        overlap = max(map(len, patterns), default=1) - 1
        tail = b""
        while chunk := source.read(64 * 1024):
            content = tail + chunk
            if any(pattern in content for pattern in patterns):
                return True
            tail = content[-overlap:] if overlap else b""
        return False


def project_redactor(project_root, database_path):
    """Installation redaction, refreshed when its credential file changes during a session."""
    secrets, credential_store_read = _project_process_secrets(project_root)
    return ProjectRedactor(
        secrets,
        minted_token_hashes(database_path),
        credential_store_read=credential_store_read,
        credential_path=credential_store_path(project_root),
        additional_loader=_model_credentials_loader(project_root),
        token_patterns=redaction_settings(project_root).patterns(),
    )


def gateway_redactor(database_path, *, project_root: str = ""):
    """Redact minted tokens without loading target credentials into the gateway process."""
    return ProjectRedactor(
        None, minted_token_hashes(database_path),
        token_patterns=redaction_settings(project_root).patterns() if project_root else (),
    )
