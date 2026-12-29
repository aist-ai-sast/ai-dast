"""Manage gateway integrator configuration."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum

from dastlib.domain import policy as policy_mod
from dastlib.domain.policy import (
    ASSUMABLE_FIELDS,
    DEFAULT_POLICY,
    NON_ASSUMABLE_FIELDS,
    POLICY_SCHEMA,
)
from dastlib.host_run_spool import validate_target

#: Re-exported so this module stays the one place the gateway's callers read the vocabulary from, while
#: `dastlib.domain.policy` stays the one place it is defined — the run's gate declarations read it there
#: without importing the network-facing layer.
__all__ = [
    "ASSUMABLE_FIELDS",
    "DEFAULT_POLICY",
    "NON_ASSUMABLE_FIELDS",
    "POLICY_SCHEMA",
]

QUEUE_CAPABILITIES = policy_mod.QUEUE_CAPABILITIES
INTEGRATION_CAPABILITIES = policy_mod.INTEGRATION_CAPABILITIES


def _capabilities(values):
    selected = sorted(set(values or ()))
    if any(value not in INTEGRATION_CAPABILITIES for value in selected):
        raise ValueError(f"capabilities must be selected from {INTEGRATION_CAPABILITIES}")
    return selected


def policy_for_run(stored):
    """`(policy, assumed)`: the stored policy with its assumable gaps filled from `DEFAULT_POLICY`.

    `assumed` holds `[key, field]` pairs; rendering the dotted path is `ScenarioGate`'s own job.
    """
    policy = {
        key: dict(fields) if isinstance(fields, dict) else fields
        for key, fields in policy_mod.without_retired_keys(stored or {}).items()
    }
    assumed = []
    for key, field in sorted(ASSUMABLE_FIELDS):
        block = policy.setdefault(key, {})
        # A block that is not a mapping is unanswerable, not absent: filling it would turn a malformed
        # registration into permission.
        if not isinstance(block, dict) or field in block:
            continue
        block[field] = DEFAULT_POLICY[key][field]
        assumed.append([key, field])
    return policy, assumed


def merge_policy(overrides):
    """Fill omitted values without erasing malformed or unknown input before validation."""
    if overrides is None:
        overrides = {}
    if not isinstance(overrides, dict):
        return overrides
    overrides = policy_mod.without_retired_keys(overrides)
    merged = {key: dict(fields) for key, fields in DEFAULT_POLICY.items()}
    for key, fields in overrides.items():
        if key not in DEFAULT_POLICY or not isinstance(fields, dict):
            merged[key] = fields
            continue
        merged[key].update(fields)
    return merged


def validate_policy(policy):
    """Return a list of human-readable errors; empty list means the policy is valid."""
    errors = []
    if not isinstance(policy, dict):
        return ["policy must be a mapping"]
    unknown_keys = set(policy) - set(POLICY_SCHEMA)
    if unknown_keys:
        errors.append(f"unknown policy key(s): {sorted(unknown_keys)}")
    for key, schema_fields in POLICY_SCHEMA.items():
        if key not in policy:
            errors.append(f"missing policy key: {key}")
            continue
        fields = policy[key]
        if not isinstance(fields, dict):
            errors.append(f"{key}: must be a mapping")
            continue
        unknown_fields = set(fields) - set(schema_fields)
        if unknown_fields:
            errors.append(f"{key}: unknown field(s) {sorted(unknown_fields)}")
        for field, allowed in schema_fields.items():
            if field not in fields:
                errors.append(f"{key}.{field}: missing")
                continue
            if fields[field] not in allowed:
                errors.append(f"{key}.{field}: {fields[field]!r} not in {sorted(allowed, key=str)}")
    return errors


def generate_token():
    """Return (public_id, secret). The secret is shown to the caller exactly once.

    The public id is hex because it travels as an argparse **positional** — `integrator show-policy`,
    `update`, `rotate` and `revoke` all take it that way, and argparse reads a leading `-` as an option
    prefix. A base64url alphabet puts `-` first about once in sixty-four ids, which made `revoke` fail with
    "the following arguments are required: public_id" while the credential it was meant to invalidate stayed
    valid. The same 72 bits, and the same choice `gateway.admission` already makes for a run id.

    The secret keeps the wider alphabet: it is never a positional, and it follows the first `.` in
    `<public_id>.<secret>`, which is where `integration_gateway._parse_bearer` splits.
    """
    public_id = secrets.token_hex(9)
    secret = secrets.token_urlsafe(32)
    return public_id, secret


def hash_secret(secret):
    return hashlib.sha256(secret.encode()).hexdigest()


def verify_secret(stored_hash, secret):
    return hmac.compare_digest(stored_hash, hash_secret(secret))


def target_allowed(integrator, target):
    """Whether this integrator may act on this target, asked the same way wherever it is asked.

    Admission asks it of the target a request names; the queue surface asks it of the target a run
    already carries. One predicate, so a later rule — a normalisation, a wildcard — reaches both.
    """
    return target in integrator.allowed_targets


def ip_allowed(client_ip, cidrs):
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def register(conn, *, name, cidrs, targets, policy, expires_at, now, capabilities=()):
    errors = validate_policy(policy)
    if errors:
        raise ValueError("invalid autonomous_policy: " + "; ".join(errors))
    public_id, secret = generate_token()
    conn.execute(
        "INSERT INTO integrators "
        "(name, allowed_cidrs, allowed_targets, token_public_id, token_secret_hash, "
        " autonomous_policy, enabled, expires_at, created_at, updated_at, capabilities_json) "
        "VALUES (?,?,?,?,?,?,1,?,?,?,?)",
        (
            name,
            json.dumps(list(cidrs)),
            json.dumps(list(targets)),
            public_id,
            hash_secret(secret),
            json.dumps(policy),
            expires_at or None,
            now,
            now,
            json.dumps(_capabilities(capabilities)),
        ),
    )
    conn.commit()
    return public_id, secret


_COLUMNS = (
    "id",
    "name",
    "allowed_cidrs",
    "allowed_targets",
    "token_public_id",
    "autonomous_policy",
    "enabled",
    "expires_at",
    "created_at",
    "updated_at",
    "capabilities_json",
)
_SELECT = "SELECT " + ", ".join(_COLUMNS) + " FROM integrators"


class TargetAccessState(StrEnum):
    GRANTED = "granted"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True)
class Integrator:
    """One registered caller of the gateway and what it may do; its secret stays in the table."""

    id: int
    name: str
    allowed_cidrs: list[str]
    #: The configured and published targets no operator revoked.
    allowed_targets: list[str]
    configured_targets: list[str]
    published_targets: list[str]
    revoked_targets: list[str]
    token_public_id: str
    autonomous_policy: dict
    enabled: bool
    expires_at: str | None
    created_at: str
    updated_at: str
    capabilities: list[str]

    @classmethod
    def of_row(cls, conn, row) -> Integrator:
        """The integrator a `_COLUMNS` row describes, with the target access recorded beside it."""
        stored = dict(zip(_COLUMNS, row, strict=True))
        access = conn.execute(
            "SELECT target, state, publication_id FROM integrator_target_access "
            "WHERE integrator_id=? ORDER BY target", (stored["id"],),
        ).fetchall()
        configured = json.loads(stored["allowed_targets"])
        published = [target for target, _state, publication in access if publication]
        revoked = [target for target, state, _publication in access if state == TargetAccessState.REVOKED]
        return cls(
            id=stored["id"],
            name=stored["name"],
            allowed_cidrs=json.loads(stored["allowed_cidrs"]),
            allowed_targets=list(dict.fromkeys(
                target for target in (*configured, *published) if target not in revoked)),
            configured_targets=configured,
            published_targets=published,
            revoked_targets=revoked,
            token_public_id=stored["token_public_id"],
            autonomous_policy=json.loads(stored["autonomous_policy"]),
            enabled=bool(stored["enabled"]),
            expires_at=stored["expires_at"],
            created_at=stored["created_at"],
            updated_at=stored["updated_at"],
            capabilities=json.loads(stored["capabilities_json"]),
        )


def list_integrators(conn):
    rows = conn.execute(_SELECT + " ORDER BY id").fetchall()
    return [Integrator.of_row(conn, r) for r in rows]


def get_by_public_id(conn, public_id):
    row = conn.execute(_SELECT + " WHERE token_public_id=?", (public_id,)).fetchone()
    return Integrator.of_row(conn, row) if row else None


def get_by_name(conn, name):
    rows = conn.execute(_SELECT + " WHERE name=? ORDER BY id", (name,)).fetchall()
    if len(rows) > 1:
        raise ValueError(f"multiple integrators named {name!r}")
    return Integrator.of_row(conn, rows[0]) if rows else None


def ensure(conn, *, name, cidrs, targets, policy, expires_at, now, rotate_token=False,
           capabilities=()):
    """Create or reconcile one named integrator without rotating credentials implicitly.

    Returns ``(integrator, token_or_none, changed)``.  The token is present only for a new
    registration or an explicit rotation, so callers cannot accidentally replace a working
    onboarding bundle with an unrecoverable placeholder on an idempotent deployment.
    """
    errors = validate_policy(policy)
    if errors:
        raise ValueError("invalid autonomous_policy: " + "; ".join(errors))
    existing = get_by_name(conn, name)
    if existing is None:
        public_id, secret = register(
            conn,
            name=name,
            cidrs=cidrs,
            targets=targets,
            policy=policy,
            expires_at=expires_at,
            now=now,
            capabilities=capabilities,
        )
        return get_by_public_id(conn, public_id), f"{public_id}.{secret}", True
    if not existing.enabled:
        raise ValueError(f"integrator {name!r} is revoked")

    desired_cidrs = list(cidrs)
    desired_targets = list(targets)
    desired_expiry = expires_at or None
    # Reconciled like every other declared property: a capability the deployment declares is granted,
    # and one it stops declaring is withdrawn. Left out, the gateway's queue surface answers
    # POLICY_DENIED to the caller that was just deployed with it.
    desired_capabilities = _capabilities(capabilities)
    changed = any(
        (
            existing.allowed_cidrs != desired_cidrs,
            existing.configured_targets != desired_targets,
            existing.autonomous_policy != policy,
            existing.expires_at != desired_expiry,
            sorted(existing.capabilities) != desired_capabilities,
        )
    )
    if changed:
        conn.execute(
            "UPDATE integrators SET allowed_cidrs=?, allowed_targets=?, autonomous_policy=?, "
            "expires_at=?, capabilities_json=?, updated_at=? WHERE token_public_id=?",
            (
                json.dumps(desired_cidrs),
                json.dumps(desired_targets),
                json.dumps(policy),
                desired_expiry,
                json.dumps(desired_capabilities),
                now,
                existing.token_public_id,
            ),
        )
        conn.commit()
        existing = get_by_name(conn, name)

    token = None
    if rotate_token:
        new_public_id, secret = rotate(conn, existing.token_public_id, now=now)
        token = f"{new_public_id}.{secret}"
        existing = get_by_public_id(conn, new_public_id)
        changed = True
    return existing, token, changed


class AuthRefusal(StrEnum):
    """Why the authorization chain refused, with the answer each one owes a caller.

    The member is the metric label and `status` is the HTTP code, so a reworded explanation cannot
    silently become an unclassified rejection or change what a caller is told.
    """

    UNKNOWN_INTEGRATOR = "unknown_integrator"
    INTEGRATOR_DISABLED = "integrator_disabled"
    INTEGRATOR_EXPIRED = "integrator_expired"
    BAD_TOKEN = "bad_token"
    MALFORMED_TOKEN = "malformed_token"
    SOURCE_IP_DENIED = "source_ip_denied"
    TARGET_DENIED = "target_denied"

    @property
    def status(self) -> int:
        """403 where the caller is known and not permitted; 401 where it is not established."""
        return 403 if self in (self.SOURCE_IP_DENIED, self.TARGET_DENIED) else 401


def resolve_authorized_integrator(conn, *, public_id, secret, client_ip, target, now, enforce_ip=True):
    """Full auth chain for one gateway request. Returns (integrator, None) or (None, AuthRefusal).

    ``enforce_ip`` defaults to True (every functional endpoint). The gateway passes False only
    for the readiness/health endpoint (``/ping``), which still requires a valid bearer token but
    is not source-IP-restricted: it is a deployment-health probe (infra must be able to call it),
    not a client operation. The real client-source allowlist is proven by the caller's own onboard.
    """
    integrator = get_by_public_id(conn, public_id)
    if not integrator:
        return None, AuthRefusal.UNKNOWN_INTEGRATOR
    if not integrator.enabled:
        return None, AuthRefusal.INTEGRATOR_DISABLED
    if integrator.expires_at and integrator.expires_at < now:
        return None, AuthRefusal.INTEGRATOR_EXPIRED
    row = conn.execute("SELECT token_secret_hash FROM integrators WHERE token_public_id=?", (public_id,)).fetchone()
    stored_hash = row[0] if row else None
    if not stored_hash or not verify_secret(stored_hash, secret):
        return None, AuthRefusal.BAD_TOKEN
    if enforce_ip and not ip_allowed(client_ip, integrator.allowed_cidrs):
        return None, AuthRefusal.SOURCE_IP_DENIED
    if target is not None and not target_allowed(integrator, target):
        return None, AuthRefusal.TARGET_DENIED
    return integrator, None


@contextmanager
def publication_access(conn, *, integrator_id, target, publication_id, now, replacing=False):
    """Serialize a publication's grant against operator revocation.

    The caller establishes target ownership before entry; a crash before the grant retries it without
    activating different data. Existing targets require effective access through the same predicate
    as scan admission.
    """
    validate_target(target)
    if not isinstance(publication_id, str) or not publication_id.strip():
        raise ValueError("a target grant requires a publication receipt id")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        check_publication_access(conn, integrator_id=integrator_id, target=target, now=now, replacing=replacing)
        yield
        conn.execute(
            "INSERT INTO integrator_target_access (integrator_id, target, state, publication_id, updated_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT(integrator_id, target) "
            "DO UPDATE SET publication_id=excluded.publication_id, updated_at=excluded.updated_at "
            "WHERE integrator_target_access.publication_id=''",
            (integrator_id, target, TargetAccessState.GRANTED, publication_id, now),
        )


def check_publication_access(conn, *, integrator_id, target, now, replacing=False):
    """Preflight publication without granting access; activation rechecks inside its transaction."""
    validate_target(target)
    integrator = check_onboarding_access(conn, integrator_id=integrator_id, now=now)
    if target in integrator.revoked_targets:
        raise ValueError("target access was explicitly revoked")
    if replacing and not target_allowed(integrator, target):
        raise ValueError("integrator cannot replace this target")


def check_onboarding_access(conn, *, integrator_id, now):
    """Reauthorize background work without assuming the gateway's admission is still valid."""
    row = conn.execute(_SELECT + " WHERE id=?", (integrator_id,)).fetchone()
    if row is None:
        raise ValueError("unknown integrator")
    integrator = Integrator.of_row(conn, row)
    if (
        not integrator.enabled
        or (integrator.expires_at and integrator.expires_at < now)
        or policy_mod.TARGET_ONBOARDING_CAPABILITY not in integrator.capabilities
    ):
        raise ValueError("integrator is not authorized to onboard targets")
    return integrator


def grant_published_target(conn, *, integrator_id, target, publication_id, now, replacing=False):
    """Grant an owned publication; no external endpoint accepts caller-supplied target grants."""
    with publication_access(conn, integrator_id=integrator_id, target=target,
                            publication_id=publication_id, now=now, replacing=replacing):
        pass


def update(conn, public_id, *, cidrs=None, targets=None, policy=None, expires_at=None, now, capabilities=None):
    """Apply an operator edit atomically, including durable revocations when replacing target access."""
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        _update(conn, public_id, cidrs=cidrs, targets=targets, policy=policy, expires_at=expires_at,
                now=now, capabilities=capabilities)


def _update(conn, public_id, *, cidrs, targets, policy, expires_at, now, capabilities):
    existing = get_by_public_id(conn, public_id)
    if not existing:
        raise ValueError(f"unknown integrator {public_id!r}")
    if policy is not None:
        errors = validate_policy(policy)
        if errors:
            raise ValueError("invalid autonomous_policy: " + "; ".join(errors))
    configured = existing.configured_targets
    if targets is not None:
        desired = list(dict.fromkeys(targets))
        configured = [target for target in desired if target not in existing.published_targets]
        known = set(existing.allowed_targets) | set(existing.revoked_targets)
        for target in known - set(desired):
            conn.execute(
                "INSERT INTO integrator_target_access (integrator_id, target, state, updated_at) "
                "VALUES (?, ?, ?, ?) ON CONFLICT(integrator_id, target) "
                "DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at",
                (existing.id, target, TargetAccessState.REVOKED, now),
            )
        for target in desired:
            conn.execute(
                "UPDATE integrator_target_access SET state=?, updated_at=? WHERE integrator_id=? AND target=?",
                (TargetAccessState.GRANTED, now, existing.id, target),
            )
    conn.execute(
        "UPDATE integrators SET "
        "allowed_cidrs=?, allowed_targets=?, autonomous_policy=?, expires_at=?, updated_at=?, capabilities_json=? "
        "WHERE token_public_id=?",
        (
            json.dumps(list(cidrs)) if cidrs is not None else json.dumps(existing.allowed_cidrs),
            json.dumps(configured),
            json.dumps(policy) if policy is not None else json.dumps(existing.autonomous_policy),
            expires_at if expires_at is not None else existing.expires_at,
            now,
            json.dumps(_capabilities(capabilities))
            if capabilities is not None
            else json.dumps(existing.capabilities),
            public_id,
        ),
    )


def rotate(conn, public_id, *, now):
    """Re-issue a fresh (public_id, secret) pair for the same registration row; the old
    public_id stops resolving immediately. Returns (new_public_id, new_secret)."""
    existing = get_by_public_id(conn, public_id)
    if not existing:
        raise ValueError(f"unknown integrator {public_id!r}")
    new_public_id, new_secret = generate_token()
    conn.execute(
        "UPDATE integrators SET token_public_id=?, token_secret_hash=?, updated_at=? WHERE token_public_id=?",
        (new_public_id, hash_secret(new_secret), now, public_id),
    )
    conn.commit()
    return new_public_id, new_secret


def revoke(conn, public_id, *, now):
    if not get_by_public_id(conn, public_id):
        raise ValueError(f"unknown integrator {public_id!r}")
    conn.execute("UPDATE integrators SET enabled=0, updated_at=? WHERE token_public_id=?", (now, public_id))
    conn.commit()
