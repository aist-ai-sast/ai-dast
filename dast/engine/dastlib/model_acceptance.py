"""Whether a model backend may serve sessions: the record of the probes it passed through the real client.

Every backend reaches the model through the same Claude CLI, so tools, background work, structured output and
spend accounting are the client's. What differs is whether the model and its server hand the client what it
expects: a structured tool call rather than a call written as text, a result in the required schema, usage
figures. That is a property of one model on one server, so it is measured once per backend identity and
recorded; the native Anthropic service is the reference and needs no record.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel as kernel_mod
from dastlib.domain.claude_models import ClaudeBackend

#: Where the records live under the host's history directory.
ACCEPTANCE_DIRNAME = "model-acceptance"


class ProbeName(StrEnum):
    """What one acceptance probe asks of the backend, in the order they run."""

    NARRATED_TOOL_CALL = "narrated-tool-call"
    BACKGROUND_WAIT = "background-wait"
    CONTRACT_SCHEMA = "contract-schema"
    SUBAGENT = "subagent"
    TOKEN_ACCOUNTING = "token-accounting"


class BackendIdentity(BaseModel):
    """What makes two backends the same for acceptance: the server, the model on it, and its protocol."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: str
    base_url: str
    model: str

    @classmethod
    def of(cls, backend: ClaudeBackend):
        return cls(provider=str(backend.provider), base_url=str(backend.base_url or "").rstrip("/"),
                   model=backend.model)

    def digest(self) -> str:
        return hashlib.sha256(kernel_mod.canonical_json(self.model_dump()).encode()).hexdigest()[:16]


class ProbeOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    probe: ProbeName
    passed: bool
    #: Why it failed, or what it observed when it passed.
    detail: str = ""


class AcceptanceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    identity: BackendIdentity
    backend_name: str = ""
    client_version: str = ""
    checked_at: str = ""
    probes: list[ProbeOutcome] = Field(default_factory=list)

    @property
    def passed(self) -> bool:
        """Every probe ran and passed; a record missing one proves nothing about it."""
        outcomes = {outcome.probe: outcome.passed for outcome in self.probes}
        return all(outcomes.get(probe, False) for probe in ProbeName)


def record_path(directory: Path, identity: BackendIdentity) -> Path:
    return Path(directory) / ACCEPTANCE_DIRNAME / f"{identity.digest()}.json"


def read_record(directory: Path, identity: BackendIdentity) -> AcceptanceRecord | None:
    """The stored record for this identity, or None when none is stored; an unreadable one refuses."""
    payload = kernel_mod.json_if_present(record_path(directory, identity), None)
    if payload is None:
        return None
    record = AcceptanceRecord.model_validate(payload)
    return record if record.identity == identity else None


def write_record(directory: Path, record: AcceptanceRecord) -> Path:
    path = record_path(directory, record.identity)
    path.parent.mkdir(parents=True, exist_ok=True)
    kernel_mod.atomic_jdump(path, record.model_dump(mode="json"), mode=0o600)
    return path


def require_accepted(directory: Path, name: str, backend: ClaudeBackend, inherited: Mapping[str, str]) -> None:
    """Refuse a compatible backend that has not passed acceptance; the native service is the reference.

    A server named only in the process environment would reach the client unchecked under the native profile,
    so it is refused until it is declared as a backend of its own and accepted.
    """
    if not backend.base_url:
        if inherited.get("ANTHROPIC_BASE_URL"):
            raise ValueError(
                f"ANTHROPIC_BASE_URL is set in this process's environment while the native Claude backend {name!r} "
                "is selected; declare that server as a compatible backend and run `dast model-check --acceptance`"
            )
        return
    identity = BackendIdentity.of(backend)
    record = read_record(directory, identity)
    if record is None or not record.passed:
        failed = [outcome.probe.value for outcome in record.probes if not outcome.passed] if record else []
        state = f"failed {', '.join(failed)}" if failed else ("is incomplete" if record else "has not been checked")
        raise ValueError(
            f"Claude backend {name!r} (model {identity.model!r} at {identity.base_url}) {state}; "
            "run `dast model-check --acceptance` as the runner account before it serves sessions"
        )
