"""Typed provider-owned contract for the DAST integration gateway v2.

Wire dictionaries are accepted and emitted only by explicit boundary adapters in this module.
The rest of the gateway and supervisor exchange immutable value objects.
"""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from werkzeug.routing import Map, Rule

from dastlib.domain.git_ref import valid_git_ref
from dastlib.domain.retest_models import RetestSubject

CONTRACT_VERSION = "2.0"

#: Where the v2 contract is served. Stated once; every rule below is relative to it.
V2_BASE = "/integrations/v2"


@dataclass(frozen=True, slots=True)
class Address:
    """One addressable operation: the method, and the route that serves it.

    `rule` is relative to `V2_BASE`; `full_rule` is what the gateway registers. One declaration, so
    a route and the address published for it cannot come to name different paths — and the services
    layer reads the contract's own statement instead of assembling the entry point's URL space.
    """

    method: str
    rule: str

    @property
    def full_rule(self) -> str:
        return V2_BASE + self.rule


#: Admission travels as an edit: one address under two names, bound to the same object so moving
#: the route cannot leave admission pointing at the old path. It is named apart because it is a
#: different transition, with its own receipt status and its own refusal.
_EDIT = Address("PATCH", "/runs/<run_id>/queue/<item_id>")

#: Every operation the queue publishes as an affordance, by the name a consumer sees on the action.
#: Only these are declared here: a route nobody is handed an address for is stated once already, in
#: its own decorator, and would gain nothing from a second home.
QUEUE_ADDRESSES: dict[str, Address] = {
    "cancel": Address("POST", "/runs/<run_id>/queue/<item_id>/cancel"),
    "delay": Address("POST", "/runs/<run_id>/queue/<item_id>/delay"),
    "rerun": Address("POST", "/runs/<run_id>/queue/<item_id>/rerun"),
    "edit": _EDIT,
    "admit": _EDIT,
    "pause": Address("POST", "/runs/<run_id>/queue/holds"),
    "resume": Address("DELETE", "/runs/<run_id>/queue/holds/<hold_id>"),
    "annotate": Address("POST", "/runs/<run_id>/annotations"),
}

#: The declared rules as a router. Werkzeug owns the rule grammar — the converters, the escaping
#: and the refusal of a missing or unknown parameter — so an address is built by the same library
#: that matches one, rather than by substituting into the rule text.
_ADDRESS_MAP = Map(
    [Rule(address.rule, endpoint=name, methods=[address.method])
     for name, address in QUEUE_ADDRESSES.items()],
    strict_slashes=False,
)

ONBOARDING_ADDRESSES: dict[str, Address] = {
    "create": Address("POST", "/onboarding/tasks"),
    "message": Address("POST", "/onboarding/tasks/<task_id>/messages"),
    "configure": Address("POST", "/onboarding/tasks/<task_id>/settings"),
    "approve": Address("POST", "/onboarding/tasks/<task_id>/approve"),
    "stop": Address("POST", "/onboarding/tasks/<task_id>/stop"),
    "cancel": Address("POST", "/onboarding/tasks/<task_id>/cancel"),
    "delete": Address("DELETE", "/onboarding/tasks/<task_id>"),
    "attach": Address("POST", "/onboarding/tasks/<task_id>/resources"),
    "remove-attachment": Address("POST", "/onboarding/tasks/<task_id>/resources/removals"),
}
for _name, _address in ONBOARDING_ADDRESSES.items():
    _ADDRESS_MAP.add(Rule(_address.rule, endpoint="onboarding:" + _name, methods=[_address.method]))


def onboarding_href(action: str, **values: str) -> str:
    return _ADDRESS_MAP.bind("gateway").build(
        "onboarding:" + action, values, method=ONBOARDING_ADDRESSES[action].method, append_unknown=False,
    ).lstrip("/")


def queue_href(action: str, **values: str) -> str:
    """The address of one queue affordance, relative to `V2_BASE`.

    Raises `BuildError` for a missing parameter or a value the rule's converter will not carry, so
    a half-built address cannot reach a consumer.
    """
    built = _ADDRESS_MAP.bind("gateway").build(
        action, values, method=QUEUE_ADDRESSES[action].method, append_unknown=False,
    )
    return built.lstrip("/")



def _lower_hex(value: object, length: int) -> bool:
    return (
        isinstance(value, str)
        and len(value) == length
        and all(character in "0123456789abcdef" for character in value)
    )


def _sha256_revision(value: object) -> bool:
    return isinstance(value, str) and value.startswith("sha256:") and _lower_hex(value[7:], 64)


def _identifier(value: object, punctuation: str) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 128
        and value[0].isascii()
        and value[0].isalnum()
        and all(
            character.isascii() and (character.isalnum() or character in punctuation)
            for character in value[1:]
        )
    )


class RunEventCode(StrEnum):
    """The `code` an `integration_run_events` row carries when no contract error names it. The
    integrator reads these values, so they are fixed."""

    RUN_ACCEPTED = "RUN_ACCEPTED"
    STAND_SELECTION_STARTED = "STAND_SELECTION_STARTED"
    STAND_SELECTION_NOT_APPLICABLE = "STAND_SELECTION_NOT_APPLICABLE"
    STAND_RESOLVED_LIVE = "STAND_RESOLVED_LIVE"
    STAND_SELECTED = "STAND_SELECTED"
    RUN_STARTED = "RUN_STARTED"
    STOP_REQUESTED = "STOP_REQUESTED"
    SUPERVISOR_LOG = "SUPERVISOR_LOG"
    RUN_TERMINAL = "RUN_TERMINAL"


class ContractErrorCode(StrEnum):
    INVALID_REQUEST = "INVALID_REQUEST"
    UNSUPPORTED_CONTRACT = "UNSUPPORTED_CONTRACT"
    UNSUPPORTED_TRIGGER_TYPE = "UNSUPPORTED_TRIGGER_TYPE"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    PROVIDER_CREDENTIALS_EXPIRED = "PROVIDER_CREDENTIALS_EXPIRED"
    POLICY_DENIED = "POLICY_DENIED"
    UNKNOWN_RUN = "UNKNOWN_RUN"
    UNKNOWN_ONBOARDING_TASK = "UNKNOWN_ONBOARDING_TASK"
    ONBOARDING_CONFLICT = "ONBOARDING_CONFLICT"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    QUEUE_CONFLICT = "QUEUE_CONFLICT"
    CAPACITY_BUSY = "CAPACITY_BUSY"
    CAPABILITY_REVISION_MISMATCH = "CAPABILITY_REVISION_MISMATCH"
    RUN_NOT_TERMINAL = "RUN_NOT_TERMINAL"
    NO_ELIGIBLE_STAND = "NO_ELIGIBLE_STAND"
    SOURCE_DRIFT = "SOURCE_DRIFT"
    REPORT_MISSING = "REPORT_MISSING"
    REPORT_INVALID = "REPORT_INVALID"
    AUDIT_INCOMPLETE = "AUDIT_INCOMPLETE"
    CHECK_BUDGET_EXHAUSTED = "CHECK_BUDGET_EXHAUSTED"
    RESPONSE_TOO_LARGE = "RESPONSE_TOO_LARGE"
    RATE_LIMITED = "RATE_LIMITED"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class DastRunState(StrEnum):
    ACCEPTED = "accepted"
    SELECTING = "selecting"
    RUNNING = "running"
    STOP_REQUESTED = "stop_requested"
    SUCCEEDED = "succeeded"
    COMPLETED_WITH_DEGRADATION = "completed_with_degradation"
    FAILED_WITH_PARTIAL_RESULTS = "failed_with_partial_results"
    FAILED = "failed"
    STOPPED = "stopped"

    @property
    def terminal(self) -> bool:
        return self in {
            self.SUCCEEDED,
            self.COMPLETED_WITH_DEGRADATION,
            self.FAILED_WITH_PARTIAL_RESULTS,
            self.FAILED,
            self.STOPPED,
        }

    @property
    def importable(self) -> bool:
        """Whether this state asserts a delivery, so a run in it owes the report it delivered. A run
        that stopped early may also have written one; it is not required to."""
        return self in {
            self.SUCCEEDED,
            self.COMPLETED_WITH_DEGRADATION,
            self.FAILED_WITH_PARTIAL_RESULTS,
        }


#: The states in which a run still holds provider capacity: every state that is not terminal.
IN_FLIGHT_STATES = frozenset(state for state in DastRunState if not state.terminal)


class DastTriggerType(StrEnum):
    GIT_BRANCH = "GIT_BRANCH"
    GIT_HASH = "GIT_HASH"
    GIT_TAG = "GIT_TAG"
    FILE_HASH = "FILE_HASH"


#: Ceiling on the admissible values one refusal lists, so an error answer stays inside the
#: gateway's response-size limit however large the set it is naming.
MAX_ERROR_ALLOWED_VALUES = 200


class DastContractError(ValueError):
    """One refusal. `field` names the offending input and `allowed` its admissible values, where
    the refusal knows them, so a form can point at the input rather than show a sentence."""

    def __init__(self, code: ContractErrorCode, message: str, *, retryable: bool = False,
                 field: str = "", allowed=()):
        super().__init__(message)
        self.code = code
        self.message = message
        self.retryable = retryable
        self.field = field
        self.allowed = tuple(str(value) for value in allowed)[:MAX_ERROR_ALLOWED_VALUES]


def _require_mapping(payload: object, name: str) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, f"{name} must be an object")
    return payload


def _reject_unknown(payload: dict[str, Any], allowed: set[str], name: str) -> None:
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise DastContractError(
            ContractErrorCode.INVALID_REQUEST,
            f"{name} contains unknown fields: {', '.join(unknown)}",
        )


def _require_string(value: object, name: str, *, max_length: int = 128) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, f"{name} is invalid")
    return value


@dataclass(frozen=True, slots=True)
class DastTrigger:
    repository_key: str
    type: DastTriggerType
    ref: str

    def __post_init__(self) -> None:
        if not _identifier(self.repository_key, "._-"):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger.repository_key is invalid")
        try:
            trigger_type = DastTriggerType(self.type)
        except ValueError as exc:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger.type is invalid") from exc
        object.__setattr__(self, "type", trigger_type)
        if trigger_type == DastTriggerType.FILE_HASH:
            raise DastContractError(
                ContractErrorCode.UNSUPPORTED_TRIGGER_TYPE,
                "FILE_HASH is not supported for autonomous launches",
            )
        if trigger_type == DastTriggerType.GIT_HASH and not _lower_hex(self.ref, 40):
            raise DastContractError(
                ContractErrorCode.INVALID_REQUEST,
                "trigger.ref must be a lowercase full 40-character git SHA for GIT_HASH",
            )
        if trigger_type == DastTriggerType.GIT_BRANCH and not valid_git_ref(self.ref):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger.ref is not a safe branch name")
        # Tag names follow the same git check-ref-format rules as branch names.
        if trigger_type == DastTriggerType.GIT_TAG and not valid_git_ref(self.ref):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger.ref is not a safe tag name")

    @classmethod
    def from_wire(cls, payload: object) -> DastTrigger:
        data = _require_mapping(payload, "trigger")
        _reject_unknown(data, {"repository_key", "type", "ref"}, "trigger")
        if set(data) < {"repository_key", "type", "ref"}:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger fields are missing")
        return cls(
            repository_key=_require_string(data.get("repository_key"), "trigger.repository_key"),
            type=_require_string(data.get("type"), "trigger.type"),
            ref=_require_string(data.get("ref"), "trigger.ref", max_length=255),
        )

    def to_wire(self) -> dict[str, str]:
        return {"repository_key": self.repository_key, "type": self.type.value, "ref": self.ref}


def optional_trigger_wire(trigger: DastTrigger | None) -> dict[str, str] | None:
    """The wire shape of a trigger that may legitimately be absent, in one place.

    Every reader of a `DastStartCommand` — the request itself, its persisted digest, the run's
    selection record, the launch handed to the supervisor — needs this same "None stays None"
    shape, so it is named once rather than repeated at each site that holds an optional trigger.
    """
    return trigger.to_wire() if trigger is not None else None




@dataclass(frozen=True, slots=True)
class DastTriggerResolution:
    type: DastTriggerType
    ref: str
    resolved_commit: str
    resolved_at: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "type", DastTriggerType(self.type))
        if not _lower_hex(self.resolved_commit, 40):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "resolved trigger commit is invalid")
        _require_string(self.ref, "trigger resolution ref", max_length=255)
        _require_string(self.resolved_at, "trigger resolution timestamp", max_length=64)

    def to_wire(self) -> dict[str, str]:
        return {
            "type": self.type.value,
            "ref": self.ref,
            "resolved_commit": self.resolved_commit,
            "resolved_at": self.resolved_at,
        }


@dataclass(frozen=True, slots=True)
class DastParameterSnapshot:
    schema_revision: str
    schema_digest: str
    values: dict[str, Any]

    def __post_init__(self) -> None:
        if not _sha256_revision(self.schema_revision):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "schema_revision is invalid")
        if not _sha256_revision(self.schema_digest):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "schema_digest is invalid")
        if not isinstance(self.values, dict):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "parameters must be an object")
        object.__setattr__(self, "values", deepcopy(self.values))

    @classmethod
    def from_snapshot(cls, payload: object) -> DastParameterSnapshot:
        data = _require_mapping(payload, "parameter snapshot")
        _reject_unknown(data, {"schema_revision", "schema_digest", "values"}, "parameter snapshot")
        return cls(
            schema_revision=_require_string(data.get("schema_revision"), "schema_revision"),
            schema_digest=_require_string(data.get("schema_digest"), "schema_digest"),
            values=_require_mapping(data.get("values"), "parameters"),
        )

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "schema_revision": self.schema_revision,
            "schema_digest": self.schema_digest,
            "values": deepcopy(self.values),
        }


@dataclass(frozen=True, slots=True)
class DastRetestRequest:
    """The findings one run re-tests instead of looking for new ones, and the environment to do it on.

    A blank `tier` and `stand` leave the environment to the addresses the findings are re-tested at.
    """

    findings: tuple[RetestSubject, ...]
    tier: str = ""
    stand: str = ""

    @classmethod
    def from_wire(cls, payload: object) -> DastRetestRequest:
        data = _require_mapping(payload, "retest")
        _reject_unknown(data, {"findings", "tier", "stand"}, "retest")
        place = {name: data.get(name) or "" for name in ("tier", "stand")}
        if not all(isinstance(value, str) for value in place.values()):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "retest tier and stand must be strings")
        try:
            return cls(RetestSubject.requested(data.get("findings")), **place)
        except ValueError as fault:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, str(fault)) from fault

    def to_wire(self) -> dict[str, Any]:
        return {
            "findings": [subject.model_dump(mode="json") for subject in self.findings],
            "tier": self.tier,
            "stand": self.stand,
        }


@dataclass(frozen=True, slots=True)
class DastStartCommand:
    idempotency_key: str
    correlation_id: str
    target_id: str
    capability_revision: str
    # None only for a target whose scenario declares no REPOSITORY_TRIGGER requirement (the perimeter
    # scenario is the instance): such a run is caused by no commit, so there is nothing for a trigger to
    # name. Whether a given target may omit it is a target-capability question, decided in admission —
    # this layer accepts the wire shape either way and does not ask why.
    trigger: DastTrigger | None = None
    parameters: dict[str, Any] | None = None
    #: None for a run that looks for defects.
    retest: DastRetestRequest | None = None
    contract_version: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        if self.contract_version != CONTRACT_VERSION:
            raise DastContractError(ContractErrorCode.UNSUPPORTED_CONTRACT, "unsupported contract version")
        for value, name in (
            (self.idempotency_key, "idempotency_key"),
            (self.correlation_id, "correlation_id"),
            (self.target_id, "target_id"),
        ):
            if not _identifier(value, "._:-"):
                raise DastContractError(ContractErrorCode.INVALID_REQUEST, f"{name} is invalid")
        if not _sha256_revision(self.capability_revision):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "capability_revision is invalid")
        if self.parameters is not None and not isinstance(self.parameters, dict):
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "parameters must be an object")
        object.__setattr__(self, "parameters", deepcopy(self.parameters))

    @classmethod
    def from_wire(cls, payload: object) -> DastStartCommand:
        data = _require_mapping(payload, "start request")
        allowed = {
            "contract_version",
            "idempotency_key",
            "correlation_id",
            "target_id",
            "capability_revision",
            "trigger",
            "parameters",
            "retest",
        }
        _reject_unknown(data, allowed, "start request")
        # `trigger` is not in `required`: whether THIS target owes one is a capability question this
        # layer cannot answer, since it has no target loaded yet. A present-but-null or omitted trigger
        # both parse to None here; admission rejects a None trigger against a target that requires one.
        required = allowed - {"parameters", "trigger", "retest"}
        missing = sorted(required - set(data))
        if missing:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, f"missing fields: {', '.join(missing)}")
        version = data.get("contract_version")
        if version != CONTRACT_VERSION:
            raise DastContractError(ContractErrorCode.UNSUPPORTED_CONTRACT, "unsupported contract version")
        parameters = data.get("parameters")
        if parameters is not None:
            parameters = _require_mapping(parameters, "parameters")
        trigger_payload = data.get("trigger")
        trigger = DastTrigger.from_wire(trigger_payload) if trigger_payload is not None else None
        return cls(
            contract_version=version,
            idempotency_key=_require_string(data.get("idempotency_key"), "idempotency_key"),
            correlation_id=_require_string(data.get("correlation_id"), "correlation_id"),
            target_id=_require_string(data.get("target_id"), "target_id"),
            capability_revision=_require_string(data.get("capability_revision"), "capability_revision"),
            trigger=trigger,
            parameters=parameters,
            retest=DastRetestRequest.from_wire(data["retest"]) if data.get("retest") is not None else None,
        )

    def to_wire(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "idempotency_key": self.idempotency_key,
            "correlation_id": self.correlation_id,
            "target_id": self.target_id,
            "capability_revision": self.capability_revision,
            "trigger": optional_trigger_wire(self.trigger),
            "parameters": deepcopy(self.parameters),
            # Absent rather than null: an accepted request is recognised by a digest of this body, so one naming
            # no re-test keeps the same body.
            **({"retest": self.retest.to_wire()} if self.retest else {}),
        }

    def canonical_body(self) -> str:
        return json.dumps(self.to_wire(), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True, slots=True)
class DastStartAccepted:
    run_id: str
    correlation_id: str
    status: DastRunState = DastRunState.ACCEPTED
    contract_version: str = CONTRACT_VERSION

    def to_wire(self) -> dict[str, str]:
        return {
            "contract_version": self.contract_version,
            "run_id": self.run_id,
            "correlation_id": self.correlation_id,
            "status": self.status.value,
        }


@dataclass(frozen=True, slots=True)
class DastRunStatus:
    run_id: str
    correlation_id: str
    status: DastRunState
    selection: dict[str, Any] | None = None
    error_code: ContractErrorCode | None = None
    result_ready: bool = False

    def to_wire(self) -> dict[str, Any]:
        return {
            "contract_version": CONTRACT_VERSION,
            "run_id": self.run_id,
            "correlation_id": self.correlation_id,
            "status": self.status.value,
            "selection": deepcopy(self.selection),
            "error_code": self.error_code.value if self.error_code else None,
            "result_ready": self.result_ready,
        }


@dataclass(frozen=True, slots=True)
class DastLogEvent:
    event_id: int
    level: str
    message: str
    timestamp: str | None = None

    def to_wire(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "level": self.level,
            "message": self.message,
            "timestamp": self.timestamp,
        }


@dataclass(frozen=True, slots=True)
class DastLogPage:
    events: tuple[DastLogEvent, ...]
    next_cursor: int
    has_more: bool

    def to_wire(self) -> dict[str, Any]:
        return {
            "contract_version": CONTRACT_VERSION,
            "events": [event.to_wire() for event in self.events],
            "next_cursor": self.next_cursor,
            "has_more": self.has_more,
        }


@dataclass(frozen=True, slots=True)
class DastTerminalResult:
    run_id: str
    status: DastRunState
    selection: dict[str, Any]
    source_commits: dict[str, str]
    report: dict[str, Any]
    trigger_resolution: DastTriggerResolution | None = None
    audit: dict[str, Any] = field(default_factory=dict)
    metadata_extensions: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.status.terminal:
            raise DastContractError(ContractErrorCode.INVALID_REQUEST, "terminal result requires terminal status")
        object.__setattr__(self, "selection", deepcopy(self.selection))
        object.__setattr__(self, "source_commits", deepcopy(self.source_commits))
        object.__setattr__(self, "report", deepcopy(self.report))
        object.__setattr__(self, "audit", deepcopy(self.audit))
        extensions = deepcopy(self.metadata_extensions)
        extensions.pop("source_commits", None)
        object.__setattr__(self, "metadata_extensions", extensions)

    def to_wire(self) -> dict[str, Any]:
        return {
            "contract_version": CONTRACT_VERSION,
            "run_id": self.run_id,
            "status": self.status.value,
            "selection": deepcopy(self.selection),
            "trigger_resolution": self.trigger_resolution.to_wire() if self.trigger_resolution else None,
            "dast_run_metadata": {
                "source_commits": deepcopy(self.source_commits),
                **deepcopy(self.metadata_extensions),
            },
            "report": deepcopy(self.report),
            "audit": deepcopy(self.audit),
        }


@dataclass(frozen=True, slots=True)
class DastErrorEnvelope:
    code: ContractErrorCode
    message: str
    retryable: bool
    correlation_id: str | None
    #: The offending input and its admissible values, blank and empty when the refusal is not
    #: about one input. Both are always on the wire, so a consumer branches on the value.
    field: str = ""
    allowed: tuple[str, ...] = ()

    def to_wire(self) -> dict[str, Any]:
        return {
            "code": self.code.value,
            "message": self.message,
            "retryable": self.retryable,
            "correlation_id": self.correlation_id,
            "field": self.field,
            "allowed": list(self.allowed),
        }
