"""Typed decisions and errors shared by workflow engine components."""

from __future__ import annotations

import dataclasses
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator

from dastlib.domain.workflow_models import LIFECYCLE_FIELDS, OperatorClassification, RunOutcome, WorkflowJob


class DecisionKind(StrEnum):
    """What the dispatcher is being told to do next. The sole vocabulary; readers compare members.

    `RUN_AGENT` and `RUN_OPERATION` hand work out — one to a model session, one to the host.
    `COMMIT_RESULT` and `COMMIT_REPAIR` finish writing an answer already accepted. `WAIT_GATE` and
    `WAIT_WORK` say why nothing was handed out, and `DONE` that the run owes nothing more.
    """

    RUN_AGENT = "RUN_AGENT"
    RUN_OPERATION = "RUN_OPERATION"
    COMMIT_REPAIR = "COMMIT_REPAIR"
    COMMIT_RESULT = "COMMIT_RESULT"
    WAIT_GATE = "WAIT_GATE"
    WAIT_WORK = "WAIT_WORK"
    DONE = "DONE"


#: The vocabulary as the values it is printed, stored and compared as. `DecisionKind` is the type;
#: a tuple of its members renders as `<DecisionKind.RUN_AGENT: 'RUN_AGENT'>` wherever it reaches text.
DECISION_KINDS: tuple[str, ...] = tuple(kind.value for kind in DecisionKind)
ENGINE_CLAIMANT = "engine"


class BootstrapKind(StrEnum):
    """What launch preparation answered: the run is ready to be dispatched, or it waits at a gate the
    way a dispatcher decision does."""

    READY = "READY"
    WAIT_GATE = DecisionKind.WAIT_GATE.value


class BootstrapOutcome(BaseModel):
    """The protocol response of launch preparation: what `workflow-bootstrap --json` prints and the
    runner reads back."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    kind: BootstrapKind
    run_id: str = ""
    target: str = ""
    gate: str = ""
    reasons: tuple[str, ...] = ()
    options: tuple[str, ...] = ()
    resumed: bool = False
    preparation: dict[str, Any] = Field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class BootstrapRefused(RuntimeError):
    """A deterministic launch operation failed or its admitted facts conflict."""

    def __init__(self, detail, *, exit_code=4):
        super().__init__(str(detail))
        self.exit_code = int(exit_code)


class WaitReason(StrEnum):
    """Why no work was handed out, for the dispatcher, the queue view and the operator alike.

    A value absent from `TRANSIENT_WAIT_REASONS` stops an unattended run, so a new member is a
    decision about who resolves the wait, not a label.
    """

    OPERATOR_HOLD = "operator-hold"
    OPERATION_WAIT = "operation-wait"
    PUBLICATION_PENDING = "publication-pending"
    RETRY_BACKOFF = "retry-backoff"
    REPAIR_BLOCKED = "repair-blocked"
    NO_OPERATION_READY = "no-operation-ready"
    RESEARCH_ENVIRONMENT = "research-environment"
    SESSION_CAPACITY = "session-capacity"
    CONCURRENCY_KEY = "concurrency-key"
    SOURCE_RERUN = "source-rerun"


#: Waits the dispatcher clears by polling. Any other reason means the run needs someone else to act.
TRANSIENT_WAIT_REASONS = frozenset({
    WaitReason.OPERATOR_HOLD,
    WaitReason.OPERATION_WAIT,
    WaitReason.RETRY_BACKOFF,
    WaitReason.REPAIR_BLOCKED,
    WaitReason.SOURCE_RERUN,
})

_WORK_ORDER_EXCLUDE = {**{field: True for field in LIFECYCLE_FIELDS}, "retry": True}


class StageFailed(RuntimeError):
    """A mechanical stage failed its postcondition and cannot be advanced."""

    def __init__(self, handler_id, detail):
        super().__init__(f"{handler_id}: {detail}")
        self.handler_id = handler_id
        self.detail = detail


class RunNotDriven(RuntimeError):
    """The run reached this phase through another orchestration contract."""


@dataclasses.dataclass(frozen=True)
class DecisionTraceNeed:
    key: str
    target: str
    item: str


class DispatchRefusal(BaseModel):
    """What the engine answers instead of a decision when it cannot advance the run."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    refusal: str
    #: Why a person is asked to look, as the refusal's own type says it.
    classification: OperatorClassification = OperatorClassification.ENGINE_DEFECT


class Decision(BaseModel):
    """The single action the caller must take after one engine invocation."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    kind: DecisionKind
    run_id: str
    phase: str = ""
    session_attempt: int = 0
    gate: str = ""
    reasons: tuple[str, ...] = ()
    wait_reason: WaitReason | None = None
    job_id: str = ""
    claim_token: str = ""
    attempt: int = 0
    session_read_boundary: tuple[str, ...] = ()
    work_order: WorkflowJob | None = None
    agent_contract: str = ""
    agent_profile: str = ""
    agent_input: str = ""
    result_schema: dict[str, Any] | None = None
    job_ids: tuple[str, ...] = ()
    stage: str = ""
    #: The run's status outcome on a `DONE` decision; blank on every other kind.
    outcome: RunOutcome | Literal[""] = ""
    complete: bool = False
    call_again: bool = False
    performed: tuple[dict[str, Any], ...] = ()

    @field_validator("kind", mode="before")
    @classmethod
    def _known_kind(cls, value):
        if value not in DECISION_KINDS:
            raise ValueError(f"decision kind must be one of {DECISION_KINDS}, not {value!r}")
        return value

    @field_serializer("work_order")
    def _serialize_work_order(self, work_order: WorkflowJob | None):
        if work_order is None:
            return None
        return work_order_payload(work_order)

    def wire_dump(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


def work_order_payload(work_order: WorkflowJob) -> dict[str, Any]:
    """Serialize the complete declarative job contract without workflow bookkeeping."""
    return work_order.model_dump(
        by_alias=True,
        exclude=_WORK_ORDER_EXCLUDE,
        exclude_unset=False,
    )


def unbuildable_job_decision(run_id, job_id, phase, detail):
    """Return the retry-loop decision after a malformed handout is settled."""
    return Decision(
        kind=DecisionKind.WAIT_WORK,
        run_id=run_id,
        phase=phase,
        job_id=job_id,
        reasons=(f"job {job_id} failed to build its input and was settled: {detail}",),
        call_again=True,
    )
