"""One bounded experiment requested by a job, with a host-owned completion receipt."""

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_serializer, model_validator

from dastlib.domain.domain_base import ArtifactModel, Identifier
from dastlib.domain.execution_state import OperationState as OperationState
from dastlib.preparation.models import PreparationReceipt, PreparationRequest


class OperationPolicy(BaseModel):
    """How long one registered experiment may hold the one shared research environment.

    A waiting job keeps that reservation, so an unbounded deadline would let one agent stop every
    other check in the run for as long as it chose. The ceiling is the operator's, not the agent's.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    maximum_seconds: int = Field(default=1800, ge=60)


#: States in which the host still owns a live process for this operation.
LIVE_OPERATION_STATES = (OperationState.ISSUED, OperationState.RUNNING)


class _BoundedWait(ArtifactModel):
    """What every wait a job declares carries: until when, and what it waits for."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    deadline: AwareDatetime
    description: str = Field(min_length=1, max_length=2000)

    @field_serializer("deadline")
    def _deadline_text(self, value):
        return value.isoformat()


class OperationRequest(_BoundedWait):
    """A command the host runs for the job while the job's session has ended."""

    argv: list[str] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def _valid_argv(self):
        if any(not value or "\x00" in value or len(value) > 32768 for value in self.argv):
            raise ValueError("operation argv must contain nonempty, bounded, NUL-free arguments")
        return self


DelegatedOperationRequest = OperationRequest | PreparationRequest


class SessionWait(_BoundedWait):
    """A wait on background work the session itself already runs; the host owns only its deadline.

    It carries no argv, which is what tells it from an `OperationRequest`: nothing is handed over. The
    session stays alive, its client wakes it when that work ends, and it then answers in the same session.
    Only a job session the runner spawned is kept this way, so nothing applies it as a result.
    """


class OperationExecution(BaseModel):
    """A host executor's observation, before the workflow records its evidence and resumes the job."""

    exit_code: int | None
    output: str = ""
    detail: str = ""
    uncertain: bool = False
    preparation: PreparationReceipt | None = None
    #: The host started the command, whatever came of it.
    executed: bool


class OwnedOperation(ArtifactModel):
    model_config = ConfigDict(extra="forbid", frozen=False)

    operation_id: Identifier[str]
    attempt: int
    request: DelegatedOperationRequest
    state: OperationState = OperationState.QUEUED
    requested_at: str
    started_at: str = ""
    finished_at: str = ""
    exit_code: int | None = None
    evidence_seq: int = 0
    detail: str = ""
    preparation: PreparationReceipt | None = None
