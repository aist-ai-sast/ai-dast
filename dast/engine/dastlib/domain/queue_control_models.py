"""The operator's queue: the commands it takes, the rows it shows and the receipts it keeps."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.domain_base import ArtifactModel, Count, Identifier, Text, TraitsEnum
from dastlib.domain.queue_card_fields import CardPlace, FieldKind, on_card
from dastlib.domain.queue_descriptor_models import Affordance
from dastlib.domain.queue_presentation_models import QueuePresentation, QueueRowPresentation, QueueTokenSplit
from dastlib.integration_contract import DastRunState


@dataclass(frozen=True)
class ActionTraits:
    """What the engine asks about a queue command, answered where the command is declared."""

    #: Whether it acts on one queue item; any other acts on the run as a whole.
    names_item: bool
    #: Whether it settles a queue item without covering it. `store_control` maps each such command to a job status.
    leaves_uncovered: bool = False
    #: Whether a run that has ended still accepts it.
    after_end: bool = False


class QueueAction(TraitsEnum):
    """What one operator command does to a run's queue."""

    traits: ActionTraits

    PAUSE = "pause", ActionTraits(names_item=False)
    #: Releasing a pause neither restarts an ended run nor authorises work, and a hold left standing would stop
    #: whoever reads the ledger next.
    RESUME = "resume", ActionTraits(names_item=True, after_end=True)
    EDIT = "edit", ActionTraits(names_item=True)
    CANCEL = "cancel", ActionTraits(names_item=True, leaves_uncovered=True)
    DELAY = "delay", ActionTraits(names_item=True, leaves_uncovered=True)
    RERUN = "rerun", ActionTraits(names_item=True)
    ANNOTATE = "annotate", ActionTraits(names_item=False)


class QueueReceiptStatus(StrEnum):
    """How far a command got.

    `APPLIED` took effect at once. `ADMITTED` turned a retained proposal into executable work.
    `STOP_REQUESTED` and `HANDOFF_PENDING` are accepted but not yet settled: running work must confirm
    it stopped, and delayed work must be taken up by a later compatible run.
    """

    APPLIED = "applied"
    ADMITTED = "admitted"
    STOP_REQUESTED = "stop-requested"
    HANDOFF_PENDING = "handoff-pending"


class QueueRead(StrEnum):
    """What an operator may ask the queue for. Reads, beside `QueueAction`'s mutations."""

    LIST = "list"
    SHOW = "show"
    DESCRIPTOR = "descriptor"


class QueueRowKind(StrEnum):
    """What one queue row is. A row's `type`, and the descriptor's `kind` vocabulary.

    `PLANNED` is work the run owes but has not declared; acting on it declares it first.
    """

    JOB = "job"
    PLANNED = "planned"
    HOLD = "hold"
    PROPOSAL = "proposal"


class QueueRowStatus(StrEnum):
    """The statuses a row that is not a job carries, beside `JobStatus` for one that is.

    A queue row's `status` is one vocabulary over heterogeneous rows, so these are declared here
    rather than written as literals in the projection, and the descriptor is generated from both.
    """

    HOLD_ACTIVE = "active"
    HOLD_RELEASED = "released"
    PROPOSAL_RETAINED = "admission-rejected"
    #: A proposed check the run can perform, waiting for the queue review and then for room.
    QUESTION_WAITING = "question-waiting"


def mutations_frozen(lifecycle) -> bool:
    """Whether this run's lifecycle refuses queue mutations.

    The one owner of that question: the command path's guard and the projection that decides which
    affordances a row offers both ask it here, so a row cannot advertise what the guard refuses.
    """
    return DastRunState(lifecycle).terminal


def lifecycle_allows(affordance, *, frozen) -> bool:
    """Whether the command path accepts what this affordance name sends at this lifecycle."""
    return not frozen or affordance in [action for action in QueueAction if action.traits.after_end]


class QueueState(StrEnum):
    """Whether the queue is issuing work."""

    ACTIVE = "active"
    PAUSING = "pausing"
    PAUSED = "paused"


class QueueEdit(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    objective: str | None = Field(default=None, min_length=1, max_length=16000)
    skill: str | None = Field(default=None, min_length=1, max_length=128)
    asset: str | None = Field(default=None, min_length=1)
    repository: str | None = Field(default=None, min_length=1, max_length=256)
    scope: list[str] | None = Field(default=None, min_length=1, max_length=100)
    inputs: list[str] | None = Field(default=None, min_length=1, max_length=100)
    #: Context for whoever runs the work, carrying no authority of its own. Which rows accept it,
    #: and which accept anything else, is `domain.queue_edit_fields.editable_fields`'s.
    operator_note: str | None = Field(default=None, min_length=1, max_length=4000)


class QueueMutation(BaseModel):
    """Mutation body shared by CLI commands and address-bound HTTP requests."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    request_id: str = Field(min_length=1, max_length=128)
    expected_revision: int = Field(ge=0)
    reason: str = Field(min_length=1, max_length=4000)
    comment: str = Field(default="", max_length=16000)
    changes: QueueEdit | None = None


class QueueCommand(QueueMutation):
    #: The wire carries this as a string, and the enum is what the engine reasons with. Strict
    #: elsewhere on this model stops a number or a boolean arriving where text is meant.
    action: QueueAction = Field(strict=False)
    item_id: str = Field(default="", max_length=128)

    @model_validator(mode="after")
    def addressed(self):
        if not self.reason.strip() or not self.request_id.strip():
            raise ValueError("reason and request_id must be nonblank")
        if self.action.traits.names_item != bool(self.item_id):
            raise ValueError(f"only {'/'.join(row for row in QueueAction if row.traits.names_item)} require item_id")
        if (self.action is QueueAction.EDIT) != (self.changes is not None):
            raise ValueError("edit requires changes; other commands do not accept changes")
        if self.action is QueueAction.EDIT and not self.changes.model_dump(exclude_none=True):
            raise ValueError("edit requires at least one change")
        if (self.action is QueueAction.ANNOTATE) != bool(self.comment.strip()):
            raise ValueError("annotate requires a comment; other commands do not accept comments")
        return self


class HoldKind(StrEnum):
    """Why a run is holding, and therefore what the hold stops.

    Either stops the whole queue, and only a person releases it.
    """

    OPERATOR = "operator"
    #: Placed by the engine where the target's `checks.on_target_unavailable` asks for a pause.
    TARGET_UNAVAILABLE = "target-unavailable"
    #: Placed by the engine where a dependency's `on_unavailable` asks for a pause.
    DEPENDENCY_UNAVAILABLE = "dependency-unavailable"


class QueueHold(ArtifactModel):
    model_config = ConfigDict(frozen=False)

    hold_id: Identifier[Text]
    reason: on_card(Text, CardPlace.PAUSE, "Reason")
    actor: on_card(Text, CardPlace.PAUSE, "Paused by")
    created_at: on_card(Text, CardPlace.PAUSE, "Paused at")
    released_at: on_card(Text, CardPlace.PAUSE, "Released at") = ""
    released_by: on_card(Text, CardPlace.PAUSE, "Released by") = ""
    kind: HoldKind = HoldKind.OPERATOR


class RunAnnotation(ArtifactModel):
    annotation_id: Identifier[Text]
    actor: Text
    comment: Text
    created_at: Text
    revision: Count


class QueueReceiptView(ArtifactModel):
    request_id: Identifier[Text]
    actor: Text
    action: Identifier[Text]
    item_id: Identifier[Text] = ""
    reason: Text
    created_at: Text
    before_revision: Count
    revision: Count
    status: Identifier[Text]
    #: The operator note this command added, so the history shows the context as well as the reason.
    note: Text = ""


class QueueReceipt(QueueReceiptView):
    fingerprint: Identifier[Text]


class QueueQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    read_id: str = Field(default="", max_length=128)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=500)
    status: str = Field(default="", max_length=64)
    #: Whether work the run owes but has not declared is listed. It governs `items` and `counts`
    #: together, because a page whose counts describe a different set than its rows is unreadable.
    include_planned: bool = True


class QueueCounts(BaseModel):
    """What the whole filtered queue holds, which a page bounded at 500 rows cannot be counted for.

    `planned` is not disjoint from `by_status`: a planned row carries a status and is counted in
    both. `total` is every selected row.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    by_status: dict[str, int]
    planned: int
    total: int


class HandoffState(StrEnum):
    """How far one deferred check has got toward being taken up by a later run."""

    OFFERED = "offered"
    RESERVED = "reserved"
    ACCEPTED = "accepted"
    BLOCKED = "blocked"


class QueueHandoff(BaseModel):
    """One check this run deferred, and where the offer stands.

    Published beside the queue because a row that left this run is no longer in it, and an operator
    asking what became of it has nowhere else on this page to look.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    handoff_id: str
    reserved_run: str = ""
    accepted_job: str = ""
    blocked_reason: str = ""
    state: HandoffState


class SubjectRole(StrEnum):
    """What one verdict is to the work that names it."""

    #: A result slot this work owes and has not answered yet.
    ASSIGNED = "assigned"
    #: A verdict this work recorded.
    OUTCOME = "outcome"
    #: The verdict this work was raised from, which it validates, re-tests or writes up.
    SOURCE = "source"


class WorkSubject(BaseModel):
    """One verdict a queue row is about, and what the run has concluded on it.

    A row names its verdict as an id, which says nothing to a reader. This is the same fact in the
    terms an operator steers by: which check, on which asset, what it answered, and the one line
    the recorder wrote about why. Nothing here is stored — it is the run's own verdict and decision
    read at projection time, so it cannot drift from them.

    A subject that holds a verdict carries every field; one with the `assigned` role carries the
    slot's id and its asset, and nothing else, because there is nothing yet to report.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    role: SubjectRole
    #: The engine-assigned verdict identity, or empty for a slot that holds no verdict yet.
    verdict_id: str = ""
    #: The check's human-readable name for a recorded verdict; the registered slot's id for one
    #: this work still owes.
    item: str
    target: str = ""
    #: What the verdict claims, or empty where no verdict has been recorded. The recorded status is
    #: tolerant text, so a value outside the vocabulary a consumer renders from is published as none.
    status: VerdictStatus | Literal[""] = ""
    #: The decision trace's one-line summary, truncated; its `conclusion` where no summary was
    #: written. The reasoning, the evidence and the report are not here: this page is for steering,
    #: and they are published where they belong.
    conclusion: str = ""
    #: What an `inconclusive` verdict lacked, as its author stated it; empty on any other.
    blocking_precondition: list[str] = []


class QueueSession(BaseModel):
    """One registered model session of a job: its process, its cumulative spend, and how the attempt it
    served ended. Built from the session registry's row, so transcripts, terminal events and result
    payloads are absent by construction."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    session_id: str = ""
    agent_id: str = ""
    attempt: int = 0
    session_attempt: int = 0
    process_id: int = 0
    process_state: str = ""
    registered_at: str = ""
    updated_at: str = ""
    #: What the run's token collector measured for this session identity; None until a sample measured it.
    usage: dict[str, int] | None = None
    cost_usd: float = 0.0
    agent_type: str = ""
    #: How the attempt this row's session served ended (`AttemptOutcome`, from the job ledger), rendered from
    #: the descriptor's `vocabulary.attempt_outcome`. A session continued by a later claim serves that later
    #: attempt, so it can be newer than `attempt`. None where the ledger does not record how it ended.
    outcome: str | None = None


class QueueRow(BaseModel):
    """One row of the queue, whatever kind it is.

    The fields every row carries are declared here because three builders write them and a filter
    in another module reads them; what one kind of row carries beyond them is its owner's, which is
    why extras are kept rather than forbidden.
    """

    model_config = ConfigDict(extra="allow", frozen=True)

    history: list[QueueReceiptView] = []
    history_total: int = 0
    presentation: QueueRowPresentation = QueueRowPresentation()
    phase: str = ""
    item_id: str
    type: QueueRowKind
    #: `JobStatus` for a job, `QueueRowStatus` for a hold or a retained lead — one vocabulary over
    #: heterogeneous rows, which is why it is not one enum here.
    status: str
    revision: int
    #: The bare names, kept for one contract version. `actions` is what to read.
    #: Required rather than defaulted, both of them: the capability filter at the tenant boundary
    #: reads these two keys and nothing else, so a builder that renamed one must fail here rather
    #: than hand that filter an empty list to scrub.
    allowed_actions: list[str]
    actions: list[Affordance]
    #: Which kind of agent work this is, rendered from the descriptor's `contract` vocabulary.
    #: Declared because a consumer is told to render it; blank for a row that is not agent work —
    #: a mechanical job, a pause, a retained lead.
    agent_contract: str = ""
    #: The verdicts this row is about: what it owes, what it answered, and what it was raised from.
    #: Empty for a row whose work names no verdict — recon, setup, a pause, a retained lead.
    work_subjects: list[WorkSubject] = []
    #: A job's most recently registered session rows, one per session and child agent; `session_count`
    #: counts them all and `cost_usd` and `tokens` add them all up. Empty for a row that is not a job.
    sessions: on_card(list[QueueSession], CardPlace.ATTEMPTS, "Attempts", kind=FieldKind.SESSIONS) = []
    session_count: on_card(int, CardPlace.ATTEMPTS, "Sessions") = 0
    cost_usd: float = 0.0
    tokens: on_card(QueueTokenSplit, CardPlace.ATTEMPTS, "Tokens", kind=FieldKind.TOKENS) = QueueTokenSplit()
    #: The jobs of this queue that name this one as their parent.
    dependent_jobs: on_card(list[str], CardPlace.ASSIGNMENT, "Dependent jobs") = []


class QueueContinuation(BaseModel):
    """An opaque provider-issued continuation, forwarded by a consumer without interpreting its parameters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    href: str
    parameters: dict[str, str | int | bool]


class QueuePage(BaseModel):
    """Public projection; heterogeneous item details belong to their workflow owners."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    revision: int
    state: QueueState = Field(
        description="Whether the queue is issuing work. This is the QUEUE's state, not the run's — "
        "a finished run with no operator hold reports `active`. `run_state` is the run's own answer.",
    )
    run_state: DastRunState = Field(
        description="The run's own lifecycle, read from the state the mutation guard reads. The "
        "descriptor's `vocabulary.run_state` carries the wording for each value.",
    )
    mutations_frozen: bool = Field(
        description="What the command path answers: a frozen run takes no queue mutation except "
        "releasing a pause, and its rows advertise nothing else. Reads stay open.",
    )
    presentation: QueuePresentation | None = None
    items: list[QueueRow]
    total: int
    next_offset: int | None
    next_page: QueueContinuation | None = None
    context_revision: int
    history: list[QueueReceiptView]
    uncovered: int
    handoffs: list[QueueHandoff] = []
    #: The whole queue under this read's filter, not this page.
    counts: QueueCounts | None = None
    #: The queue descriptor this page was projected under. A consumer caches the descriptor and
    #: re-fetches it only when this value changes.
    descriptor_digest: str = ""
