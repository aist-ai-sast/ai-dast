"""Target-onboarding requests and the declarative presentation contract served by DAST."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_validator, model_validator

from dastlib.domain.plan_models import PlanSection
from dastlib.preparation.models import PreparationReceipt, PreparationRequest


class TargetKind(StrEnum):
    SOURCE = "source-driven"
    BLACKBOX = "blackbox"


class OnboardingState(StrEnum):
    QUEUED = "queued"
    RESEARCHING = "researching"
    WAITING = "waiting-input"
    PROPOSED = "proposed"
    PUBLISHING = "publishing"
    PUBLISHED = "published"
    CANCELLED = "cancelled"
    FAILED = "failed"
    DELETING = "deleting"
    DELETED = "deleted"


class MessageRole(StrEnum):
    OPERATOR = "operator"
    DAST = "dast"


class OnboardingInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_kind: TargetKind = Field(default=TargetKind.BLACKBOX, title="Target type")
    target_url: str = Field(
        default="", title="Target address (if hosted)",
        description="Leave empty for a desktop client, mobile package or another artifact. "
                    "Describe the application and available materials below; DAST can ask for missing inputs.",
    )
    prompt: str = Field(default="", title="Additional context (optional)",
                        description="Expected roles, build instructions or constraints. The target address is enough "
                                    "to start; DAST asks for missing context in the conversation.")
    auto_register: bool = Field(
        default=True, title="Register accounts using temporary email and save credentials",
        description="DAST verifies login and roles with real accounts. Fixture preparation is planned here "
                    "and performed by the later scan.",
    )
    create_binding: bool = Field(
        default=True, title="Create a project binding after approval",
        description="Include the repository selection and launch parameters in the proposal for this project.",
    )
    resource_refs: list[str] = Field(default_factory=list, title="Attached resources")
    credential_refs: list[str] = Field(default_factory=list, title="Saved credential references")


class MessageInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str = Field(min_length=1, title="Continue this conversation")
    resource_refs: list[str] = Field(default_factory=list, title="Attached resource references")


class OnboardingMutation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1)
    expected_revision: int = Field(ge=1)


class MessageOnboardingCommand(OnboardingMutation):
    values: MessageInput


class ConfigureOnboardingCommand(OnboardingMutation):
    expected_revision: int | None = Field(default=None, ge=1)
    expected_input_revision: int | None = Field(default=None, ge=1)
    values: OnboardingInput

    @model_validator(mode="after")
    def _one_revision(self):
        if (self.expected_revision is None) == (self.expected_input_revision is None):
            raise ValueError("supply exactly one expected task or input revision")
        return self


class ApproveOnboardingCommand(OnboardingMutation):
    proposal_digest: str = Field(min_length=1)


class ProgressStep(BaseModel):
    """One thing the session said it is doing, and the commands it ran before saying the next one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    at: float
    text: str
    actions: int = 0
    latest_action: str = ""


class ResearchProgress(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Read from older records only; a turn records steps.
    text: str = ""
    steps: tuple[ProgressStep, ...] = ()
    completed_at: float | None = None


class OnboardingMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    role: MessageRole
    body: str
    created_at: float
    resource_refs: tuple[str, ...] = ()
    progress: ResearchProgress | None = None
    #: The task's `input_revision` this operator input produced. 0 for the initial request, for input that
    #: asks nothing of research, and in older records.
    input_revision: int = Field(default=0, exclude_if=lambda revision: not revision)
    #: It changes files or settings a turn is started with, so only a new turn can take it up.
    changes_inputs: bool = Field(default=False, exclude_if=lambda changes: not changes)
    #: The operator stopped the work this message reports on.
    stopped: bool = Field(default=False, exclude_if=lambda stopped: not stopped)


class ProposedBinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    capability_revision: str
    schema_digest: str
    source_repo_key: str = ""
    parameter_snapshot: dict[str, Any] = Field(default_factory=dict)


class ProposedTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    revision: str
    replaces_revision: str | None = None
    binding: ProposedBinding | None = None
    #: Files of the replaced revision whose text holds a credential value; None where nobody judged them.
    withheld_files: tuple[str, ...] | None = Field(default=None, exclude_if=lambda files: files is None)


class PublishedBinding(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    revision: str
    request_id: str
    proposal_digest: str
    binding: ProposedBinding


class ProposalCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    #: The asset the check is declared on, `""` for a check that names no host. Left out when empty, so a
    #: target-level check's stored proposal and the digest approved over it carry no asset field.
    asset: str = Field(default="", exclude_if=lambda asset: not asset)
    #: The plan section the check is proposed for. Members as a `Literal`, so the published proposal
    #: schema states the values inline.
    category: Literal[PlanSection.FLOOR, PlanSection.EXPLORE]
    configuration: dict[str, Any]
    #: What is tried and what is at stake, for the operator; absent from older records.
    purpose: str = Field(default="", exclude_if=lambda purpose: not purpose)

    @model_validator(mode="before")
    @classmethod
    def _canonical_check(cls, value):
        """Read serialized display columns without retaining a second copy of check facts."""
        if not isinstance(value, dict):
            return value
        payload = dict(value)
        configuration = dict(payload.get("configuration") or {})
        for field in ("id", "skill", "scope"):
            if field in payload:
                column = payload.pop(field)
                if field in configuration and configuration[field] != column:
                    raise ValueError(f"check {field} disagrees with its configuration")
                if field not in configuration and column != "":
                    configuration[field] = column
            if field in configuration and not isinstance(configuration[field], str):
                raise ValueError(f"check {field} must be text")
        if "skill" not in configuration:
            raise ValueError("check configuration must name its skill")
        payload["configuration"] = configuration
        return payload

    @computed_field
    @property
    def id(self) -> str:
        return self.configuration.get("id", "")

    @computed_field
    @property
    def skill(self) -> str:
        return self.configuration["skill"]

    @computed_field
    @property
    def scope(self) -> str:
        return self.configuration.get("scope", "")


class ProposalComponent(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    asset: str
    purpose: str


class ProposalDescription(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    description: str
    scenario: str
    component_type: str
    #: The target and its components explained to the operator; absent from older records.
    summary: str = Field(default="", exclude_if=lambda summary: not summary)
    components: tuple[ProposalComponent, ...] = Field(default=(), exclude_if=lambda components: not components)


class LimitationImportance(StrEnum):
    #: The operator should weigh it before approving.
    DECISION = "decision"
    #: Worth knowing, and does not change the decision.
    NOTE = "note"


class ProposalLimitation(BaseModel):
    """One gap in what the target will cover, as research explains it to the operator."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str
    detail: str
    importance: LimitationImportance = Field(
        description="`decision` when the operator should weigh it before approving, otherwise `note`")


class ProposalOutline(BaseModel):
    """What a proposal tells the operator about its targets, complete or still being written."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Older records hold text alone.
    limitations: tuple[ProposalLimitation | str, ...] = ()
    descriptions: tuple[ProposalDescription, ...] = ()
    checks: tuple[ProposalCheck, ...] = ()


class OnboardingProposal(ProposalOutline):
    """The exact revisions the operator approves, with what is told about them."""

    summary: str
    targets: tuple[ProposedTarget, ...] = Field(min_length=1)
    #: Accepted so older records still load. Working notes, not written for the operator, so nothing shows it.
    review: dict[str, Any] = Field(default_factory=dict)


class StoppedSession(BaseModel):
    """A session the operator stopped, named by the turn that opened it; the next turn continues it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    job_id: str
    attempt: int
    #: The newest operator input it had read.
    input_revision: int


class OnboardingTask(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    owner: str
    revision: int = 1
    input_revision: int = 1
    state: OnboardingState = OnboardingState.QUEUED
    request: OnboardingInput
    messages: list[OnboardingMessage] = Field(default_factory=list)
    proposal: OnboardingProposal | None = None
    #: The proposal research is writing now; the finished one takes its place.
    outline: ProposalOutline | None = Field(default=None, exclude_if=lambda outline: outline is None)
    proposal_digest: str = ""
    approved_digest: str = ""
    approval_request_id: str = ""
    published_targets: list[ProposedTarget] = Field(default_factory=list)
    #: Put in the catalog by a publication that has not completed: not saved or not granted yet.
    activated_targets: list[ProposedTarget] = Field(default_factory=list, exclude_if=lambda items: not items)
    published_bindings: list[PublishedBinding] = Field(default_factory=list)
    publication_error: str = ""
    #: This proposal itself was refused, so publishing it again cannot succeed; only a new one can.
    proposal_refused: bool = Field(default=False, exclude_if=lambda refused: not refused)
    storage_receipt: str = ""
    lease_token: str = ""
    lease_until: float = 0
    #: The newest operator input the current or last research turn has read.
    claimed_input_revision: int = 0
    #: The operator stopped the work: what is under way ends, and nothing starts until they write.
    stopped: bool = Field(default=False, exclude_if=lambda stopped: not stopped)
    stopped_session: StoppedSession | None = Field(default=None, exclude_if=lambda session: session is None)
    #: Read from older records only; research keeps its notes in a file beside the drafts.
    research_notes: str = ""
    research_error: str = ""
    research_turns: int = 0
    preparation: list[PreparationReceipt] = Field(default_factory=list)
    pending_preparation: PreparationRequest | None = None
    updated_at: float

    @model_validator(mode="before")
    @classmethod
    def _drop_retired_fields(cls, value):
        """Older records hold fields nothing reads any more."""
        if isinstance(value, dict):
            value = {key: item for key, item in value.items() if key not in {"access", "preparation_input_revision"}}
        return value

    @property
    def input_unread(self) -> bool:
        """Whether the operator sent something research has not read; its answer then cannot settle the task."""
        return self.input_revision != self.claimed_input_revision

    @property
    def accepts_input(self) -> bool:
        """Whether the operator can still write to this task or change what it works from."""
        return self.state not in {OnboardingState.CANCELLED, OnboardingState.PUBLISHING,
                                  OnboardingState.DELETING, OnboardingState.DELETED}

    @property
    def stoppable(self) -> bool:
        """Whether there is work to stop: a turn under way, or what a task between two turns goes on with."""
        return not self.stopped and (self.state == OnboardingState.RESEARCHING or self.state == OnboardingState.QUEUED
                                     and (not self.input_unread or self.pending_preparation is not None))

    @property
    def unread_messages(self) -> list[OnboardingMessage]:
        return [message for message in self.messages if message.input_revision > self.claimed_input_revision]

    @property
    def read_messages(self) -> list[OnboardingMessage]:
        return [message for message in self.messages if message.input_revision <= self.claimed_input_revision]

    @property
    def shown_outline(self) -> ProposalOutline | None:
        """The draft, while the operator has no finished proposal to read."""
        return self.outline if self.proposal is None else None

    @property
    def publication_failed(self) -> bool:
        """Whether the task stopped in publication, rather than in research."""
        return self.state == OnboardingState.FAILED and bool(self.publication_error) and self.proposal is not None

    @property
    def publication_retryable(self) -> bool:
        """Whether publishing the approved proposal once more could succeed after its publication was refused."""
        return (self.publication_failed and self.approved_digest == self.proposal_digest
                and not self.proposal_refused)

    @property
    def proposal_reworked(self) -> bool:
        """Whether research is replacing the proposal after newer operator input."""
        return self.proposal is not None and not self.publication_failed and self.state in {
            OnboardingState.QUEUED, OnboardingState.RESEARCHING, OnboardingState.WAITING, OnboardingState.FAILED,
        }

    def placed_revisions(self, target: str) -> tuple[str, ...]:
        """The revisions of `target` this task put in the catalog itself."""
        return tuple(item.revision for item in (*self.published_targets, *self.activated_targets)
                     if item.target == target)

    def replaces_other(self, target: str, current: str | None) -> bool:
        """Whether publishing over `current` replaces what this task did not put there, which needs access to it."""
        return current is not None and current not in self.placed_revisions(target)


class OnboardingClaim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    owner: str
    token: str


class BlockKind(StrEnum):
    """The renderers a document may ask its consumer for."""

    CHECKS = "checks"
    CONVERSATION = "conversation"
    FACTS = "facts"
    FILES = "files"
    NOTICE = "notice"
    POINTS = "points"
    STAGES = "stages"
    TABLE = "table"
    TEXT = "text"


class DocumentTab(StrEnum):
    OVERVIEW = "Overview"
    CHECKS = "Checks"
    FILES = "Files"
    LIMITATIONS = "Limitations"
    BINDING = "Project binding"
    MATERIALS = "Materials"


class NoticeLevel(StrEnum):
    """How much a notice asks of the operator."""

    ERROR = "error"
    INFO = "info"


class Notice(BaseModel):
    """The content of a notice block: what happened, what is kept, and the operator's next step."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    level: NoticeLevel
    reason: str
    done: str = ""
    next: str = ""


class DocumentColumn(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    label: str


class DocumentBlock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    kind: BlockKind
    title: str
    data_key: str
    #: Blocks naming the same tab are shown together under it; one without a tab is always in view.
    tab: str = ""
    #: How many entries the block holds, for its tab's heading.
    count: int | None = None
    required: bool = False
    #: In reading order: a list, because neither JSON nor its readers keep the order of an object's keys.
    columns: tuple[DocumentColumn, ...] = ()

    @field_validator("columns", mode="before")
    @classmethod
    def _named_columns(cls, value):
        """The engine writes columns as `{key: label}`."""
        return [{"key": key, "label": label} for key, label in value.items()] if isinstance(value, dict) else value


class DocumentFileInput(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    label: str
    file_name_field: str


class DocumentAction(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    label: str
    method: Literal["POST", "PATCH", "DELETE"] = "POST"
    href: str
    input_key: Literal["values", ""] = "values"
    transport: Literal["json", "file", "multipart"] = "json"
    file_input: DocumentFileInput | None = None
    form_schema: dict[str, Any] = Field(default_factory=dict)
    ui_schema: dict[str, Any] = Field(default_factory=dict)
    confirmation: str = ""
    context: dict[str, str | int] = Field(default_factory=dict)
    after_block: str = ""
    collapsed: bool = False
    #: Kept in view while the operator reads the document.
    prominent: bool = False
    file_name_field: str = ""


class OnboardingDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_version: Literal[1] = 1
    descriptor_digest: str = ""
    title: str
    #: What the task is doing or needs from the operator, in words.
    status: str = ""
    description: str = ""
    poll_after_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    required_renderers: tuple[str, ...] = ()
    blocks: tuple[DocumentBlock, ...] = ()
    actions: tuple[DocumentAction, ...] = ()
    data: dict[str, Any] = Field(default_factory=dict)


class OnboardingTaskView(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    revision: int
    state: OnboardingState
    document: OnboardingDocument
    published_bindings: tuple[PublishedBinding, ...] = ()
