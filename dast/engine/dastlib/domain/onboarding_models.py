"""Target-onboarding requests and the declarative presentation contract served by DAST."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib.domain.file_models import RelativePath
from dastlib.domain.plan_models import PlanSection
from dastlib.domain.source_models import SourceOrigin
from dastlib.preparation.models import PreparationReceipt, PreparationRequest


class TaskAccess(BaseModel):
    """Host-operator grants. Mentioning a reference in a prompt cannot mint one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    credential_refs: tuple[str, ...] = ()
    aws_profiles: tuple[str, ...] = ()
    source_repositories: dict[RelativePath, RelativePath] = Field(
        default_factory=dict, description="Logical repository names mapped to existing source-target paths; "
        "granted by the host operator, using the same mapping as a target's repos declaration",
    )
    source_origins: dict[RelativePath, SourceOrigin] = Field(
        default_factory=dict,
        description="Optional acquisition origins for granted source repositories that are absent; "
        "existing checkouts and their working trees are never replaced during onboarding",
    )

    @model_validator(mode="after")
    def _origins_are_granted(self):
        if self.source_origins.keys() - self.source_repositories.keys():
            raise ValueError("source_origins must name repositories granted in source_repositories")
        return self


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


class OnboardingMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    role: MessageRole
    body: str
    created_at: float
    resource_refs: tuple[str, ...] = ()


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
    #: The plan section the check is proposed for. Members as a `Literal`, so the published proposal
    #: schema states the values inline.
    category: Literal[PlanSection.FLOOR, PlanSection.EXPLORE]
    id: str = ""
    skill: str
    scope: str = ""
    configuration: dict[str, Any] = Field(default_factory=dict)


class ProposalDescription(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target: str
    description: str
    scenario: str
    component_type: str


class OnboardingProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    summary: str
    targets: tuple[ProposedTarget, ...] = Field(min_length=1)
    review: dict[str, Any]
    limitations: tuple[str, ...] = ()
    descriptions: tuple[ProposalDescription, ...] = ()
    checks: tuple[ProposalCheck, ...] = ()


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
    proposal_digest: str = ""
    approved_digest: str = ""
    approval_request_id: str = ""
    published_targets: list[ProposedTarget] = Field(default_factory=list)
    published_bindings: list[PublishedBinding] = Field(default_factory=list)
    publication_error: str = ""
    storage_receipt: str = ""
    lease_token: str = ""
    lease_until: float = 0
    claimed_input_revision: int = 0
    research_notes: str = ""
    research_error: str = ""
    research_turns: int = 0
    access: TaskAccess = Field(default_factory=TaskAccess)
    preparation: list[PreparationReceipt] = Field(default_factory=list)
    pending_preparation: PreparationRequest | None = None
    preparation_input_revision: int = 0
    updated_at: float


class OnboardingClaim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str
    owner: str
    token: str
    input_revision: int


class DocumentBlock(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    kind: str
    title: str
    data_key: str
    required: bool = False
    columns: dict[str, str] = Field(default_factory=dict)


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
    file_name_field: str = ""


class OnboardingDocument(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    contract_version: Literal[1] = 1
    descriptor_digest: str = ""
    title: str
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
