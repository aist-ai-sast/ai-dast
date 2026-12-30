"""Closed transport models for one prepared agent-job invocation and its result."""

from __future__ import annotations

import copy
import re
from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, ValidationError, model_validator

from dastlib.domain import (
    analysis_models,
    artifact_models,
    check_result_models,
    finding_models,
    host_scope as host_scope_mod,
    queue_review_models,
    runbook_artifact_models,
    verify_artifact_models,
    workflow_models,
)
from dastlib.domain.authorship import stated_by
from dastlib.domain.domain_base import Bullets
from dastlib.domain.operation_models import DelegatedOperationRequest, OperationPolicy, OwnedOperation, SessionWait
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import AgentOutcome  # declared beside the job results that record it
from dastlib.preparation.models import ExecutionProfile


class _ClosedModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AgentExecutionIdentity(_ClosedModel):
    run_id: str
    job_id: str
    attempt: int = Field(ge=1)
    agent_contract: str
    agent_profile: str
    input_digest: str = ""


class AgentValidationRequirement(_ClosedModel):
    id: str
    objective: str
    required: bool = True


#: Outcomes that settle an attempt. A contract that cannot delegate an experiment offers only these.
SETTLING_OUTCOMES = (AgentOutcome.COMPLETED, AgentOutcome.FAILED)


class AgentResultSlot(_ClosedModel):
    """One result this job owes: its registered id, its asset, and the revision it replaces.

    `expected_revision` is 0 for a slot this run has not published yet, and the publication is
    refused when the stored revision has moved since the packet was built.
    """

    check_id: str
    target: str
    expected_revision: int = Field(ge=0)


class AgentAssignment(_ClosedModel):
    purpose: str
    objective: str
    scope: list[str] = Field(default_factory=list)
    inputs: list[str] = Field(default_factory=list)
    required_outputs: list[str] = Field(default_factory=list)
    validation_requirements: list[AgentValidationRequirement] = Field(default_factory=list)
    #: The exact `check_id` each verdict this job records must carry, computed by the engine from the
    #: The exact results this job owes, assigned by the engine before the packet is issued. A verdict
    #: copies its slot's `check_id` and `target` verbatim rather than inferring them; empty for a
    #: contract that authors no verdict.
    result_slots: list[AgentResultSlot] = Field(default_factory=list)


class AgentEngagementBoundary(_ClosedModel):
    """Where this job may send traffic, stated to the agent before it acts.

    `in_scope` is what the run was armed with, the related assets it accepted and the addresses it re-tests findings
    at, plus the production a production validation or a re-test checks. `production` is every production address the
    run's findings are re-tested at: only the job validating there and a re-test test one, and none is ever excluded.
    `excluded` is the target's `exclude` list, which no work of this run targets
    (`.claude/commands/checks/.support/scope.md` states the contact it allows). An `in_scope` or `production` host
    outranks any `excluded` entry.
    """

    in_scope: list[str] = Field(default_factory=list)
    production: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)

    def exclusion_of(self, host) -> str:
        """The `exclude` entry that puts `host` outside this engagement, or `""` — the one answer the
        pre-tool guard, relation admission and agent-proposed work all ask."""
        return host_scope_mod.excluded(host, self.excluded, in_scope=(*self.in_scope, *self.production))


class AgentAuthority(_ClosedModel):
    engagement_boundary: AgentEngagementBoundary = Field(default_factory=AgentEngagementBoundary)
    #: Every tier a run may be armed against; `off-limits` is a tier no work order carries.
    env_rules: Literal[EnvRules.READ_ONLY, EnvRules.CONTROLLED_WRITE, EnvRules.FULL, ""] = ""
    degradation_caveats: list[str] = Field(default_factory=list)


class AgentLaunchPolicy(_ClosedModel):
    mode: Literal[workflow_models.LaunchMode.ATTENDED, workflow_models.LaunchMode.UNATTENDED, ""] = ""
    contract: str = ""
    autonomous_policy: dict[str, Any] = Field(default_factory=dict)


class AgentScenario(_ClosedModel):
    type: str
    contract: str


class AgentTarget(_ClosedModel):
    """The one target representation a job receives.

    `target_id` and `tier` are resolved from the frozen launch record, which exists before Phase 0, so
    a job knows what it is testing without the Phase 2 snapshot. `resolved` is that snapshot's
    enrichment: empty for a contract that runs before Phase 2, which means "not part of this contract's
    context" rather than "the run failed to resolve its target".

    The target's own spec file is deliberately absent. A job is given the facts its contract addresses,
    not the artifact they came from: the spec is tens of kilobytes of input tokens per job, most of it
    answering questions the job was not asked.
    """

    target_id: str
    tier: str = ""
    #: What this job cannot sign in with, and what that settles. A fact for the job, not text it must return.
    account_gaps: list[str] = Field(default_factory=list)
    resolved: dict[str, Any] = Field(default_factory=dict)
    #: The source repositories the target declares, by the name a proposed check's `repository` uses. On
    #: the target rather than in one contract's context, because every contract that proposes check work
    #: names one from it.
    source_repositories: list[str] = Field(default_factory=list)


class AgentResultContract(_ClosedModel):
    schema_id: str
    required_evidence: bool = True


class ToolOutcome(StrEnum):
    """What one tool a session needed came to: installed, missing from the host, or barred by the tier."""

    INSTALLED = "installed"
    NAMED_NOT_SUPPLIED = "named-not-supplied"
    NOT_ATTEMPTED_ON_TIER = "not-attempted-on-tier"


class ToolInstaller(StrEnum):
    """The installers a tool row may name; the host's grant permits signed APT only."""

    APT = "apt"


_PACKAGE_NAME = re.compile(r"[a-z0-9][a-z0-9+.-]{0,127}")


def is_package_name(value) -> bool:
    """Whether `value` is a distro package name in Debian package-name syntax, bounded — the one form a
    result may request, a tool row may report and the host may install."""
    return isinstance(value, str) and bool(_PACKAGE_NAME.fullmatch(value))


class AgentToolGrowthRow(_ClosedModel):
    binary: str
    package: str
    package_version: str = ""
    installer: Literal[ToolInstaller.APT] = ToolInstaller.APT
    #: Members as a `Literal`, for `ValidationOutcome.outcome`'s reason.
    outcome: Literal[ToolOutcome.INSTALLED, ToolOutcome.NAMED_NOT_SUPPLIED, ToolOutcome.NOT_ATTEMPTED_ON_TIER]
    needed_for: str
    evidence_seqs: list[int] = Field(
        min_length=1, description="Activity sequences of the calls that showed this outcome.")


class AgentToolGrowthArtifact(_ClosedModel):
    version: Literal[1] = 1
    run_id: str
    job_id: str
    tools: list[AgentToolGrowthRow] = Field(min_length=1)


class AgentExecutionInput(_ClosedModel):
    schema_version: Literal[1] = 1
    identity: AgentExecutionIdentity
    assignment: AgentAssignment
    authority: AgentAuthority
    launch_policy: AgentLaunchPolicy = Field(default_factory=AgentLaunchPolicy)
    scenario: AgentScenario
    target: AgentTarget
    prepared_context: dict[str, Any] = Field(default_factory=dict)
    methodology: dict[str, str] = Field(default_factory=dict)
    #: One invocation per skill this job carries, each with its declared arguments substituted. A
    #: spawned session receives them as the opening of its message and the runtime expands them; a
    #: session holding this packet invokes the same skills with the same arguments itself. Recorded here
    #: so the packet snapshot states which skills ran against which values.
    methodology_invocation: list[str] = Field(default_factory=list)
    tool_growth_history: list[AgentToolGrowthArtifact] = Field(default_factory=list)
    operations: list[OwnedOperation] = Field(default_factory=list)
    execution_profiles: dict[str, ExecutionProfile] = Field(default_factory=dict)
    #: The operator's bound on a wait this job may declare; absent for a job that may declare none.
    operation_policy: OperationPolicy | None = None
    result_contract: AgentResultContract


class RequirementOutcome(StrEnum):
    """What an agent observed of one assigned validation requirement."""

    PASSED = "passed"
    FAILED = "failed"
    NOT_OBSERVED = "not-observed"


class ValidationOutcome(_ClosedModel):
    id: str = Field(description="The `id` of one entry of the assignment's `validation_requirements`.")
    #: Members as a `Literal` rather than the enum itself, so the result schema states the values inline.
    outcome: Literal[RequirementOutcome.PASSED, RequirementOutcome.FAILED, RequirementOutcome.NOT_OBSERVED]
    detail: str = ""


class AgentNewJob(_ClosedModel):
    purpose: Literal["check"] = "check"
    objective: str
    skill: str
    scope: list[str] = Field(min_length=1, max_length=1)
    inputs: list[str] = Field(
        min_length=1, description="Source references for this investigation, not result identities.",
    )
    repository: str = Field(
        default="", description="The one of `target.source_repositories` a source-reading check reads.",
    )

    @model_validator(mode="after")
    def _one_asset_and_sources(self):
        if len(self.scope) != 1 or not self.scope[0].strip():
            raise ValueError("new_jobs entries need one exact asset")
        if any(not value.strip() for value in self.inputs):
            raise ValueError("new_jobs source references must be nonblank")
        return self


class AgentScopeRelation(_ClosedModel):
    asset: str
    seed_asset: str
    relation: str
    evidence_seqs: list[int] = Field(min_length=1)


class CheckResultEntry(_ClosedModel):
    verdict: check_result_models.AuthoredCheckResult
    decision: analysis_models.DecisionTrace | None = Field(
        default=None, description="How the verdict was reached. A `vuln` verdict is refused without it, and so is a "
        "re-test's `safe`.",
    )


class ReconPayload(_ClosedModel):
    recon: artifact_models.ReconArtifact


class AccountProvisionPayload(_ClosedModel):
    runbook: runbook_artifact_models.RunbookArtifact


class EnvironmentPreparationPayload(_ClosedModel):
    runbook: runbook_artifact_models.RunbookArtifact


class ChangeAnalysisPayload(_ClosedModel):
    analysis: analysis_models.ChangeAnalysis


class CheckPayload(_ClosedModel):
    results: list[CheckResultEntry]


class DiscoveryPayload(_ClosedModel):
    discovery: artifact_models.DiscoveryArtifact

    @model_validator(mode="after")
    def _leads_carry_a_status_the_agent_may_write(self):
        """A lead's status decides whether it becomes a check, so one outside the vocabulary is refused
        rather than kept as a row nothing admits, settles or rejects."""
        written = artifact_models.LeadStatus.agent_written()
        wrong = sorted({str(lead.status) for lead in self.discovery.new_checks if lead.status not in written})
        if wrong:
            raise ValueError(
                f"new_checks status must be one of {[status.value for status in written]}, got {wrong}"
            )
        return self


class VerifyRuling(StrEnum):
    """An independent verifier's ruling on one candidate verdict, and the verdict status it settles."""

    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE-POSITIVE"
    NEEDS_MORE = "NEEDS-MORE"

    @property
    def verdict_status(self) -> check_result_models.VerdictStatus:
        statuses = check_result_models.VerdictStatus
        return {
            VerifyRuling.CONFIRMED: statuses.VULN,
            VerifyRuling.FALSE_POSITIVE: statuses.SAFE,
            VerifyRuling.NEEDS_MORE: statuses.INCONCLUSIVE,
        }[self]


class VerifyPayload(_ClosedModel):
    verification: verify_artifact_models.VerificationArtifact
    #: Members as a `Literal`, for `ValidationOutcome.outcome`'s reason.
    ruling: Literal[VerifyRuling.CONFIRMED, VerifyRuling.FALSE_POSITIVE, VerifyRuling.NEEDS_MORE]
    decision: analysis_models.DecisionTrace | None = None
    blocking_precondition: Bullets = Field(
        default=[],
        description=check_result_models.RecordedCheckResult.model_fields["blocking_precondition"].description,
    )
    severity: finding_models.FindingSeverity | None = Field(
        default=None, description="Your grade of what still stands, which the report is published with. `CONFIRMED` "
        "states `label`, `cvss_vector` and `score`; `NEEDS-MORE` states `label` alone, as the realistic estimate; "
        "`FALSE-POSITIVE` states none.",
    )


class TrackerRecord(_ClosedModel):
    finding: str
    key: str
    url: str


class CuratedReportPayload(_ClosedModel):
    #: The source verdict's status decides it; the host states it before the result is validated.
    kind: stated_by(Literal[finding_models.ReportKind.CURATED])
    finding: finding_models.AuthoredFinding[finding_models.CuratedFinding]
    tracker_record: stated_by(TrackerRecord | None) = None


class InconclusiveReportPayload(_ClosedModel):
    kind: stated_by(Literal[finding_models.ReportKind.INCONCLUSIVE])
    finding: finding_models.AuthoredFinding[finding_models.InconclusiveFinding]
    tracker_record: stated_by(TrackerRecord | None) = None


class SkillLesson(_ClosedModel):
    """Which check confirmed findings showed to be incomplete; its text is written later, by a session of its own."""

    skill: str = Field(description="The name of the check the lesson belongs to.")
    check_ids: list[str] = Field(min_length=1, description=(
        "The `check_id` of every confirmed verdict that taught it; the author reads each of them whole."))
    lesson: str = Field(min_length=1, max_length=2000, description=(
        "What the check as written would have missed, and which of the verdicts shows it."))


class SkillGrowthArtifact(_ClosedModel):
    version: Literal[2] = 2
    run_id: str
    lessons: list[SkillLesson] = Field(default_factory=list)


class ClosePayload(_ClosedModel):
    cleanup: artifact_models.CleanupReport
    skill_growth: SkillGrowthArtifact


class SkillAuditVerdict(StrEnum):
    """What an auditor answers to a new text of a check."""

    ACCEPT = "accept"
    REJECT = "reject"


class SkillAuditDefect(_ClosedModel):
    """One defect the rubric found in the proposed body, and the change that answers it.

    `required_change` is what makes the ruling a work list rather than a grade: the auditor has just read
    the body against the whole rubric, and a reviser handed only a question number and a quote has to
    re-derive that judgement to guess what would satisfy it. The rubric asks an audit for "a diagnosis and
    a reviewable repair" — this field is the repair half, stated as what the body must do rather than as
    the text to write, which stays the author's.
    """

    question: str
    detail: str
    required_change: str
    quote: str = ""

    @model_validator(mode="after")
    def _a_defect_says_what_would_answer_it(self):
        if not self.required_change.strip():
            raise ValueError("each defect names the change that would answer it")
        return self


class SkillAuditPayload(_ClosedModel):
    """One auditor's ruling on one new text of a check.

    `reject` carries the defects that produced it; `accept` carries none, because a defect the auditor states and
    accepts anyway is a ruling nobody can act on.
    """

    #: Members as a `Literal`, for `ValidationOutcome.outcome`'s reason.
    verdict: Literal[SkillAuditVerdict.ACCEPT, SkillAuditVerdict.REJECT]
    reason: str
    #: Stated in every ruling, so a rejection cannot leave out what it found.
    defects: list[SkillAuditDefect]

    @model_validator(mode="after")
    def _a_rejection_names_what_it_found(self):
        if self.verdict == SkillAuditVerdict.REJECT and not self.defects:
            raise ValueError("a rejected proposal names the defects that rejected it")
        if self.verdict == SkillAuditVerdict.ACCEPT and self.defects:
            raise ValueError("an accepted proposal carries no defects: fix them or reject it")
        if not self.reason.strip():
            raise ValueError("a skill-audit ruling needs its reason")
        return self


class QueueReviewPayload(_ClosedModel):
    questions: list[queue_review_models.QuestionRuling]
    verdicts: list[queue_review_models.VerdictRuling]


class FailedRepairResult(_ClosedModel):
    repair_terminal_issue: workflow_models.RepairTerminalIssue


class RepairPayload(_ClosedModel):
    repair_result: workflow_models.SuccessfulRepairResult | FailedRepairResult | EmptyPayload


class ResearchPayload(_ClosedModel):
    summary: str
    evidence_seqs: list[int] = Field(default_factory=list)
    evidence_files: list[str] = Field(default_factory=list)


class EmptyPayload(_ClosedModel):
    pass


class _AgentExecutionResult(_ClosedModel):
    allow_failed_payload: ClassVar[bool] = False
    schema_version: Literal[1] = 1
    run_id: str
    job_id: str
    attempt: int = Field(ge=1)
    outcome: AgentOutcome
    operation: DelegatedOperationRequest | SessionWait | None = None
    detail: str = ""
    validation_requirements: list[ValidationOutcome] = Field(
        default_factory=list, description="One row for each entry of the assignment's `validation_requirements`; "
        "`not-observed` for one this result does not settle yet.",
    )
    host_packages: list[str] = Field(default_factory=list)
    tool_growth: AgentToolGrowthArtifact | None = None
    new_jobs: list[AgentNewJob] = Field(default_factory=list)
    scope_relations: list[AgentScopeRelation] = Field(default_factory=list)
    payload: Any
    _original_new_jobs: Any = PrivateAttr(default=None)
    _rejected_new_jobs: list[tuple[Any, str]] = PrivateAttr(default_factory=list)

    def retain_rejected_new_jobs(self, original, rejected):
        """Host-only parse metadata; malformed child declarations are not executable work."""
        self._original_new_jobs = original
        self._rejected_new_jobs = rejected

    @property
    def rejected_new_jobs(self):
        return tuple(self._rejected_new_jobs)

    def publication_payload(self):
        """Preserve rejected child bytes semantically for host replay, alongside the valid parent."""
        payload = self.model_dump(mode="json")
        if self._rejected_new_jobs:
            payload["new_jobs"] = self._original_new_jobs
        return payload

    @model_validator(mode="after")
    def _failed_is_empty(self):
        if self.outcome == AgentOutcome.WAITING:
            if self.operation is None or self.payload not in ({}, EmptyPayload()):
                raise ValueError("waiting needs one operation and an empty domain payload")
            if self.new_jobs or self.scope_relations or self.host_packages or self.tool_growth:
                raise ValueError("waiting registers an operation, not a domain publication")
        elif self.operation is not None:
            raise ValueError("only waiting can register an operation")
        if self.outcome == AgentOutcome.FAILED and not self.detail.strip():
            raise ValueError("a failed result needs non-empty detail")
        if (
            self.outcome == AgentOutcome.FAILED
            and not self.allow_failed_payload
            and self.payload not in ({}, EmptyPayload())
        ):
            raise ValueError("a failed result cannot publish a domain payload")
        return self


def declared_session_wait(structured: Any) -> SessionWait | None:
    """The wait a structured result declares on its own session's background work, or None.

    Read from the two envelope fields every contract's result shares, so a session supervisor can tell an
    interim wait from an answer without knowing the contract: a waiting outcome whose operation is a
    `SessionWait`. A waiting result that hands the host an operation is an answer to the session.
    """
    if not isinstance(structured, Mapping) or structured.get("outcome") != AgentOutcome.WAITING:
        return None
    try:
        return SessionWait.model_validate(structured.get("operation"))
    except ValidationError:
        return None


class ReconResult(_AgentExecutionResult):
    payload: ReconPayload | EmptyPayload


class AccountProvisionResultEnvelope(_AgentExecutionResult):
    # Provisioning can have external side effects before a later step fails.  Its validated runbook is
    # therefore an ownership/recovery record, not a claim that the job completed successfully.
    allow_failed_payload: ClassVar[bool] = True
    payload: AccountProvisionPayload | EmptyPayload


class EnvironmentPreparationResult(_AgentExecutionResult):
    # See AccountProvisionResultEnvelope: losing a partially-created resource would make cleanup unsafe.
    allow_failed_payload: ClassVar[bool] = True
    payload: EnvironmentPreparationPayload | EmptyPayload


class ChangeAnalysisResult(_AgentExecutionResult):
    payload: ChangeAnalysisPayload | EmptyPayload


class CheckResult(_AgentExecutionResult):
    payload: CheckPayload | EmptyPayload


class DiscoveryResult(_AgentExecutionResult):
    payload: DiscoveryPayload | EmptyPayload


class VerifyResult(_AgentExecutionResult):
    payload: VerifyPayload | EmptyPayload


class ProdvalResult(_AgentExecutionResult):
    payload: CheckPayload | EmptyPayload


class ReportResult(_AgentExecutionResult):
    payload: CuratedReportPayload | InconclusiveReportPayload | EmptyPayload


class CloseResult(_AgentExecutionResult):
    allow_failed_payload: ClassVar[bool] = True
    payload: ClosePayload | EmptyPayload

    @model_validator(mode="after")
    def _cleanup_matches_outcome(self):
        if self.outcome == AgentOutcome.WAITING:
            return self
        if not isinstance(self.payload, ClosePayload):
            raise ValueError("close result always needs its cleanup and skill-growth payload")
        # One direction only: a close may fail for a reason its cleanup does not show — a tool it must ask
        # the host for, the execution contract's other refusals — so complete cleanup does not force
        # `completed`; incomplete cleanup does forbid it.
        if self.outcome == AgentOutcome.COMPLETED and not self.payload.cleanup.complete:
            raise ValueError("a close is `completed` only when every resource has an outcome and none is `failed`")
        return self


class QueueReviewResult(_AgentExecutionResult):
    payload: QueueReviewPayload | EmptyPayload


class SkillAuditResult(_AgentExecutionResult):
    payload: SkillAuditPayload | EmptyPayload


class SkillTechnique(_ClosedModel):
    """One thing the source verdicts show to work or to mislead, and what became of it in the text."""

    technique: str = Field(min_length=1, description="What was sent or compared, and what its answer settled.")
    section: str = Field(description="The section of the text that holds it; empty when it was left out.")
    left_out: str = Field(description="The reason it was left out; empty when a section holds it.")

    @model_validator(mode="after")
    def _is_held_or_left_out(self):
        if bool(self.section.strip()) == bool(self.left_out.strip()):
            raise ValueError("a technique names either the section that holds it or why it was left out")
        return self


class SkillRevisionPayload(_ClosedModel):
    """One text of a check, written from its lesson or in answer to an audit.

    `content` is the host's: the session edits the draft its packet names, because a check can be longer than
    one model answer and a revision usually changes a few lines of it, and the host reads the body from there.
    """

    content: stated_by(str)
    addressed: list[str] = Field(min_length=1)
    #: Everything the source verdicts teach, so the auditor can tell a technique weighed from one overlooked.
    techniques: list[SkillTechnique]

    @model_validator(mode="after")
    def _a_revision_says_what_it_changed(self):
        if any(not entry.strip() for entry in self.addressed):
            raise ValueError("each entry says what the text now holds")
        return self


class SkillRevisionResult(_AgentExecutionResult):
    payload: SkillRevisionPayload | EmptyPayload


class RepairResult(_AgentExecutionResult):
    allow_failed_payload: ClassVar[bool] = True
    payload: RepairPayload

    @model_validator(mode="after")
    def _repair_payload_matches_outcome(self):
        successful = isinstance(self.payload.repair_result, workflow_models.SuccessfulRepairResult)
        if successful != (self.outcome == AgentOutcome.COMPLETED):
            raise ValueError("repair payload must match the envelope outcome")
        if isinstance(self.payload.repair_result, EmptyPayload) and (
            not self.tool_growth
            or any(row.outcome != ToolOutcome.NOT_ATTEMPTED_ON_TIER for row in self.tool_growth.tools)
        ):
            raise ValueError(
                "empty failed repair payload is reserved for a typed not-attempted tool-growth result"
            )
        return self


class ResearchResult(_AgentExecutionResult):
    payload: ResearchPayload | EmptyPayload


def closed_json_schema(
    model: type[BaseModel], withhold: Iterable[str] = (), withhold_payload: Iterable[str] = (),
    *, outcomes: Iterable[str] = (), withhold_models: Iterable[type[BaseModel]] = (),
    assignment: AgentAssignment | None = None, stated: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the generation schema with every model-shaped object closed recursively.

    Persisted artifact models deliberately accept forward-compatible fields. Agent transport does not:
    the model must not be invited to invent fields which the applicator will ignore. Mapping-valued fields
    without declared properties remain mappings; every object backed by declared model fields is closed.

    `withhold` drops top-level envelope fields the caller's contract refuses. `withhold_payload` drops
    them wherever they are declared below the envelope, for a payload model shared with a stored artifact
    that legitimately still reads the field. `outcomes` narrows the outcomes the schema offers.
    `withhold_models` drops one alternative of a union wherever it is offered. `assignment` is what the packet
    tells the agent it owes: the schema demands a row for each requirement and each verdict in it, and the
    applicator checks that none repeats. `stated` is what the host states in this job's payload: a payload
    model that fixes one of those fields to another value is not offered, and neither is a field of a nested
    object the host fills. A field or outcome the contract
    refuses cannot be composed at all.
    """
    schema = model.model_json_schema()
    _withhold_envelope(schema, withhold, outcomes)
    requirements, slots = (assignment.validation_requirements, assignment.result_slots) if assignment else ((), ())
    _demand_requirements(schema, tuple(row.id for row in requirements))
    _demand_verdicts(schema, tuple(dict.fromkeys(row.check_id for row in slots)))
    definitions = schema.get("$defs", {})
    withheld_names = {withheld.__name__ for withheld in withhold_models}
    withheld_names.update(name for name, part in definitions.items() if _contradicts(part, stated or {}))
    withheld_refs = {f"#/$defs/{name}" for name in withheld_names}
    for name in withheld_names:
        definitions.pop(name, None)
    filled = (value for value in (stated or {}).values() if isinstance(value, Mapping))
    payload_fields = (*withhold_payload, *(name for part in filled for name in part))

    def close(value) -> None:
        if isinstance(value, Mapping):
            _drop_alternatives(value, withheld_refs)
            if value.get("type") == "object" and isinstance(value.get("properties"), Mapping):
                value["additionalProperties"] = False
                for field in payload_fields:
                    value["properties"].pop(field, None)
                required = value.get("required")
                if isinstance(required, list):
                    value["required"] = [name for name in required if name not in payload_fields]
            for child in value.values():
                close(child)
        elif isinstance(value, list):
            for child in value:
                close(child)

    close(schema)
    return schema


def _withhold_envelope(schema, withhold, outcomes) -> None:
    """Drop the envelope fields a contract refuses and narrow the outcomes it offers, in place."""
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return
    for field in withhold:
        properties.pop(field, None)
    outcome = properties.get("outcome")
    if outcomes and isinstance(outcome, dict):
        outcome.pop("allOf", None)
        outcome.pop("$ref", None)
        outcome["enum"] = [str(value) for value in outcomes]


def _demand_requirements(schema, requirement_ids) -> None:
    """Require one row per assigned id and offer no other id, in place.

    A schema that leaves the field optional lets the agent omit a row the host then refuses, which spends a
    correction turn, and the whole attempt when the correction misses it as well.
    """
    rows = schema.get("properties", {}).get("validation_requirements")
    if rows is None:  # a payload schema read on its own has no envelope
        return
    rows.update(minItems=len(requirement_ids), maxItems=len(requirement_ids))
    if not requirement_ids:
        return
    row = copy.deepcopy(schema["$defs"][ValidationOutcome.__name__])
    row["properties"]["id"]["enum"] = list(requirement_ids)
    rows["items"] = row
    rows.pop("default", None)
    schema["required"] = [*schema["required"], "validation_requirements"]


def _demand_verdicts(schema, check_ids) -> None:
    """Require one verdict per assigned check id and offer no other id, in place.

    Miscounted verdicts are the costlier refusal: the host counts it against the job's attempts.
    """
    verdict = schema.get("$defs", {}).get(check_result_models.AuthoredCheckResult.__name__)
    if verdict is None or not check_ids:
        return
    verdict["properties"]["check_id"]["enum"] = list(check_ids)
    schema["$defs"][CheckPayload.__name__]["properties"]["results"].update(
        minItems=len(check_ids), maxItems=len(check_ids))


def _contradicts(part, stated) -> bool:
    """Whether a model's schema fixes a field the host states to a value other than the stated one."""
    properties = part.get("properties", {})
    return any("const" in properties.get(name, {}) and properties[name]["const"] != value
               for name, value in stated.items())


def _drop_alternatives(value, withheld_refs) -> None:
    """Remove the withheld models from any union this schema node offers, in place."""
    for union in ("anyOf", "oneOf"):
        if isinstance(value.get(union), list):
            value[union] = [option for option in value[union]
                            if not (isinstance(option, Mapping) and option.get("$ref") in withheld_refs)]
