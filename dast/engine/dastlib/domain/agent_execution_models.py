"""Closed transport models for one prepared agent-job invocation and its result."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Any, ClassVar, Literal

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from dastlib.domain import (
    analysis_models,
    artifact_models,
    check_result_models,
    finding_models,
    runbook_artifact_models,
    verify_artifact_models,
    workflow_models,
)
from dastlib.domain.operation_models import DelegatedOperationRequest, OwnedOperation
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


class AgentOutcome(StrEnum):
    """How one agent session ended.

    `WAITING` is not terminal: the session registers an experiment for the host to run and is
    continued once with its result. The other two settle the attempt.
    """

    COMPLETED = "completed"
    FAILED = "failed"
    WAITING = "waiting"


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


class AgentAuthority(_ClosedModel):
    engagement_boundary: str = ""
    env_rules: Literal["read-only", "controlled-write", "full", ""] = ""
    degradation_caveats: list[str] = Field(default_factory=list)


class AgentLaunchPolicy(_ClosedModel):
    mode: Literal["attended", "unattended", ""] = ""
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
    resolved: dict[str, Any] = Field(default_factory=dict)


class AgentResultContract(_ClosedModel):
    schema_id: str
    required_evidence: bool = True


class AgentToolGrowthRow(_ClosedModel):
    binary: str
    package: str
    package_version: str = ""
    installer: Literal["apt"] = "apt"
    outcome: Literal["installed", "named-not-supplied", "not-attempted-on-tier"]
    needed_for: str
    evidence_seqs: list[int] = Field(default_factory=list)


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
    result_contract: AgentResultContract


class ValidationOutcome(_ClosedModel):
    id: str
    outcome: Literal["passed", "failed", "not-observed"]
    detail: str = ""


class AgentNewJob(_ClosedModel):
    purpose: Literal["check"] = "check"
    objective: str
    skill: str
    scope: list[str] = Field(min_length=1, max_length=1)
    inputs: list[str] = Field(
        min_length=1, description="Source references for this investigation, not result identities.",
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


class AccountProvisionResult(_ClosedModel):
    ref: str
    status: Literal["available", "failed"]
    detail: str = ""
    evidence_seqs: list[int] = Field(default_factory=list)


class CheckResultEntry(_ClosedModel):
    verdict: check_result_models.RecordedCheckResult
    decision: analysis_models.DecisionTrace | None = None


class ReconPayload(_ClosedModel):
    recon: artifact_models.ReconArtifact


class AccountProvisionPayload(_ClosedModel):
    accounts: list[AccountProvisionResult]
    runbook: runbook_artifact_models.RunbookArtifact


class EnvironmentPreparationPayload(_ClosedModel):
    runbook: runbook_artifact_models.RunbookArtifact


class ChangeAnalysisPayload(_ClosedModel):
    analysis: analysis_models.ChangeAnalysis


class CheckPayload(_ClosedModel):
    results: list[CheckResultEntry]


class DiscoveryPayload(_ClosedModel):
    discovery: artifact_models.DiscoveryArtifact


class VerifyPayload(_ClosedModel):
    verification: verify_artifact_models.VerificationArtifact
    ruling: Literal["CONFIRMED", "FALSE-POSITIVE", "NEEDS-MORE"]
    decision: analysis_models.DecisionTrace | None = None


class TrackerRecord(_ClosedModel):
    finding: str
    key: str
    url: str


class CuratedReportPayload(_ClosedModel):
    kind: Literal[finding_models.ReportKind.CURATED]
    finding: finding_models.CuratedFinding
    decision: analysis_models.DecisionTrace | None = None
    tracker_record: TrackerRecord | None = None


class InconclusiveReportPayload(_ClosedModel):
    kind: Literal[finding_models.ReportKind.INCONCLUSIVE]
    finding: finding_models.InconclusiveFinding
    decision: analysis_models.DecisionTrace | None = None
    tracker_record: TrackerRecord | None = None


class SkillGrowthProposal(_ClosedModel):
    path: str
    content: str
    check_id: str


class SkillGrowthArtifact(_ClosedModel):
    version: Literal[1] = 1
    run_id: str
    proposals: list[SkillGrowthProposal] = Field(default_factory=list)


class ClosePayload(_ClosedModel):
    cleanup: artifact_models.CleanupArtifact
    skill_growth: SkillGrowthArtifact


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
    """One auditor's ruling on one proposed replacement body.

    `path` names the proposal ruled on, so a ruling cannot be read against a different one. `reject`
    carries the defects that produced it; `accept` carries none, because a defect the auditor states and
    accepts anyway is a ruling nobody can act on.
    """

    path: str
    verdict: Literal["accept", "reject"]
    reason: str
    defects: list[SkillAuditDefect] = Field(default_factory=list)

    @model_validator(mode="after")
    def _a_rejection_names_what_it_found(self):
        if self.verdict == "reject" and not self.defects:
            raise ValueError("a rejected proposal names the defects that rejected it")
        if self.verdict == "accept" and self.defects:
            raise ValueError("an accepted proposal carries no defects: fix them or reject it")
        if not self.reason.strip():
            raise ValueError("a skill-audit ruling needs its reason")
        return self


class SuccessfulRepairResult(_ClosedModel):
    outcome: Literal["settled"]
    outputs: list[str]
    repair_publications: list[workflow_models.RepairPublication] = Field(min_length=1)


class RepairTerminalIssue(_ClosedModel):
    #: A repair agent may claim only part of the operator vocabulary — stated as members of it, so a
    #: renamed or removed one fails at import rather than at a run's terminal issue.
    classification: Literal[
        workflow_models.OperatorClassification.ENGINE_DEFECT,
        workflow_models.OperatorClassification.CONTRACT_DEFECT,
    ]
    impact: Literal[
        workflow_models.OperatorImpact.AUDIT,
        workflow_models.OperatorImpact.DELIVERY,
        workflow_models.OperatorImpact.FINDINGS,
        workflow_models.OperatorImpact.SOURCE,
    ]
    error: str
    action: str
    authority_boundary: str


class FailedRepairResult(_ClosedModel):
    repair_terminal_issue: RepairTerminalIssue


class RepairPayload(_ClosedModel):
    repair_result: SuccessfulRepairResult | FailedRepairResult | EmptyPayload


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
    operation: DelegatedOperationRequest | None = None
    detail: str = ""
    validation_requirements: list[ValidationOutcome] = Field(default_factory=list)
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
        if self.outcome == "waiting":
            if self.operation is None or self.payload not in ({}, EmptyPayload()):
                raise ValueError("waiting needs one operation and an empty domain payload")
            if self.new_jobs or self.scope_relations or self.host_packages or self.tool_growth:
                raise ValueError("waiting registers an operation, not a domain publication")
        elif self.operation is not None:
            raise ValueError("only waiting can register an operation")
        if self.outcome == "failed" and not self.detail.strip():
            raise ValueError("a failed result needs non-empty detail")
        if (
            self.outcome == "failed"
            and not self.allow_failed_payload
            and self.payload not in ({}, EmptyPayload())
        ):
            raise ValueError("a failed result cannot publish a domain payload")
        return self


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
        if self.payload.cleanup.complete != (self.outcome == "completed"):
            raise ValueError("close outcome must match cleanup.complete")
        return self


class SkillAuditResult(_AgentExecutionResult):
    payload: SkillAuditPayload | EmptyPayload


class SkillRevisionPayload(_ClosedModel):
    """One revised body for the proposal an audit rejected.

    `content` is the whole file as it would stand, like the proposal it replaces: a revision expressed as
    a patch would need a second applier, and the audit that follows reads a body rather than a diff.
    """

    path: str
    content: str
    addressed: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def _a_revision_says_what_it_changed(self):
        if not self.content.strip():
            raise ValueError("a revision needs the complete replacement body")
        if any(not entry.strip() for entry in self.addressed):
            raise ValueError("each addressed defect names the rubric question it answers")
        return self


class SkillRevisionResult(_AgentExecutionResult):
    payload: SkillRevisionPayload | EmptyPayload


class RepairResult(_AgentExecutionResult):
    allow_failed_payload: ClassVar[bool] = True
    payload: RepairPayload

    @model_validator(mode="after")
    def _repair_payload_matches_outcome(self):
        successful = isinstance(self.payload.repair_result, SuccessfulRepairResult)
        if successful != (self.outcome == "completed"):
            raise ValueError("repair payload must match the envelope outcome")
        if isinstance(self.payload.repair_result, EmptyPayload) and (
            not self.tool_growth
            or any(row.outcome != "not-attempted-on-tier" for row in self.tool_growth.tools)
        ):
            raise ValueError(
                "empty failed repair payload is reserved for a typed not-attempted tool-growth result"
            )
        return self


class ResearchResult(_AgentExecutionResult):
    payload: ResearchPayload | EmptyPayload


def closed_json_schema(
    model: type[BaseModel], withhold: Iterable[str] = (), withhold_payload: Iterable[str] = (),
    *, outcomes: Iterable[str] = (),
) -> dict[str, Any]:
    """Return the generation schema with every model-shaped object closed recursively.

    Persisted artifact models deliberately accept forward-compatible fields. Agent transport does not:
    the model must not be invited to invent fields which the applicator will ignore. Mapping-valued fields
    without declared properties remain mappings; every object backed by declared model fields is closed.

    `withhold` drops top-level envelope fields the caller's contract refuses. `withhold_payload` drops
    them wherever they are declared below the envelope, for a payload model shared with a stored artifact
    that legitimately still reads the field. `outcomes` narrows the outcomes the schema offers. Either
    way a result the applicator would reject cannot be composed from the schema the agent is given.
    """
    schema = model.model_json_schema()
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for field in withhold:
            properties.pop(field, None)
        outcome = properties.get("outcome")
        if outcomes and isinstance(outcome, dict):
            outcome.pop("allOf", None)
            outcome.pop("$ref", None)
            outcome["enum"] = [str(value) for value in outcomes]
    payload_fields = tuple(withhold_payload)

    def close(value) -> None:
        if isinstance(value, Mapping):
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
