"""Closed transport models for one prepared agent-job invocation and its result."""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterator, Mapping
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    ValidationError,
    ValidationInfo,
    model_validator,
)

from dastlib.domain import (
    analysis_models,
    artifact_models,
    check_result_models,
    finding_models,
    host_scope as host_scope_mod,
    queue_review_models,
    runbook_artifact_models,
    target_context_models,
    verify_artifact_models,
    workflow_models,
)
from dastlib.domain.answer_facts import CheckAsset, CitedSeqs, answer_facts, require_asset_at
from dastlib.domain.authorship import stated_by
from dastlib.domain.domain_base import Bullets
from dastlib.domain.operation_models import DelegatedOperationRequest, OperationPolicy, OwnedOperation, SessionWait
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import AgentOutcome  # declared beside the job results that record it
from dastlib.names import is_plain_name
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
    #: What the target states about its assets, one line per asset that has a note.
    asset_notes: list[str] = Field(default_factory=list)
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


def is_package_name(value) -> bool:
    """Whether `value` is a distro package name in Debian package-name syntax, bounded — the one form a
    result may request, a tool row may report and the host may install."""
    return is_plain_name(value, marks="+.-", longest=128) and value == value.lower()


def _named_package(value: str) -> str:
    if not is_package_name(value):
        raise ValueError(f"{value!r} is not a distro package name")
    return value


#: The most packages one failed result may ask for: above the handful a real tool gap needs.
MAX_PACKAGES = 8

PackageName = Annotated[str, Field(description="A distro package name."), AfterValidator(_named_package)]


def _said(value: str) -> str:
    if not value.strip():
        raise ValueError("it is blank")
    return value


#: Text an answer may not leave blank.
Said = Annotated[str, Field(min_length=1), AfterValidator(_said)]


class AgentToolGrowthRow(_ClosedModel):
    binary: Said
    package: PackageName
    package_version: str = Field(default="", description="The installed version, on an `installed` row alone.")
    installer: Literal[ToolInstaller.APT] = ToolInstaller.APT
    #: Members as a `Literal`, for `ValidationOutcome.outcome`'s reason.
    outcome: Literal[ToolOutcome.INSTALLED, ToolOutcome.NAMED_NOT_SUPPLIED, ToolOutcome.NOT_ATTEMPTED_ON_TIER]
    needed_for: Said
    evidence_seqs: CitedSeqs

    @model_validator(mode="after")
    def _only_an_installed_tool_has_a_version(self):
        if (self.outcome == ToolOutcome.INSTALLED) != bool(self.package_version.strip()):
            raise ValueError(f"{self.binary!r} is `{self.outcome}` with version {self.package_version!r}")
        return self


class AgentToolGrowth(_ClosedModel):
    """The tools a session needed and what each came to."""

    version: Literal[1] = 1
    tools: list[AgentToolGrowthRow] = Field(
        min_length=1, description="One row for each tool; no package and no binary is named twice.")

    @model_validator(mode="after")
    def _names_each_tool_once(self):
        for names in ([row.package for row in self.tools], [row.binary for row in self.tools]):
            if len(names) != len(set(names)):
                raise ValueError("a package or a binary is named twice")
        return self


class AgentToolGrowthArtifact(AgentToolGrowth):
    """The report as the run keeps it, under the job that made it."""

    run_id: str
    job_id: str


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
    skill: str = Field(description=artifact_models.CHECK_SKILL)
    scope: list[Said] = Field(min_length=1, max_length=1, description=artifact_models.CHECK_SCOPE)
    asset: CheckAsset = ""
    inputs: list[Said] = Field(
        min_length=1, description="Source references for this investigation, not result identities.",
    )
    repository: str = Field(
        default="", description="The one of `target.source_repositories` a source-reading check reads.",
    )

    @model_validator(mode="after")
    def _is_about_what_it_works_on(self, info: ValidationInfo):
        require_asset_at(answer_facts(info), self.asset, self.scope[0])
        return self


class AgentScopeRelation(_ClosedModel):
    """An asset outside the assignment that the evidence ties to one inside it."""

    asset: str = Field(description="The host found.")
    seed_asset: str = Field(description="The asset of this run that led to it.")
    relation: str = Field(description="How the two are tied, and why the one found needs its own check.")
    evidence_seqs: CitedSeqs


def _trace_faults(decision: analysis_models.DecisionTrace | None) -> str:
    """Why `decision` does not explain a verdict that needs it, or ""."""
    return "; ".join(decision.inadequacy_reasons()) if decision is not None else "`decision` is absent"


_TRACE = "How the verdict was reached: its `conclusion` in words of its own, and a `flow` step that says why."


class CheckResultEntry(_ClosedModel):
    #: The statuses whose verdict has to be explained.
    explained: ClassVar[tuple[check_result_models.VerdictStatus, ...]] = (check_result_models.VerdictStatus.VULN,)

    verdict: check_result_models.AuthoredCheckResult
    decision: analysis_models.DecisionTrace | None = Field(
        description="Required of a `vuln` verdict. " + _TRACE)

    @model_validator(mode="after")
    def _explains_its_verdict(self):
        if self.verdict.status in self.explained and (fault := _trace_faults(self.decision)):
            raise ValueError(f"`{self.verdict.status}` is not explained: {fault}")
        return self


class ProdvalResultEntry(CheckResultEntry):
    verdict: check_result_models.ProdvalCheckResult


class RetestResultEntry(CheckResultEntry):
    explained: ClassVar[tuple[check_result_models.VerdictStatus, ...]] = (
        check_result_models.VerdictStatus.VULN, check_result_models.VerdictStatus.SAFE)

    verdict: check_result_models.RetestCheckResult
    decision: analysis_models.DecisionTrace | None = Field(
        description="Required of a `vuln` and of a `safe` verdict. " + _TRACE)


class ReconPayload(_ClosedModel):
    recon: artifact_models.ReconArtifact = Field(
        description="It names its `target` and records `observations`, `candidate_surfaces` or `anomalies`.")

    @model_validator(mode="after")
    def _is_research(self):
        if shortfall := self.recon.research_shortfall():
            raise ValueError(shortfall)
        return self


class _PreparationPayload(_ClosedModel):
    runbook: runbook_artifact_models.RunbookArtifact = Field(description="Each `resource` key stands in one row.")

    @model_validator(mode="after")
    def _names_each_resource_once(self):
        # Held of a failed attempt too: merging would drop one of the two, and nobody would then remove it.
        if repeated := self.runbook.repeated_resources():
            raise ValueError(f"`resources` lists {', '.join(map(repr, repeated))} more than once")
        return self


class AccountProvisionPayload(_PreparationPayload):
    @model_validator(mode="after")
    def _answers_every_assigned_ref(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is None:
            return self
        rows = {row.resource: row for row in self.runbook.of_kind(runbook_artifact_models.ResourceKind.ACCOUNT)}
        faults = []
        for ref in _assigned_accounts(facts):
            if ref not in rows:
                faults.append(f"account {ref!r} has no row of kind account under that exact ref")
            elif rows[ref].usable and (fault := facts.evidence_fault(rows[ref].evidence_seqs)):
                faults.append(f"account {ref!r} {fault}")
        if faults:
            raise ValueError("; ".join(faults))
        return self


def _assigned_accounts(facts) -> list[str]:
    return list(facts.handed("missing_account_refs") or ())


class EnvironmentPreparationPayload(_PreparationPayload):
    pass


class ChangeAnalysisPayload(_ClosedModel):
    analysis: analysis_models.ChangeAnalysis


class CheckPayload(_ClosedModel):
    results: list[CheckResultEntry] = Field(description="One verdict for each `assignment.result_slots` entry.")

    @model_validator(mode="after")
    def _answers_its_assignment(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is None:
            return self
        owed = sorted((slot.check_id, slot.target) for slot in facts.packet.assignment.result_slots)
        given = sorted((entry.verdict.check_id, entry.verdict.target) for entry in self.results)
        if owed != given:
            raise ValueError(f"the verdicts answer {given}, and this job was assigned {owed}")
        return self


class ProdvalPayload(CheckPayload):
    results: list[ProdvalResultEntry] = Field(description=CheckPayload.model_fields["results"].description)

    @model_validator(mode="after")
    def _names_the_finding_it_answers(self, info: ValidationInfo):
        facts = answer_facts(info)
        assigned = facts.packet.assignment.inputs if facts else ()
        if assigned and (other := [row.verdict.item for row in self.results if row.verdict.item not in assigned]):
            raise ValueError(f"`item` is {other}, and this job was assigned {list(assigned)}")
        return self


class RetestPayload(CheckPayload):
    results: list[RetestResultEntry] = Field(description=CheckPayload.model_fields["results"].description)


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
    decision: analysis_models.DecisionTrace | None = Field(
        description="Required of `CONFIRMED`. " + _TRACE)
    blocking_precondition: Bullets = Field(
        description=check_result_models.BLOCKING_PRECONDITION.format(verdict="a `NEEDS-MORE` ruling"))
    severity: finding_models.FindingSeverity | None = Field(
        description="Required of `CONFIRMED`: `label`, `cvss_vector` and `score` of what still stands. "
        "Required of `NEEDS-MORE`: `label` alone, as the realistic estimate. `FALSE-POSITIVE` states none.",
    )

    @model_validator(mode="after")
    def _settles_its_verdict(self):
        status = VerifyRuling(self.ruling).verdict_status
        statuses = check_result_models.VerdictStatus
        faults = check_result_models.settlement_faults(
            status, blocking_precondition=self.blocking_precondition, severity=self.severity,
            graded=(statuses.VULN, statuses.INCONCLUSIVE))
        if status == statuses.VULN and (fault := _trace_faults(self.decision)):
            faults.append(f"is not explained: {fault}")
        if faults:
            raise ValueError(f"`{self.ruling}` " + "; and ".join(faults))
        return self


class _ReportPayload(_ClosedModel):
    @model_validator(mode="after")
    def _can_be_published(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is not None and (faults := facts.finding_faults(self.finding)):
            raise ValueError("; ".join(faults))
        return self


class CuratedReportPayload(_ReportPayload):
    #: The source verdict's status decides it; the host states it before the result is validated.
    kind: stated_by(Literal[finding_models.ReportKind.CURATED])
    finding: finding_models.AuthoredFinding[finding_models.CuratedFinding]


class InconclusiveReportPayload(_ReportPayload):
    kind: stated_by(Literal[finding_models.ReportKind.INCONCLUSIVE])
    finding: finding_models.AuthoredFinding[finding_models.InconclusiveFinding]


class SkillLesson(_ClosedModel):
    """Which check confirmed findings showed to be incomplete; its text is written later, by a session of its own."""

    skill: str = Field(description=(
        "The check the lesson belongs to, named after its file directly in `.claude/commands/checks/`; a supporting "
        "document takes no lesson. A check has one lesson."))
    check_ids: list[str] = Field(min_length=1, description=(
        "The `check_id` of every verdict in `current_findings` that taught it; the author reads each of them whole."))
    lesson: str = Field(min_length=1, max_length=2000, description=(
        "What the check as written would have missed, and which of the verdicts shows it."))


class SkillGrowth(_ClosedModel):
    """The lessons a closer hands in."""

    lessons: list[SkillLesson] = Field(default_factory=list)

    def faults(self, *, confirmed: Collection[str], checks: Mapping[str, str]) -> tuple[str, ...]:
        """Why these lessons cannot be written into checks.

        `confirmed` holds the ids of the run's confirmed verdicts, `checks` why a named check cannot take a lesson,
        or "".
        """
        found = [checks[name] for name in dict.fromkeys(row.skill for row in self.lessons) if checks[name]]
        counts = Counter(row.skill for row in self.lessons)
        found.extend(f"{count} lessons for one check; combine them: {name!r}"
                     for name, count in counts.items() if count > 1)
        found.extend(
            f"the lesson for {row.skill!r} cites what this run did not confirm: {', '.join(unconfirmed)}"
            for row in self.lessons if (unconfirmed := sorted(set(row.check_ids) - set(confirmed))))
        return tuple(found)


class SkillGrowthArtifact(SkillGrowth):
    """The lessons as the run keeps them."""

    version: Literal[2] = 2
    run_id: str


class ClosePayload(_ClosedModel):
    cleanup: artifact_models.CleanupReport
    skill_growth: SkillGrowth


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
    required_change: Said = Field(description="The change to the text that would answer this defect.")
    quote: str = ""


class SkillAuditPayload(_ClosedModel):
    """One auditor's ruling on one new text of a check.

    `reject` carries the defects that produced it; `accept` carries none, because a defect the auditor states and
    accepts anyway is a ruling nobody can act on.
    """

    #: Members as a `Literal`, for `ValidationOutcome.outcome`'s reason.
    verdict: Literal[SkillAuditVerdict.ACCEPT, SkillAuditVerdict.REJECT]
    reason: Said
    #: Stated in every ruling, so a rejection cannot leave out what it found.
    defects: list[SkillAuditDefect] = Field(
        description="On `reject`, what rejected the text. On `accept`, empty: a defect is fixed or it rejects.")

    @model_validator(mode="after")
    def _a_rejection_names_what_it_found(self):
        if self.verdict == SkillAuditVerdict.REJECT and not self.defects:
            raise ValueError("`reject` names no defect")
        if self.verdict == SkillAuditVerdict.ACCEPT and self.defects:
            raise ValueError("`accept` carries defects")
        return self


class QueueReviewPayload(_ClosedModel):
    questions: list[queue_review_models.QuestionRuling] = Field(
        description="One row for each question the packet gives.")
    verdicts: list[queue_review_models.VerdictRuling] = Field(description="One row for each verdict in `verdicts`.")

    @model_validator(mode="after")
    def _answers_what_it_was_given(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is None:
            return self
        faults = queue_review_models.review_faults(
            self, facts.recorded_results, questions=[row.question for row in facts.handed("questions") or ()],
            verdicts=[row.verdict_id for row in facts.handed("verdicts") or ()],
            job_id=facts.packet.identity.job_id)
        if faults:
            raise ValueError("; ".join(faults))
        return self


class RepairPayload(_ClosedModel):
    repair_result: workflow_models.SuccessfulRepairResult | None = Field(
        default=None, description="The staged candidates. Required on `completed`.")
    repair_terminal_issue: workflow_models.RepairTerminalIssue | None = Field(
        default=None, description="Why the artifact cannot be repaired. Required on `failed`, unless every "
        "`tool_growth` row is `not-attempted-on-tier`.")


class ResearchPayload(_ClosedModel):
    """What the research found, resting on `evidence_seqs`, on `evidence_files` or on both."""

    summary: str
    evidence_seqs: CitedSeqs | None = None
    evidence_files: list[str] = Field(
        default_factory=list, description="Files inside the run's directory, by their paths relative to it.")

    @model_validator(mode="after")
    def _rests_on_evidence(self, info: ValidationInfo):
        if not self.evidence_seqs and not self.evidence_files:
            raise ValueError("neither `evidence_seqs` nor `evidence_files` names any evidence")
        facts = answer_facts(info)
        if facts is not None and (absent := [name for name in self.evidence_files if not facts.holds_file(name)]):
            raise ValueError(f"`evidence_files` names no file inside the run: {absent}")
        return self


_OUTCOME = (
    "`completed`: the work is done, the payload carries it, and every validation requirement marked `required` is "
    "`passed`. `failed`: it is not, and `detail` says why. "
)


class _AgentExecutionResult(_ClosedModel):
    schema_version: Literal[1] = 1
    run_id: str
    job_id: str
    attempt: int = Field(ge=1)
    outcome: AgentOutcome = Field(description=_OUTCOME)
    operation: DelegatedOperationRequest | SessionWait | None = Field(
        default=None, description="What a `waiting` result waits for; no other outcome states it. A `waiting` result "
        "has `payload: null` and no `new_jobs`, `scope_relations`, `host_packages` or `tool_growth`.",
    )
    detail: str = Field(default="", description="What was done and found, in short. Never blank on `failed`. "
                        "Every line of `authority.degradation_caveats` stands word for word here or in the payload.")
    validation_requirements: list[ValidationOutcome] = Field(
        default_factory=list, description="One row for each entry of the assignment's `validation_requirements`; "
        "`not-observed` for one this result does not settle yet.",
    )
    host_packages: list[PackageName] = Field(
        default_factory=list, max_length=MAX_PACKAGES,
        description="Packages the host is asked to install before this job is tried again: "
        "exactly those of the `named-not-supplied` rows of `tool_growth` that `tool_growth_history` does not hold yet. "
        "Empty on `completed`.",
    )
    tool_growth: AgentToolGrowth | None = Field(
        default=None, description="Rows for tools this session missed. `named-not-supplied`: asked for in "
        "`host_packages` now, or already in `tool_growth_history`. `installed`: in that history before, and working "
        "now. `not-attempted-on-tier`: the assignment's own rules forbid the tool; new, and never beside "
        "`host_packages`.",
    )
    new_jobs: list[AgentNewJob] = Field(default_factory=list, description="Empty on `failed`.")
    scope_relations: list[AgentScopeRelation] = Field(default_factory=list, description="Empty on `failed`.")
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

    @property
    def publishes_nothing(self) -> bool:
        return self.payload is None

    @model_validator(mode="after")
    def _fits_its_outcome(self, info: ValidationInfo):
        faults = [*self._handover_faults(), *self._outcome_faults(answer_facts(info))]
        if self.outcome != AgentOutcome.WAITING:
            faults += _tool_faults(self.host_packages, self.tool_growth, answer_facts(info))
            faults += self._assignment_faults(answer_facts(info))
        if faults:
            raise ValueError(f"`{self.outcome}` " + "; ".join(faults))
        return self

    def _handover_faults(self):
        if self.outcome != AgentOutcome.WAITING:
            return ["states an `operation`"] if self.operation is not None else []
        return [
            *([] if self.operation is not None else ["states no `operation`"]),
            *([] if self.publishes_nothing else ["carries a payload"]),
            *self._carried("new_jobs", "scope_relations", "host_packages", "tool_growth"),
        ]

    def _outcome_faults(self, facts):
        """What a settling outcome lacks or may not carry."""
        if self.outcome == AgentOutcome.FAILED:
            return [*([] if self.detail.strip() else ["has a blank `detail`"]),
                    *self._carried("new_jobs", "scope_relations")]
        if self.outcome != AgentOutcome.COMPLETED:
            return []
        required = {row.id for row in _assigned_requirements(facts) if row.required}
        return [
            *([] if self.payload is not None else ["carries no payload"]),
            *self._carried("host_packages"),
            *(f"leaves the required validation {row.id!r} at `{row.outcome}`" for row in self.validation_requirements
              if row.id in required and row.outcome != RequirementOutcome.PASSED),
        ]

    def _assignment_faults(self, facts):
        """What the assignment asked every settled answer to state and this one does not."""
        if facts is None:
            return []
        assigned = sorted(row.id for row in _assigned_requirements(facts))
        returned = sorted(row.id for row in self.validation_requirements)
        texts = tuple(_texts(self.model_dump(mode="json")))
        return [
            *([] if assigned == returned else [
                f"needs one `validation_requirements` row for each assigned id and no other: assigned {assigned}, "
                f"returned {returned}"]),
            *(f"leaves out the degradation caveat {caveat!r}" for caveat in facts.packet.authority.degradation_caveats
              if not any(caveat in text for text in texts)),
        ]

    def _carried(self, *names):
        return [f"carries `{name}`" for name in names if getattr(self, name)]


def _assigned_requirements(facts):
    return facts.packet.assignment.validation_requirements if facts else ()


def _texts(value: Any) -> Iterator[str]:
    """Every text inside a dumped answer."""
    if isinstance(value, str):
        yield value
    for part in value.values() if isinstance(value, Mapping) else value if isinstance(value, list) else ():
        yield from _texts(part)


def _tool_faults(requested, growth, facts):
    """What contradicts the tools this job reported before, or one of this answer's lists the other."""
    rows = growth.tools if growth else []
    known = {(row.binary, row.package) for artifact in facts.packet.tool_growth_history for row in artifact.tools
             } if facts else set()
    faults = []
    asked = {row.package for row in rows
             if row.outcome == ToolOutcome.NAMED_NOT_SUPPLIED and (row.binary, row.package) not in known}
    if facts is not None and set(requested) != asked:
        faults.append(f"asks for {sorted(set(requested))} in `host_packages`, while the new `named-not-supplied` rows "
                      f"name {sorted(asked)}")
    for row in rows:
        installed, barred = (row.outcome == outcome for outcome in (
            ToolOutcome.INSTALLED, ToolOutcome.NOT_ATTEMPTED_ON_TIER))
        if facts is not None and installed and (row.binary, row.package) not in known:
            faults.append(f"states {row.binary!r} as `installed`, and `tool_growth_history` does not hold it")
        if any((binary == row.binary) != (package == row.package) for binary, package in known):
            faults.append(f"pairs {row.binary!r} with {row.package!r}, unlike `tool_growth_history`")
        if barred and (requested or (row.binary, row.package) in known):
            faults.append(f"states {row.binary!r} as `{row.outcome}` beside a request for a package")
    return faults


class _SettledResult(_AgentExecutionResult):
    """The result of a contract whose failed attempt leaves nothing to record."""

    outcome: AgentOutcome = Field(description=_OUTCOME + "A `failed` result has `payload: null`.")

    @model_validator(mode="after")
    def _failed_publishes_nothing(self):
        if self.outcome == AgentOutcome.FAILED and not self.publishes_nothing:
            raise ValueError("`failed` carries a payload")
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


class ReconResult(_SettledResult):
    payload: ReconPayload | None


class _PreparationResult(_AgentExecutionResult):
    """The result of a job whose failed attempt still records what it created."""

    @model_validator(mode="after")
    def _leaves_the_run_prepared(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is None or self.outcome != AgentOutcome.COMPLETED:
            return self
        merged = facts.runbook.merged_with(self.payload.runbook)
        if faults := [*self._unprepared(facts), *merged.problems_when_prepared(
                env_rules=facts.packet.authority.env_rules, dependencies=self._dependencies(facts),
                is_cleanup_document=facts.is_reviewed_document)]:
            raise ValueError("; ".join(faults))
        return self

    def _unprepared(self, _facts) -> list[str]:
        """What this contract's own assignment still lacks."""
        return []

    def _dependencies(self, _facts) -> list[target_context_models.DependencyReference]:
        """The dependencies this contract answers for."""
        return []


class AccountProvisionResultEnvelope(_PreparationResult):
    outcome: AgentOutcome = Field(description=_OUTCOME + "A payload names every ref of `missing_account_refs` in a row "
                                  "of kind account, with the evidence of each usable one. `completed` has every one "
                                  "usable; `failed` that prepared nothing has `payload: null`.")
    # Provisioning can have external side effects before a later step fails.  Its validated runbook is
    # therefore an ownership/recovery record, not a claim that the job completed successfully.
    payload: AccountProvisionPayload | None

    def _unprepared(self, facts):
        usable = {row.resource for row in self.payload.runbook.of_kind(runbook_artifact_models.ResourceKind.ACCOUNT)
                  if row.usable}
        return [f"account {ref!r} is not usable" for ref in _assigned_accounts(facts) if ref not in usable]


class EnvironmentPreparationResult(_PreparationResult):
    outcome: AgentOutcome = Field(
        description=_OUTCOME + "`completed` has a row of kind dependency for each entry of `unmet_dependencies`, "
        "whether or not it could be brought up.")
    # See AccountProvisionResultEnvelope: losing a partially-created resource would make cleanup unsafe.
    payload: EnvironmentPreparationPayload | None

    def _dependencies(self, facts):
        return list(facts.handed("unmet_dependencies") or ())

    def _unprepared(self, facts):
        return [f"dependency {row.resource!r}: {fault}"
                for row in self.payload.runbook.of_kind(runbook_artifact_models.ResourceKind.DEPENDENCY)
                if row.usable and row.alive_command and (fault := facts.serving_fault(row))]


class ChangeAnalysisResult(_SettledResult):
    payload: ChangeAnalysisPayload | None


class CheckResult(_SettledResult):
    payload: CheckPayload | None


class DiscoveryResult(_SettledResult):
    payload: DiscoveryPayload | None


class VerifyResult(_SettledResult):
    payload: VerifyPayload | None


class ProdvalResult(_SettledResult):
    payload: ProdvalPayload | None


class RetestResult(_SettledResult):
    payload: RetestPayload | None


class CuratedReportResult(_SettledResult):
    payload: CuratedReportPayload | None


class InconclusiveReportResult(_SettledResult):
    payload: InconclusiveReportPayload | None


class CloseResult(_AgentExecutionResult):
    outcome: AgentOutcome = Field(
        description=_OUTCOME + "Both carry `cleanup` and `skill_growth`. `completed` has an outcome for every resource "
        "in `cleanup`, `unverified` among them, and none is `failed`.")
    payload: ClosePayload | None

    @model_validator(mode="after")
    def _cleanup_matches_outcome(self):
        if self.outcome == AgentOutcome.WAITING:
            return self
        if self.payload is None:
            raise ValueError("it carries no `cleanup` and `skill_growth`")
        # One direction only: a close may fail for a reason its cleanup does not show — a tool it must ask
        # the host for, the execution contract's other refusals — so complete cleanup does not force
        # `completed`; incomplete cleanup does forbid it.
        if self.outcome == AgentOutcome.COMPLETED and not self.payload.cleanup.complete:
            raise ValueError("`completed` leaves a resource without an outcome, or at `failed`")
        return self

    def _assignment_faults(self, facts):
        return [*super()._assignment_faults(facts),
                *(facts.closing_faults(self.payload) if facts is not None and self.payload is not None else ())]


class QueueReviewResult(_SettledResult):
    payload: QueueReviewPayload | None


class SkillAuditResult(_SettledResult):
    payload: SkillAuditPayload | None


class SkillTechnique(_ClosedModel):
    """One thing the source verdicts show to work or to mislead, and what became of it in the text."""

    technique: str = Field(min_length=1, description="What was sent or compared, and what its answer settled.")
    section: str = Field(description="The section of the text that holds it; empty when it was left out.")
    left_out: str = Field(description="The reason it was left out; empty when a section holds it.")

    @model_validator(mode="after")
    def _is_held_or_left_out(self):
        if bool(self.section.strip()) == bool(self.left_out.strip()):
            raise ValueError("it names both `section` and `left_out`, or neither")
        return self


class SkillRevisionPayload(_ClosedModel):
    """One text of a check, written from its lesson or in answer to an audit.

    `content` is the host's: the session edits the draft its packet names, because a check can be longer than
    one model answer and a revision usually changes a few lines of it, and the host reads the body from there.
    """

    content: stated_by(str) = Field(description="Differs from the draft as it was opened, unless every row of "
                                    "`techniques` was left out and no ruling or conflict waits for an answer.")
    addressed: list[Said] = Field(min_length=1, description="What the text now holds, one entry for each change.")
    techniques: list[SkillTechnique] = Field(
        description="Everything the source verdicts teach, the techniques left out included. Empty when, and only "
        "when, the packet carries no lesson.")

    @model_validator(mode="after")
    def _answers_its_lesson(self, info: ValidationInfo):
        facts = answer_facts(info)
        if facts is None:
            return self
        if fault := facts.draft_fault():
            raise ValueError(fault)
        faults = []
        if facts.handed("lesson") and not self.techniques:
            faults.append("`techniques` accounts for nothing the source verdicts of this lesson teach")
        nothing_taught = self.techniques and all(row.left_out.strip() for row in self.techniques)
        if self.content == facts.opened_draft and (
                not nothing_taught or facts.handed("ruling") or facts.handed("conflicted")):
            faults.append("the draft named by `draft_file` is unchanged")
        if faults:
            raise ValueError("; ".join(faults))
        return self


class SkillRevisionResult(_SettledResult):
    payload: SkillRevisionPayload | None


class RepairResult(_AgentExecutionResult):
    payload: RepairPayload

    @model_validator(mode="after")
    def _repair_payload_matches_outcome(self, info: ValidationInfo):
        repaired, given_up = self.payload.repair_result is not None, self.payload.repair_terminal_issue is not None
        if self.outcome == AgentOutcome.COMPLETED:
            if not repaired or given_up:
                raise ValueError("`completed` carries `repair_result` and no `repair_terminal_issue`")
            if (facts := answer_facts(info)) and (fault := facts.repair_fault(self.payload.repair_result)):
                raise ValueError(fault)
            return self
        barred = self.tool_growth and all(
            row.outcome == ToolOutcome.NOT_ATTEMPTED_ON_TIER for row in self.tool_growth.tools)
        if repaired or not (given_up or barred):
            raise ValueError("`failed` carries `repair_terminal_issue` and no `repair_result`")
        return self


class ResearchResult(_SettledResult):
    payload: ResearchPayload | None
