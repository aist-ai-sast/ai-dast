"""Typed intermediate values for agent input projection."""

from __future__ import annotations

import dataclasses
import os
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, JsonValue, SerializeAsAny, TypeAdapter, model_serializer

from dastlib.domain import check_result_models, runbook_artifact_models, target_context_models, workflow_models
from dastlib.domain.analysis_models import ProdStatus
from dastlib.domain.finding_models import FindingSeverity, ReportKind
from dastlib.domain.queue_review_models import QuestionGrounds
from dastlib.domain.workflow_models import JobStatus
from dastlib.run_folder import DECISIONS_FILE


class AgentInputBuildError(ValueError):
    """A claimed job cannot be represented by its declared execution contract."""


@dataclass(frozen=True)
class BuiltAgentInvocation:
    agent_input: str
    agent_profile: str
    result_schema: dict[str, JsonValue]
    snapshot_path: str


class AgentContextModel(BaseModel):
    #: A context is dumped into the agent packet as-is, so every field name here is a name the
    #: contract reads. No field carries an alias, in this model or in the rows it nests, so the
    #: packet's keys are the field names and there is no second spelling to configure.
    model_config = ConfigDict(frozen=True, extra="forbid")

    @classmethod
    def handed(cls, packet, name):
        """The section `name` of the context a job's `packet` was prepared with, in the type declared here.

        The one way back from a packet. The host adds sections of its own beside a contract's, and a packet
        made before an engine update may lack a newer one, so a section is read by itself and an absent one
        is None.
        """
        declared = TypeAdapter(cls.model_fields[name].annotation | None)
        return declared.validate_python(packet.prepared_context.get(name))


class ArtifactReadState(StrEnum):
    """Why a prepared-context read projected no artifact. It travels in the packet as that section's
    `status`, so a job can tell a section with nothing in it from one that could not be read."""

    ABSENT = "absent"
    DEGRADED = "degraded"


class UnreadSection(BaseModel):
    """A prepared section a read could not fill, as the packet carries it.

    Keys beside these are ignored rather than refused: a section that says it was not read is not read,
    whatever else a projection added to it.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    status: ArtifactReadState
    detail: str = Field(default="", exclude_if=lambda detail: not detail)


class PacketVerdict(check_result_models.PublishedCheckResult):
    """A recorded verdict as a job packet carries it: its current evidence, its identity, and the revision
    it was read at, which is what a result about it is published against. The host's publication history
    stays out.

    Dumped with exactly the keys it was built with, so a field the record left unset does not reach the
    agent as a blank it could read as a statement.
    """

    verdict_id: str = Field(min_length=1)
    result_revision: int = Field(ge=0)

    @classmethod
    def of(cls, record: check_result_models.PublishedCheckResult, *, without=()) -> PacketVerdict:
        """`record` as a packet shows it, less the fields named in `without`."""
        return cls.model_validate({
            **record.model_dump(mode="json", exclude_unset=True, exclude={"publication", *without}),
            "verdict_id": record.identity,
            "result_revision": record.revision,
        })

    @model_serializer(mode="wrap")
    def _only_the_keys_it_was_built_with(self, write: Any) -> dict:
        return {key: value for key, value in write(self).items() if key in self.model_fields_set}


class DecisionEvidence(AgentContextModel):
    """What decided a verdict: the trace it was published with, and the activity rows it cites."""

    decision: dict[str, JsonValue] | None
    evidence: tuple[dict[str, JsonValue], ...]


class DecidedVerdict(AgentContextModel):
    """A verdict and what its verification decided about it, which corrects the verdict where the two differ."""

    verdict: PacketVerdict
    decision: dict[str, JsonValue] | None


class VerdictEvidence(AgentContextModel):
    """A verdict and the activity rows it cites."""

    verdict: PacketVerdict
    evidence: tuple[dict[str, JsonValue], ...]


class AuthProjection(AgentContextModel):
    methods: tuple[dict[str, JsonValue], ...]
    credentials_store: str
    missing_account_refs: tuple[str, ...]


@dataclass(frozen=True)
class ProjectionData:
    context: AgentContextModel
    #: Methodology text for a contract whose skill takes no arguments.
    methodology: dict[str, str] = dataclasses.field(default_factory=dict)
    #: Skill invocations with their declared arguments substituted.
    invocation: tuple[str, ...] = ()
    #: Requested target fields; `None` selects the contract's full allowed set.
    context_fields: tuple[str, ...] | None = None


class RunbookInstructions(AgentContextModel):
    records: dict[str, JsonValue]
    documents: tuple[str, ...]


class PreparedResources(AgentContextModel):
    """The run's prepared resources and values, read from the one canonical ``RunbookArtifact`` owner."""

    #: `PreparedResource` rows for a job that prepares, `ResourceState` rows for every other.
    resources: tuple[SerializeAsAny[runbook_artifact_models.ResourceState], ...] = ()
    values: dict[str, str] = Field(default_factory=dict)
    #: What a preparing job stated for later phases that belongs to no resource.
    notes: tuple[str, ...] = ()


class RecoveryActivity(AgentContextModel):
    seq: int
    command: str
    description: str
    exit_code: JsonValue
    failed: bool = False
    evidence_file: str


class RecoveryContext(AgentContextModel):
    previous_attempt: int
    refusal: JsonValue
    reconcile_external_state: bool
    activity: tuple[RecoveryActivity, ...]
    #: Distinct refusal constraints in durable order.
    refusals: tuple[workflow_models.JobRefusal, ...] = ()


class LaunchPolicyProjection(AgentContextModel):
    mode: str
    contract: str
    autonomous_policy: dict[str, JsonValue]


class ReconContext(AgentContextModel):
    recon_collection: dict[str, JsonValue]
    auth_refs: AuthProjection


class AccountContext(AgentContextModel):
    missing_account_refs: tuple[str, ...]
    provisioning_instructions: RunbookInstructions
    prepared_resources: PreparedResources


class EnvironmentContext(AgentContextModel):
    #: Rows the run declares and has not prepared.
    unmet_dependencies: tuple[target_context_models.DependencyReference, ...]
    setup_fixture_instructions: RunbookInstructions
    prepared_resources: PreparedResources
    auth_refs: AuthProjection
    recon: dict[str, JsonValue]


class SourceResearchContext(AgentContextModel):
    source_checkouts: dict[str, str] = Field(default_factory=dict)


class ChangeContext(SourceResearchContext):
    source_pin: dict[str, JsonValue]
    change_intelligence: dict[str, JsonValue]
    bounded_diff: JsonValue
    recon: dict[str, JsonValue]


class SettledVerdict(AgentContextModel):
    """One verdict this run recorded, by its address and status; its reasoning stays in `check_results.json`."""

    verdict_id: str
    target: str
    item: str
    status: str
    check_id: str


class InFlightCheck(AgentContextModel):
    """One check already open this run, so its question is not proposed or asked again."""

    job_id: str
    status: JobStatus
    skill: str
    scope: tuple[str, ...]
    objective: str


class CheckOverlap(AgentContextModel):
    """Bounded hints: the verdicts a queue review named for this check, and what is recorded or open on its assets.

    A hint, not a duplicate filter: a shared account, file, skill or label does not make two
    investigations the same question, and an absent hint does not prove absence.
    """

    #: The verdicts the queue review found closest to this question, on whatever host.
    related: tuple[SettledVerdict, ...] = ()
    recorded: tuple[SettledVerdict, ...] = ()
    recorded_total: int = 0
    in_flight: tuple[InFlightCheck, ...] = ()
    in_flight_total: int = 0
    recorded_artifact: str = "check_results.json"
    queue_artifact: str = "work/jobs.json"


class CheckContext(AgentContextModel):
    prepared_resources: PreparedResources
    exact_assignment: dict[str, JsonValue]
    #: Job-owned callback state distinguishes no interaction from no listener.
    callback: dict[str, JsonValue]
    recon: dict[str, JsonValue]
    change: dict[str, JsonValue]
    discovery: dict[str, JsonValue]
    #: What this run already recorded or has open that bears on this check.
    overlap: CheckOverlap = Field(default_factory=CheckOverlap)


class RecordedFindingEvidence(DecisionEvidence):
    """The verdict a finding was recorded by, with what decided it."""

    verdict: PacketVerdict


class ProductionContext(AgentContextModel):
    """Where production is and how to sign in there, for a re-test that prepared another place."""

    #: Production's address of each asset.
    addresses: dict[str, str]
    auth_methods: tuple[JsonValue, ...]
    account_refs: tuple[str, ...]


class RetestContext(SourceResearchContext):
    prepared_resources: PreparedResources
    #: The finding as reported.
    finding: dict[str, JsonValue]
    #: Where the requester says to check it; empty leaves it to the finding.
    addresses: tuple[str, ...]
    #: Where the defect is: a part of the target, a dependency, or a host beside them. Empty when no run named it.
    asset: str
    #: Where that is served now. Empty when the requester named `addresses`, and for a dependency no address reaches or
    #: that was not brought up: `prepared_resources` has it under the name `asset` gives.
    served_at: str
    #: Absent when what the finding is about has no production, or the run re-tests it there.
    production: ProductionContext | None
    note: str
    callback: dict[str, JsonValue]
    #: Absent for a finding this host's run history does not hold.
    original: RecordedFindingEvidence | None


class DiscoveryContext(SourceResearchContext):
    prepared_resources: PreparedResources
    worklist: tuple[dict[str, JsonValue], ...]
    skill_catalog: tuple[dict[str, JsonValue], ...]
    recon: dict[str, JsonValue]
    change: dict[str, JsonValue]
    recorded_results: tuple[SettledVerdict, ...]
    #: Open check jobs prevent a lead already in progress from being proposed again.
    in_flight: tuple[InFlightCheck, ...]


class VerifyContext(AgentContextModel):
    prepared_resources: PreparedResources
    candidate: PacketVerdict
    decision_evidence: DecisionEvidence
    tracker: dict[str, JsonValue]
    discovery_origin: dict[str, JsonValue]
    #: The run's verdicts whose evidence stands against the candidate, for this ruling to weigh.
    refuted_by: tuple[VerdictEvidence, ...] = ()


class ProdvalContext(AgentContextModel):
    source_verdict_evidence: VerdictEvidence
    validation_asset: str


class CededToReportedVerdict(AgentContextModel):
    """A subject the reported verdict examined and left to another verdict, with the finding that reports it."""

    ceded: check_result_models.CededSubject
    #: The item of the verdict whose report carries this subject, which need not be the owner `ceded` names.
    owner_item: str


class ReceivedSubjects(AgentContextModel):
    """Subjects another verdict examined and left to the reported one, with that verdict's own evidence."""

    subjects: tuple[str, ...]
    source: VerdictEvidence
    #: What the run says about production at that verdict's own place; none when it confirmed no finding, or when
    #: its own report still states one, which the re-test is then about.
    production: ReportedProduction | None = None


class ReportedProduction(AgentContextModel):
    """What this run says about production for one finding."""

    status: ProdStatus = ""
    #: Why production is not settled, where no re-test in `validations` says it. Blank beside a blank status
    #: when the run has no production to speak of.
    reason: str = ""
    #: The production re-test with those of its cited activity rows that could be read; several re-tests settle
    #: nothing, so `status` is blank.
    validations: tuple[VerdictEvidence, ...] = ()


class ReportContext(AgentContextModel):
    report_kind: ReportKind
    #: The verdict this report is written from, without its relations: those that hold are
    #: `ceded_subjects` and `received_subjects`.
    verdict: PacketVerdict
    verification: dict[str, JsonValue] | None
    decision_trace: dict[str, JsonValue] | None
    cited_evidence: JsonValue
    #: What the run says about production for this verdict's own finding, at its own place.
    production: ReportedProduction
    #: The status the host publishes the report with: over the verdict's own place and that of each finding this
    #: report states in another verdict's stead.
    published_production: ProdStatus = ""
    #: The severity the host publishes the report with.
    severity: FindingSeverity
    tracker: dict[str, JsonValue]
    #: Subjects another of this run's reports owns, so this one does not write them up again.
    ceded_subjects: tuple[CededToReportedVerdict, ...] = ()
    #: What this run's other verdicts left to this report, with the material each established.
    received_subjects: tuple[ReceivedSubjects, ...] = ()


class DiscoveryToolGrowth(AgentContextModel):
    discovery: dict[str, JsonValue]
    tool_growth: tuple[dict[str, JsonValue], ...]


class ReviewVerdict(AgentContextModel):
    """One recorded verdict in short; the session opens the whole with `dast verdict`."""

    verdict_id: str
    check_id: str
    target: str
    status: check_result_models.VerdictStatus
    item: str
    summary: str


class ConfirmedVerdict(ReviewVerdict):
    """A confirmed verdict with the check its session followed, "" where the work named none."""

    skill: str


class CloseContext(AgentContextModel):
    #: What this run created, still has and may remove under its rules; empty is a run with nothing to clean.
    resources: tuple[runbook_artifact_models.PreparedResource, ...]
    discovery_tool_growth: DiscoveryToolGrowth
    #: What this run confirmed.
    current_findings: tuple[ConfirmedVerdict, ...]
    skill_proposals: tuple[dict[str, JsonValue], ...]


class EarlierReview(AgentContextModel):
    """What an earlier run's review saw behind a question, for this one to confirm or replace."""

    grounds: QuestionGrounds
    obstacle: str
    reason: str


class ReviewQuestion(AgentContextModel):
    """One proposed check, as the review judges it."""

    question: str
    proposed_by: str
    skill: str
    #: Where the defect would be; `scope` says at which address it is reached.
    asset: str
    scope: tuple[str, ...]
    objective: str
    inputs: tuple[str, ...]
    #: Set on a question carried from an earlier run.
    earlier_review: EarlierReview | None = None


class QueueReviewContext(AgentContextModel):
    """The questions and verdicts one review covers, and the verdicts earlier reviews already did."""

    questions: tuple[ReviewQuestion, ...]
    verdicts: tuple[ReviewVerdict, ...]
    earlier_verdicts: tuple[ReviewVerdict, ...]


class SkillAuditContext(AgentContextModel):
    """A new text of a check, what it changes in the version it replaces, and the ruling carried into this audit."""

    skill: str
    #: What the finding taught, as the run's closing agent wrote it down.
    lesson: str
    #: The whole text, as a file.
    draft_file: str
    #: The unified diff from the version it replaces.
    changes: str
    #: The unified diff from the text of the previous ruling; empty on the first round.
    changes_since_ruling: str
    source_verdict: tuple[DecidedVerdict, ...]
    #: The author's account of what the source verdicts teach.
    techniques: list[dict[str, JsonValue]]
    previous_ruling: dict[str, JsonValue]


class SkillRevisionContext(AgentContextModel):
    """A check as the file to edit, the lesson it is to hold, and what its audit last answered."""

    skill: str
    lesson: str
    draft_file: str
    #: The draft holds two versions Git could not combine, marked where they differ.
    conflicted: bool
    #: The unified diff from the published version to the draft as it was opened.
    changes: str
    #: Empty before the first audit.
    ruling: dict[str, JsonValue]
    source_verdict: tuple[DecidedVerdict, ...]


class RepairRecord(AgentContextModel):
    """One destination a repair may write: the content it starts from, and the hash of what it replaces.

    A report that was never published starts from its writer's own source and replaces nothing.
    """

    ref: str
    current: dict[str, JsonValue]
    before_sha256: str
    #: The verdicts a decision trace explains; empty for a finding report.
    source_verdicts: tuple[PacketVerdict, ...] = ()


class RepairSource(AgentContextModel):
    description: str
    records: tuple[RepairRecord, ...]

    def reports(self) -> dict[str, dict[str, JsonValue]]:
        """The finding reports among the records, by file name; decision traces are not one."""
        return {os.path.basename(row.ref): row.current for row in self.records if row.ref != DECISIONS_FILE}


class RepairContext(AgentContextModel):
    validation_failures: tuple[str, ...]
    authoritative_source: RepairSource
    authorized_staged_destinations: tuple[str, ...]
    #: The fields of a finding report this repair may change; empty for a repair of decision traces.
    repairable_fields: tuple[str, ...]
    existing_evidence: tuple[dict[str, JsonValue], ...]


class ResearchContext(SourceResearchContext):
    recon: dict[str, JsonValue]
    change: dict[str, JsonValue]
    prepared_resources: PreparedResources
