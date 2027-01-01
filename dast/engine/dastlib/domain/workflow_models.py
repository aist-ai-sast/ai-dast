"""The workflow's own artifact models: the job ledger, and the status projected over a run.

The lifecycle fields are finite; investigative content is not. No model here declares an allow-list of
hypotheses, techniques, related assets, job purposes or validation requirements.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from dastlib.domain.authorship import AgentContractName
from dastlib.domain.domain_base import (
    ArtifactModel,
    Count,
    EvidenceSeqs,
    Flag,
    Identifier,
    OmitWhenBlank,
    Rows,
    Text,
    Texts,
    refused_fields,
)
from dastlib.domain.file_models import RelativePath
from dastlib.domain.operation_models import OwnedOperation
from dastlib.domain.plan_models import GateDegradation, SurfaceCoverage
from dastlib.domain.queue_card_fields import CardPlace, FieldKind, on_card
from dastlib.domain.queue_control_models import QueueHold, QueueReceipt, QueueState, RunAnnotation
from dastlib.domain.queue_review_models import QuestionDecision, QuestionGrounds, QuestionHistory
from dastlib.domain.target_context_models import EnvRules
from dastlib.names import is_lower_hex, is_plain_name


class JobStatus(StrEnum):
    """Every state one ledger job can hold. The sole vocabulary; readers compare against members.

    `PENDING` is queued and unclaimed, `RUNNING` is handed out, `WAITING` holds a claim while the host
    supervises a registered experiment, and `PUBLICATION_PENDING` holds one while an accepted result is
    published locally. `CANCELLED` and `DELAYED` are operator tombstones and assert no coverage.
    """

    PENDING = "pending"
    RUNNING = "running"
    WAITING = "waiting"
    PUBLICATION_PENDING = "publication_pending"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    DELAYED = "delayed"


#: Values, not members, so a refusal naming the vocabulary reads as the statuses a ledger carries.
JOB_STATUSES = tuple(status.value for status in JobStatus)
#: Holding a claim or awaiting one: work this run still owes.
OPEN_JOB_STATUSES = (
    JobStatus.PENDING, JobStatus.RUNNING, JobStatus.WAITING, JobStatus.PUBLICATION_PENDING,
)
#: Open work that occupies, or will occupy, a model session.
SESSION_OPEN_JOB_STATUSES = (JobStatus.PENDING, JobStatus.RUNNING)
#: Operator tombstones: the work is settled without a verdict and counts as uncovered.
UNCOVERED_JOB_STATUSES = (JobStatus.CANCELLED, JobStatus.DELAYED)
#: Statuses in which one claim token still holds the job; only its holder may settle it.
HELD_JOB_STATUSES = (JobStatus.RUNNING, JobStatus.WAITING, JobStatus.PUBLICATION_PENDING)
REPAIR_SCOPE = "derived-artifacts"

def is_safe_job_id(value) -> bool:
    """Whether ``value`` is a stable job id that is also safe as a file or directory name."""
    return is_plain_name(value, marks="._:-", longest=128)


class AttemptOutcome(StrEnum):
    """How one handout of a job ended, as `WorkflowJob.attempt_outcome` answers it."""

    ACCEPTED = "accepted"
    #: The handout returned a result and the job did not complete on it.
    REJECTED = "rejected"
    #: The handout ended without returning a result: stopped, interrupted, timed out or crashed.
    FAILED = "failed"
    RUNNING = "running"


class EndedAttempt(ArtifactModel):
    """How one handout ended, recorded by the store transition that made it no longer the job's current state."""

    attempt: Count = 0
    outcome: Identifier[Text] = AttemptOutcome.FAILED
class AskedAgain(ArtifactModel):
    """Why a job that ended is asked for again."""

    #: What happened since it ended: facts for the agent, never what to do about them.
    reason: Text = ""
    #: The reason is everything new, so a session that still holds the assignment needs nothing else.
    is_all_that_is_new: Flag = False


class RestartPolicy(StrEnum):
    """What a restart does to a job interrupted mid-flight."""

    REQUEUE = "requeue"
    KEEP_RUNNING = "keep-running"
    FAIL = "fail"


class UnrecoverablePolicy(StrEnum):
    """What a stage means when it failed and has nothing left to repair."""

    FAIL = "fail"
    CONTINUE = "continue"
    #: The run is unaffected: its own work neither produced this stage's effect nor depends on it, so
    #: the fault is the stage's to report and the run's verdict stays the verdict on its own work.
    UNAFFECTED = "unaffected"


#: The member values, not the members: this tuple is formatted whole into
#: `job_validation`'s refusal, and a tuple of members renders their reprs there.
RESTART_POLICIES = tuple(policy.value for policy in RestartPolicy)
AGENT_EXECUTION_VERSION = 1


class JobOrigin(StrEnum):
    """Who declared one ledger job: where the work came from, not who runs it.

    Distinct from `JobExecutor`, which answers who runs a job and shares two spellings by coincidence.
    `FLOOR` and `SCENARIO` are plan work the engine mints from the run's floor and from a scenario's own
    sections or steps; `OPERATOR` is work a person authored on a running run.
    """

    ENGINE = "engine"
    AGENT = "agent"
    SCENARIO = "scenario"
    FLOOR = "floor"
    OPERATOR = "operator"


def is_agent_proposed_check(job) -> bool:
    """Whether an agent proposed this check itself, rather than the run's plan declaring it.

    These are the leads a run admits beyond its plan, so they are what the check budget counts and
    what the budget gate refuses on. Both halves must read the same rule or the count and the refusal
    disagree, which is why this is a predicate rather than an expression written at each.
    """
    return job.origin == JobOrigin.AGENT and job.purpose == JobPurpose.CHECK and not job.plan_rows


def retry_stage_command(run_id, stage):
    """How an operator releases a stage the run holds: one its restart policy will not release by itself,
    or one that spent its retry bound.

    One spelling, because several places say it: the decision that waits on the stage, the error the
    recovery writes against it, the operator action at its bound, and the status that lists it apart from
    work the dispatcher requeues.
    """
    return f"dast workflow-retry-stage {run_id} --stage {stage} --acknowledge-possible-prior-effect"


class JobExecutor(StrEnum):
    """Who runs a job: a model session, or the engine itself."""

    AGENT = "agent"
    ENGINE = "engine"


class JobPurpose(StrEnum):
    """What kind of work a job is, coarser than its `agent_contract`.

    Two contracts can share a purpose — `verify` and `prodval` are both `VALIDATE` — so a reader
    asking what a job publishes asks its contract, and one asking what kind of work it is asks this.
    """

    CHECK = "check"
    VALIDATE = "validate"
    REPORT = "report"
    DISCOVER = "discover"
    ANALYSE = "analyse"
    TROUBLESHOOT = "troubleshoot"
    MECHANICAL = "mechanical"
    CUSTOM = "custom"


class LaunchMode(StrEnum):
    """Who performs a run's jobs.

    `ATTENDED` hands each job to the operator's own session, so the operator paces the run directly.
    `UNATTENDED` has the driver spawn a session per job and nobody is at the keyboard.
    """

    ATTENDED = "attended"
    UNATTENDED = "unattended"


@dataclass(frozen=True, slots=True)
class GrantedAuthority:
    """What a run grants every job it adds: its tier rules and the mode that admitted it. A job is stamped
    with these fields, and one declaring either differently is refused."""

    env_rules: str = ""
    launch_mode: str = ""

    def job_fields(self) -> dict[str, str]:
        """The job fields this authority sets, as a job is constructed with them."""
        return {"env_rules": self.env_rules, "launch_mode": self.launch_mode}


class DerivedQueueName(StrEnum):
    """The queues a run mints its own work into, named rather than spelled.

    `PRODVAL` is the one whose work is a production verdict, and `job_validation` decides by it whether
    a job carries a production asset. Spelled as a bare string, a misspelling at a comparison selects
    the non-production branch silently, and that reads exactly like a run that owes production nothing.

    `queue_updates.QUEUE_NAMES` is this set, and `_QUEUE_JOBS` is reconciled against it at import, so a
    member declared here without a job shape is refused rather than silently absent from minting.
    """

    VERIFY = "verify"
    PRODVAL = "prodval"
    REPORT = "report"


#: Contracts whose result publishes a verdict against a registered result slot.
VERDICT_AUTHORING_CONTRACTS = (AgentContractName.CHECK, AgentContractName.PRODVAL, AgentContractName.RETEST)

#: Contracts whose pending work an operator may cancel, delay or edit. Safety gates, setup, cleanup,
#: repair and finalization are absent: removing one would let a run report coverage it never had.
OPERATOR_EDITABLE_CONTRACTS = (
    AgentContractName.CHECK,
    AgentContractName.RETEST,
    AgentContractName.VERIFY,
    AgentContractName.PRODVAL,
    AgentContractName.REPORT,
    AgentContractName.RESEARCH,
)

#: Those an operator may offer to the target's next run. A re-test answers the request that launched its run,
#: and no later run raises it.
DEFERRABLE_CONTRACTS = tuple(name for name in OPERATOR_EDITABLE_CONTRACTS if name is not AgentContractName.RETEST)


#: Contracts that act on the world outside the run folder whatever the run's writes are allowed to touch.
STATEFUL_CONTRACTS = frozenset(
    (
        AgentContractName.ACCOUNT_PROVISION,
        AgentContractName.ENVIRONMENT_PREPARATION,
        AgentContractName.CLOSE,
    )
)

#: Contracts whose subject is what the run itself wrote: they read it and return a judgement or a body,
#: reaching no target at all. A lost attempt has nothing to reconcile, so they answer the
#: predicate below before the env rules do, which otherwise read "anything but `read-only` may have
#: written something".
READING_CONTRACTS = frozenset(
    (
        AgentContractName.SKILL_AUDIT,
        AgentContractName.SKILL_REVISION,
        AgentContractName.QUEUE_REVIEW,
    )
)

#: Contracts whose session never works a target: it writes up, audits or repairs material the run has
#: already recorded. They take no share of the run's one research reservation, so several run at once
#: up to the model-session ceiling. Listed as the exception, so a contract added later is treated as
#: investigating until someone says otherwise.
NON_INVESTIGATING_CONTRACTS = frozenset(
    (
        AgentContractName.REPORT,
        AgentContractName.REPAIR,
        AgentContractName.SKILL_AUDIT,
        AgentContractName.SKILL_REVISION,
        AgentContractName.QUEUE_REVIEW,
    )
)


def needs_research_reservation(agent_contract) -> bool:
    """Whether a job under this contract must hold the run's one research environment.

    Every investigating session can reach the stand and the shared out-of-band channel, so two at
    once make either one's evidence unattributable. Writing up a finding reaches neither.
    """
    return agent_contract not in NON_INVESTIGATING_CONTRACTS


def holds_research_reservation(job) -> bool:
    """Whether this ROW is one of the sessions the run's one research environment admits.

    Both halves, because the contract alone does not answer it: mechanical work leaves
    `agent_contract` at its zero value, and the predicate above reads an unset contract as
    investigating — it is an exception list, so anything unnamed is. Every reader of "who holds the
    reservation" asks this rather than composing the two itself; a reader that composed only one half
    counted an engine stage as an investigating session.
    """
    return job.executor == JobExecutor.AGENT and needs_research_reservation(job.agent_contract)


def occupies_research_environment(job) -> bool:
    """Whether this row holds the run's one research environment now: claimed, or due to resume the operation
    the host ran for it. The claim path admits no second one, so at most one row of a run answers true."""
    return holds_research_reservation(job) and (
        job.status in HELD_JOB_STATUSES or (job.status == JobStatus.PENDING and job.attempt in job.delegated_attempts)
    )


def running_agent_jobs(jobs):
    """The model sessions in flight among these rows, which is what the session ceiling counts.

    A different question from `holds_research_reservation`: every agent session spends a session,
    and only an investigating one spends the reservation. Stated once because three readers ask it —
    the claim path, the queue view and the dispatcher — and a ceiling three readers each count for
    themselves is one number with three meanings.
    """
    return [row for row in jobs
            if row.executor == JobExecutor.AGENT and row.status == JobStatus.RUNNING]


def concurrency_key_held(job, running) -> bool:
    """Whether one of these running jobs holds the opaque key under which this job may not overlap another."""
    return bool(job.concurrency_key) and any(row.concurrency_key == job.concurrency_key for row in running)


class CoreJob(StrEnum):
    """The ids of the agent jobs every run may owe, which `engine_jobs.CORE_JOBS` declares."""

    ACCOUNT_PROVISION = "phase-1-provision-accounts"
    ENVIRONMENT_PREPARATION = "phase-3-environment-preparation"
    DISCOVERY = "phase-6-discovery"
    SKILL_GROWTH = "phase-9-skill-growth"


class OutputKind(StrEnum):
    """The addressed forms a job's declared output or a scenario step's completion takes:
    `<kind>:<value>`. Any other output is a bare token its result acknowledges."""

    ARTIFACT = "artifact"
    RUN_STATE = "run-state"
    VERDICTS = "verdicts"

    def of(self, value) -> str:
        """The address of `value` in this form."""
        return f"{self}:{value}"

    @classmethod
    def split(cls, address) -> tuple[OutputKind | None, str]:
        """An address as its kind and value, or `(None, address)` for one in no addressed form."""
        kind, separator, value = str(address).partition(":")
        if separator and kind in set(cls):
            return cls(kind), value
        return None, str(address)


class RequiredOutput(StrEnum):
    """The outputs a job declares whose owner the engine reads to settle it."""

    VERDICTS_INPUTS = OutputKind.VERDICTS.of("inputs")
    VERIFICATION_INPUTS = "verification:inputs"
    PROD_VALIDATION_INPUTS = "prod-validation:inputs"
    FINDINGS_INPUTS = "findings:inputs"
    TRACKER_RECORD_INPUTS = "tracker-record:inputs"


def may_have_external_side_effects(agent_contract, env_rules, required_outputs=()):
    """Whether a lost attempt must reconcile externally observable state before retrying."""
    if agent_contract in READING_CONTRACTS:
        return False
    return (
        agent_contract in STATEFUL_CONTRACTS
        or env_rules != EnvRules.READ_ONLY
        or (
            agent_contract == AgentContractName.REPORT
            and RequiredOutput.TRACKER_RECORD_INPUTS in required_outputs
        )
    )


#: The fields the workflow itself sets as it moves a job, as opposed to the fields its author declared.
#: One list because two callers ask the same question of it: what an agent is not handed in a work order,
#: and what is not part of "is this re-add the same work".
LIFECYCLE_FIELDS = (
    "status",
    "attempt",
    "failed_attempts",
    "futile_attempts",
    "ended_attempts",
    "raised_for",
    "asked_again",
    "answers_again",
    "not_before",
    "publication_failures",
    "operations",
    "wave",
    "session_attempt",
    "claimed_by",
    "claim_token",
    "claimed_at",
    "updated_at",
    "result_ref",
    "error_ref",
    "restart_blocked",
    "disposition",
    "disposition_reason",
)


class WorkflowOperation(StrEnum):
    """What a workflow event says happened. The operator's event stream and the metrics counter both
    bucket on this name, so a misspelling is a row that silently leaves every bucket."""

    ADDED = "added"
    CLAIMED = "claimed"
    COMPLETED = "completed"
    PUBLICATION_PENDING = "publication-pending"
    PUBLICATION_INTENT = "publication-intent"
    FAILED = "failed"
    REQUEUED = "requeued"
    RECOVERED = "recovered"
    REJECTED = "rejected"
    STAGE_STARTED = "stage-started"
    STAGE_PROGRESS = "stage-progress"
    STAGE_COMPLETED = "stage-completed"
    STAGE_FAILED = "stage-failed"
    STAGE_DEGRADED = "stage-degraded"
    BOOTSTRAP_RESOLVED = "bootstrap-resolved"
    CONNECTION_READY = "connection-ready"
    GATE_WAITING = "gate-waiting"
    BOOTSTRAP_FAILED = "bootstrap-failed"
    BOOTSTRAP_READY = "bootstrap-ready"
    BOOTSTRAP_RELEASE_FAILED = "bootstrap-release-failed"
    BOOTSTRAP_OUTCOME = "bootstrap-outcome"
    DISPATCH_DECISION = "dispatch-decision"
    OPERATION_WAIT = "operation-wait"
    #: Something the remaining work needs stopped answering, or answers again.
    RUN_CONDITION = "run-condition"
    OPERATION_COMPLETED = "operation-completed"
    AGENT_RESULT_NORMALIZED = "agent-result-normalized"
    #: An agent's answer was returned to it with the reason, whether or not it then corrected it.
    AGENT_RESULT_REFUSED = "agent-result-refused"
    REPAIR_PUBLISHED = "repair-published"
    TERMINAL_ISSUE = "terminal-issue"
    #: The finalizer filed the run's terminal verdict; work completed after it is what can outgrow it.
    RUN_FILED = "run-filed"
    TERMINAL_ISSUE_STORAGE_FAILED = "terminal-issue-storage-failed"
    ADMISSION_REJECTED = "admission-rejected"
    SCOPE_ADMITTED = "scope-admitted"
    QUEUE_CONTROL = "queue-control"
    VERDICT_RECORDED = "verdict-recorded"
    VERDICT_UPDATED = "verdict-updated"
    VERIFICATION_RECORDED = "verification-recorded"
    FINDING_STORED = "finding-stored"
    SKILL_AUDIT_RECORDED = "skill-audit-recorded"
    SKILL_REVISION_RECORDED = "skill-revision-recorded"
    #: A proposed check joined the questions the next queue review reads.
    QUESTION_WAITING = "question-waiting"
    QUEUE_REVIEWED = "queue-reviewed"
    #: An operator tombstone: the job settled without coverage. `store_control._DISPOSITIONS` pairs each
    #: with the `JobStatus` the job is left in.
    CANCELLED = "cancelled"
    DELAYED = "delayed"


class OperatorClassification(StrEnum):
    """Why a run handed this work to a person, which is how an operator sorts the queue."""

    ENGINE_DEFECT = "engine_defect"
    CONTRACT_DEFECT = "contract_defect"
    AUTHORITY_REQUIRED = "authority_required"
    EVIDENCE_CORRUPT = "evidence_corrupt"
    INFRASTRUCTURE = "infrastructure"
    DELIVERY = "delivery"
    TEARDOWN = "teardown"
    OPERATOR_STOP = "operator_stop"


class OperatorImpact(StrEnum):
    """What the run owes because of it, which is how an operator sizes the consequence."""

    COVERAGE = "coverage"
    FINDINGS = "findings"
    AUDIT = "audit"
    DELIVERY = "delivery"
    CLEANUP = "cleanup"
    SOURCE = "source"
    NONE = "none"


#: The part of the operator vocabulary a repair agent may claim in its terminal diagnosis.
REPAIR_CLASSIFICATIONS = (OperatorClassification.ENGINE_DEFECT, OperatorClassification.CONTRACT_DEFECT)
REPAIR_IMPACTS = (OperatorImpact.AUDIT, OperatorImpact.DELIVERY, OperatorImpact.FINDINGS, OperatorImpact.SOURCE)


class EventLevel(StrEnum):
    """How loudly one workflow event reaches the operator."""

    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"


WORKFLOW_OPERATIONS = tuple(operation.value for operation in WorkflowOperation)


class SettlementOutcome(StrEnum):
    """The `outcome` a job result file records for work the engine performed itself — a stage, a scenario
    step, a wave barrier — and for a repair's publication manifest.

    The other vocabulary that field carries is `AgentOutcome`, which an agent session's result records.
    """

    SETTLED = "settled"
    FAILED = "failed"
    WAITING_GATE = "waiting-gate"


class AgentOutcome(StrEnum):
    """How one agent session ended.

    `WAITING` is not terminal: the session registers an experiment for the host to run and is
    continued once with its result. The other two settle the attempt.
    """

    COMPLETED = "completed"
    FAILED = "failed"
    WAITING = "waiting"


#: What a repair publication's `before_sha256` says for a destination that does not exist yet.
ABSENT_DESTINATION = "absent"


class RepairResultInvalid(ValueError):
    """A repair job result does not satisfy the workflow-ledger contract."""


class FinalizationKind(StrEnum):
    """The one word a finalization record's `kind` may carry."""

    FINALIZED = "FINALIZED"


class FinalizationRecord(BaseModel):
    """What `workflow-finalize` publishes about a run it settled."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    kind: FinalizationKind = FinalizationKind.FINALIZED
    complete: bool = True
    status: str
    terminal_outcome: dict = Field(default_factory=dict)
    superseded_outcomes: list = Field(default_factory=list)
    operations: dict = Field(default_factory=dict)


def _content_hash(value: str) -> str:
    if value != ABSENT_DESTINATION and not is_lower_hex(value, 64):
        raise ValueError(f"must be a lowercase sha256 or {ABSENT_DESTINATION!r}")
    return value


def _trimmed_text(limit: int) -> AfterValidator:
    """Text trimmed and held to `limit` characters.

    A validator rather than a schema length, because an agent's result schema is generated from these
    models and must not carry a constraint the model's transport does not honour.
    """
    def trimmed(value: str) -> str:
        text = value.strip()
        if not text or len(text) > limit:
            raise ValueError(f"must contain 1..{limit} characters")
        return text

    return AfterValidator(trimmed)


class RepairPublication(BaseModel):
    """One engine-authorized staged artifact named by a repair result."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    staged_path: RelativePath = Field(
        description="The candidate's path relative to `$DAST_REPAIR_STAGING`, never absolute.")
    destination: RelativePath = Field(
        description="The authorized destination, exactly as `authorized_staged_destinations` names it.")
    before_sha256: Annotated[str, AfterValidator(_content_hash)] = Field(
        description="The `before_sha256` of this destination's record in `authoritative_source`, copied unchanged.")
    reason: Annotated[str, _trimmed_text(500)] = Field(
        description="What the candidate corrects, in at most 500 characters.")


class SuccessfulRepairResult(BaseModel):
    """What a repair hands in: the candidates it staged, each for one authorized destination."""

    model_config = ConfigDict(extra="forbid")

    outcome: Literal[SettlementOutcome.SETTLED]
    repair_publications: list[RepairPublication] = Field(
        min_length=1, description="One row for each of `authorized_staged_destinations`, and no other.")


class CommittedPublication(BaseModel):
    """What one repair publication changed at its destination."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    destination: str
    before_sha256: str
    after_sha256: str
    diff: str
    reason: str


class RepairCommit(BaseModel):
    """The host's record that a repair's candidates were published."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: Literal[1]
    committed_at: str
    publications: tuple[CommittedPublication, ...]


class RepairWork(BaseModel):
    """What a failed mechanical stage asks its repair job to do, as the stage's `failure_work` states it.

    Only these fields are the stage's to state; the repair job's lifecycle and authority are the engine's.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    purpose: JobPurpose
    objective: str
    inputs: tuple[str, ...]
    #: What the stage's owner allows a repair to rewrite; empty when nothing of the failure can be repaired.
    destinations: tuple[str, ...]


def authorized_repair(job, result) -> SuccessfulRepairResult:
    """A repair's result as its model, refused unless it publishes exactly what the engine authorized for `job`."""
    try:
        repaired = SuccessfulRepairResult.model_validate(result)
    except ValidationError as error:
        # Named by field and rule: the refused value is the agent's own text.
        raise RepairResultInvalid(refused_fields(error, "repair result")) from error
    refuse_unauthorized_publications(job, repaired.repair_publications)
    return repaired


def refuse_unauthorized_publications(job, publications) -> None:
    authorized = sorted(str(value) for value in getattr(job, "repair_destinations", ()) if value)
    if not authorized or sorted(row.destination for row in publications) != authorized:
        raise RepairResultInvalid(
            f"a repair publishes each engine-authorized destination once, and nothing else: {authorized}")


#: One sentence of a repair's diagnosis, within what the operator action it becomes holds.
_DiagnosisSentence = Annotated[str, _trimmed_text(2_000)]


class RepairTerminalIssue(BaseModel):
    """A failed repair's diagnosis of a defect outside its authority, which a person settles.

    The one validator of that diagnosis: the agent's result schema, the failure the store records and
    the operator action recorded from it all read this model.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    classification: Literal[*REPAIR_CLASSIFICATIONS]
    impact: Literal[*REPAIR_IMPACTS]
    error: _DiagnosisSentence
    action: _DiagnosisSentence
    authority_boundary: _DiagnosisSentence


class EstateDisposition(StrEnum):
    """What the tool estate review does with one tool row a session reported."""

    PROPOSE = "propose"
    ALREADY_PINNED = "already-pinned"


@dataclass(frozen=True)
class ToolEstateAssessment:
    """One tool a session lacked, and what the estate review proposes for it; a closing job's result carries
    every row."""

    job_id: str
    binary: str
    package: str
    needed_for: str
    proposal: str
    disposition: EstateDisposition
    reason: str


#: Either outcome vocabulary a job result records: an agent session's, or the engine's own settlement's.
ResultOutcome = AgentOutcome | SettlementOutcome


class _JobResult(BaseModel):
    """The one file a job's result is written to, as the field each settling site states.

    Every field is optional because each site states a different part of it. A field nobody set is absent
    from the file, so a site's result keeps the keys it states and no other.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    def written(self) -> dict[str, Any]:
        """The mapping this result is written as: only the fields a settling site set."""
        return self.model_dump(mode="json", exclude_unset=True)


class JobSettlement(_JobResult):
    """What a job that settled — or whose accepted answer is pending publication — records as its result.

    `agent_publication` and `publication_intent` are what the host already accepted for the job, carried
    across a later turn's result; `repair_commit` is written only by the host's repair publication.
    """

    outcome: ResultOutcome | None = None
    detail: str | None = None
    outputs: list[str] | None = None
    ok: bool | None = None
    wave: int | None = None
    validation_requirements: list[ValidationRequirement] | None = None
    domain_refs: list[str] | None = None
    tool_growth: list[ToolEstateAssessment] | None = None
    operator_objective_result: dict[str, Any] | None = None
    repair_publications: list[RepairPublication] | None = None
    repair_commit: RepairCommit | None = None
    agent_publication: dict[str, Any] | None = None
    publication_intent: dict[str, str] | None = None


class JobFailure(_JobResult):
    """What a failed handout records as its result.

    `execution_failure` marks a session or process that failed rather than the work, and `recovery` the
    command that releases a claim found stale. `agent_publication` is the accepted answer a failed local
    publication retains; `repair_terminal_issue` is a repair's diagnosis, and stands alone.
    """

    outcome: ResultOutcome | None = None
    detail: str | None = None
    error: str | None = None
    outputs: list[str] | None = None
    ok: bool | None = None
    blockers: list[str] | None = None
    tool_growth: list[ToolEstateAssessment] | None = None
    host_packages: list[str] | None = None
    partial_domain_published: bool | None = None
    host_tool_unavailable: bool | None = None
    repair_terminal_issue: RepairTerminalIssue | None = None
    execution_failure: bool | None = None
    execution_started: bool | None = None
    recovery: str | None = None
    agent_publication: dict[str, Any] | None = None
    publication_failures: int | None = None

    @property
    def reason(self) -> str:
        """The sentence this failure gives for itself, or ``""``: what a person and the next attempt read."""
        return self.error or self.detail or ""


class PlanSummary(ArtifactModel):
    total: Count = 0
    pending: Count = 0
    running: Count = 0
    done: Count = 0
    blocked: Count = 0
    settled: Count = 0


class VerdictSummary(ArtifactModel):
    total: Count = 0
    vuln: Count = 0
    safe: Count = 0
    inconclusive: Count = 0
    not_tested: Count = 0


class FindingSummary(ArtifactModel):
    confirmed: Count = 0
    inconclusive: Count = 0


class TokenSummary(ArtifactModel):
    sessions: Count = 0
    calls: Count = 0
    input: Count = 0
    output: Count = 0
    cache_read: Count = 0
    cache_creation: Count = 0
    thinking: Count = 0
    total: Count = 0


class CompletionStatus(ArtifactModel):
    handlers_complete: Flag = False
    required_jobs_open: Count = 0
    required_jobs_failed: Count = 0
    required_jobs_uncovered: Count = 0
    active_holds: Count = 0
    #: Of the failed, the ones that will not come back on their own: their restart policy is `fail` and
    #: recovery found an effect that may already have happened. Counted apart because the two call for
    #: different things — one waits for the dispatcher, the other for a person.
    required_jobs_blocked: Count = 0
    scenario_postconditions_complete: Flag = False
    checkpoint_recorded: Flag = False
    complete: Flag = False
    reasons: Texts = []


class ValidationRequirement(ArtifactModel):
    """One caller- or agent-authored validation factor; its content is unbounded."""

    model_config = ConfigDict(frozen=False, extra="allow", populate_by_name=True)

    id: Text = ""
    objective: Text = ""
    required: Flag = True
    outcome: Text = ""
    detail: Text = ""


class RetryBound(StrEnum):
    """Which count of a job's failures reached its `RetryPolicy` bound: its futile handouts, all its
    failed handouts, or its failed local publications of an accepted answer."""

    FUTILE = "futile"
    FAILURES = "failures"
    PUBLICATION = "publication"


class RetryPolicy(ArtifactModel):
    """What restart does to an interrupted claim, and how many failed attempts the job may cost.

    Two bounds, both over handouts that ended WITHOUT a result: `max_futile_attempts` over those another
    attempt would reproduce, `max_attempts` over all of them. A handout that produced an answer spends
    neither, so a job handed out again because its answer went stale keeps its whole budget.

    An attempt counts as futile when its cause is known to reproduce, and the site that settles the attempt
    is the one that knows — so that site says so, through `store.fail`'s `repeat_is_futile`. A cause nobody
    classified is handed back, because an attempt is a whole agent session paid in full and abandoning
    work that may well settle costs more than repeating it. Naming the causes here instead would put a
    second authority over a decision the settling sites own.

    `exhausted_bound` is the one statement of the rule; every bound reader asks it — a job of its own
    handouts, and the publication retry and the repair wave of the counts they keep against the same
    `max_attempts`. The store transition that counts a job's failure to its bound makes the job terminal
    under `on_restart: fail` and records an operator action, whatever kind of job it is.
    """

    #: Kept as text, not as `RestartPolicy`, because this model is loaded from a durable ledger: a
    #: value no longer in the set must reach `job_validation`'s refusal as this engine's own error
    #: rather than as a parse failure. The members are what every comparison uses.
    on_restart: Text = RestartPolicy.REQUEUE
    max_futile_attempts: Count = 3
    max_attempts: Count = 8
    backoff_seconds: Count = 30
    max_backoff_seconds: Count = 300

    def exhausted_bound(self, *, failures: int, futile: int) -> RetryBound | None:
        """The bound ``failures`` failed handouts, ``futile`` of them reproducible, reached; `None` while
        another attempt is owed."""
        if futile >= self.max_futile_attempts:
            return RetryBound.FUTILE
        if failures >= self.max_attempts:
            return RetryBound.FAILURES
        return None

    def backoff_for(self, failures: int) -> int:
        """Seconds to withhold work after ``failures`` consecutive failures of one kind.

        The exponent is capped before the shift so a corrupted counter cannot build an
        unbounded integer on its way to being clamped.
        """
        if failures < 1:
            return 0
        return min(self.max_backoff_seconds, self.backoff_seconds * 2 ** min(failures - 1, 16))


class RepairDecisionIdentity(ArtifactModel):
    """One engine-authorized decision trace that a repair may add."""

    key: Identifier[Text] = ""
    target: Identifier[Text] = ""
    item: Identifier[Text] = ""


class WorkflowJob(ArtifactModel):
    """First-class investigative or mechanical work owned by one run.

    ``purpose``, ``objective``, validation factors and scope relations are not closed vocabularies: the
    workflow constrains lifecycle and authority, not what may be investigated.
    """

    model_config = ConfigDict(frozen=False, extra="allow", populate_by_name=True)

    #: `Identifier` throughout this model marks the values the dispatcher mints and then looks a job up
    #: by. Redaction skips them, because a replaced id addresses nothing: minting is idempotent on
    #: `job_id`, so an id altered on the way to disk reads as a row that was never declared and the same
    #: work is minted again on every pass. `objective` and the other authored prose stay redacted.
    job_id: Identifier[Text] = ""
    #: `executor`, `purpose`, `env_rules`, `origin`, `phase` and `status` stay text, as
    #: `RetryPolicy.on_restart` does, because this row is loaded from a durable ledger: a stored value
    #: outside its enum loads rather than the whole ledger failing to parse. Of these, `job_validation`
    #: refuses only a new job's `status` and `phase` outside their sets; any other unknown value compares
    #: equal to no member. Each defaults to, and every comparison uses, a member.
    executor: on_card(Identifier[Text], CardPlace.ATTEMPTS, "Run by") = JobExecutor.AGENT
    #: The closed execution contract selects one profile, input projection, result schema and applicator.
    #: It is explicit rather than inferred from purpose/phase/job id. Mechanical work leaves both fields at
    #: their zero values.
    agent_contract: on_card(
        Identifier[Text], CardPlace.ATTEMPTS, "Kind of work", kind=FieldKind.TERM, vocabulary="contract",
    ) = ""
    agent_execution_version: Count = 0
    purpose: Identifier[Text] = JobPurpose.CUSTOM
    objective: on_card(Text, CardPlace.ASSIGNMENT, "Objective") = ""
    #: Context an operator added after the work was declared. It reaches the session that runs this
    #: job beside the run's annotations, and carries no authority: it replaces no part of the
    #: assignment, which is why work bound to a plan row or a source verdict still accepts it.
    operator_note: Text = ""
    skill: Identifier[Text] = ""
    #: The bounded subjects of this work.  For a check job these are concrete execution assets; for other
    #: purposes the purpose-specific contract owns their meaning.  A derived queue job keeps the source
    #: finding's asset here for ownership/disambiguation. They are never finding lookup keys.
    scope: on_card(Identifier[Texts], CardPlace.ASSIGNMENT, "Scope") = []
    #: What check work is about, as `ResolvedTarget.asset_for` names it; `scope` says where it is reached now.
    asset: Identifier[OmitWhenBlank[Text]] = ""
    #: The concrete production asset a PRODVAL queue job executes against. It is separate from ``scope``
    #: because that field continues to own the source finding on its original asset. It is not a catalog
    #: target id, finding identity or alternate lookup selector.
    validation_asset: Identifier[Text] = ""
    env_rules: Text = ""
    launch_mode: Identifier[Text] = ""
    #: Owner-addressed inputs: plan-row ids for an engine plan check, one exact ``item`` for an agent-authored
    #: check or derived queue job, and artifact paths where that artifact's owner says so.  Consumers must not
    #: reinterpret every input as either a check id or a finding identity.
    inputs: on_card(Identifier[Texts], CardPlace.ASSIGNMENT, "Inputs") = []
    #: The plan rows this check job executes, as their ids. One entry for an ordinary row, several for rows a
    #: scenario grouped into one work unit. Non-empty is also what marks a job as addressed by the plan at all:
    #: an agent-authored check leaves it empty and is addressed by its own ``inputs`` item instead, so the two
    #: kinds cannot be told apart by ``inputs``, which carries row ids for one and an item for the other.
    plan_rows: on_card(Identifier[OmitWhenBlank[Texts]], CardPlace.ASSIGNMENT, "Plan rows") = []
    #: The plan address this job executes, as fields rather than as a sentence: `dast plan-row` takes the
    #: section and the id. `work_unit` is the scenario-defined grouping a job covers several rows under.
    plan_section: Identifier[Text] = ""
    work_unit: Identifier[Text] = ""
    #: The declared source repository check work that is not a plan row reads. A plan row states its own,
    #: which a job executing rows reads from the rows; on a target naming several repositories a check
    #: that reads source cannot bind one without it.
    repository: Identifier[Text] = ""

    def detached(self) -> WorkflowJob:
        """A validated copy, so a caller holding it cannot reach the row the ledger owns.

        Round-tripped through validation rather than `model_copy`, because the copy handed out is
        also the one every validator has had its say about.
        """
        return WorkflowJob.model_validate(self.model_dump(by_alias=True, exclude_unset=True))

    def check_targets(self, assigned_rows):
        """Concrete assets, independent of the opaque work-unit key in a grouped job's scope."""
        values = (row.target for row in assigned_rows) if self.plan_rows else self.scope
        return tuple(dict.fromkeys(str(value) for value in values))

    @property
    def exhausted_bound(self) -> RetryBound | None:
        """The retry bound this job's failed handouts reached, or `None` while another is owed."""
        return self.retry.exhausted_bound(failures=self.failed_attempts, futile=self.futile_attempts)

    def counted_against(self, bound: RetryBound) -> int:
        """How many of this job's failures count toward `bound`."""
        return {
            RetryBound.FUTILE: self.futile_attempts,
            RetryBound.FAILURES: self.failed_attempts,
            RetryBound.PUBLICATION: self.publication_failures,
        }[bound]

    @property
    def spent_its_bound(self) -> bool:
        """Failed work whose handouts reached a retry bound: terminal until a person acts on it."""
        return self.status == JobStatus.FAILED and self.exhausted_bound is not None

    @property
    def held_for_operator(self) -> bool:
        """Failed work only a person releases: its effect may already have happened, or it spent its retry bound."""
        return self.status == JobStatus.FAILED and (self.restart_blocked or self.spent_its_bound)

    @property
    def awaits_retry(self) -> bool:
        """Failed work its restart policy hands back to the dispatcher.

        Whether the run depends on the work is `required`'s to say, and it decides nothing here: work the run
        can finish without is still worth its ordinary retries.
        """
        return self.status == JobStatus.FAILED and self.retry.on_restart == RestartPolicy.REQUEUE

    def end_attempt(self, outcome: AttemptOutcome) -> None:
        """Record how the current handout ended. A handout ends once, so the first record stands."""
        if self.attempt and all(row.attempt != self.attempt for row in self.ended_attempts):
            self.ended_attempts = [*self.ended_attempts, EndedAttempt(attempt=self.attempt, outcome=outcome)]

    def ask_again(self, why: AskedAgain | None = None) -> None:
        """Return completed work to pending in the session that answered it, which is told `why`.

        Its accepted answer closed the count of failures before it, so the new question has its retries whole.
        """
        self.end_attempt(AttemptOutcome.ACCEPTED)
        self.asked_again = why
        self.status = JobStatus.PENDING
        self.failed_attempts = self.futile_attempts = self.publication_failures = 0

    def start_over(self, why: AskedAgain | None = None) -> None:
        """Return a job that ended to pending as new work: a new session, told `why`, with its retries whole."""
        self.end_attempt(AttemptOutcome.ACCEPTED if self.status == JobStatus.COMPLETED else AttemptOutcome.FAILED)
        self.status, self.not_before = JobStatus.PENDING, ""
        self.session_attempt = self.wave = 0
        self.asked_again = why
        self.failed_attempts = self.futile_attempts = self.publication_failures = 0
        self.retry = self.retry.model_copy(update={"on_restart": RestartPolicy.REQUEUE})

    def attempt_outcome(self, attempt, *, run_over=False) -> AttemptOutcome | None:
        """How handout `attempt` ended, or None when this ledger does not record it.

        A handout that ended is answered by its record. The handout the job still stands on is answered by
        the job's status: accepted when the job completed on it, and running while the job holds it or writes
        its accepted result down — unless the run is over, when nothing will finish it: an answer never
        written down is then rejected, like one whose publication was exhausted, and any other is failed.
        """
        recorded = {row.attempt: row.outcome for row in self.ended_attempts}.get(attempt)
        if recorded in set(AttemptOutcome):
            return AttemptOutcome(recorded)
        if not attempt or attempt != self.attempt:
            return None
        if self.status == JobStatus.COMPLETED:
            return AttemptOutcome.ACCEPTED
        if self.status == JobStatus.PUBLICATION_PENDING:
            return AttemptOutcome.REJECTED if run_over else AttemptOutcome.RUNNING
        if self.status in HELD_JOB_STATUSES:
            return AttemptOutcome.FAILED if run_over else AttemptOutcome.RUNNING
        return None

    def latest_accepted_attempt(self) -> int:
        """The latest handout `attempt_outcome` answers accepted; 0 when none is."""
        return max((attempt for attempt in range(1, self.attempt + 1)
                    if self.attempt_outcome(attempt) == AttemptOutcome.ACCEPTED), default=0)

    @property
    def delegated_attempts(self) -> frozenset[int]:
        """The attempts that ended by handing the host a command, whose result the attempt after each resumes with."""
        return frozenset(operation.attempt for operation in self.operations)

    @property
    def session_attempts(self) -> range:
        """The attempts the current handout's session has served, this one included.

        What one of them did, the session did: its activity, its evidence and its files are this handout's own.
        """
        return range(self.session_attempt or self.attempt, self.attempt + 1)

    @property
    def retry_continues_session(self) -> bool:
        """Whether the retry of this failed work continues the session its failed handout opened.

        Once per session: a handout that was itself a continuation is followed by a fresh one, so a session
        that holds its own mistake, or can no longer be found, costs one handout.
        """
        return self.awaits_retry and self.exhausted_bound is None and self.session_attempt == self.attempt

    @property
    def handed_out_again(self) -> bool:
        """Whether the run takes this work up again without a person acting on it.

        A failed stage of the engine's own is performed again whatever its restart policy says: that policy rules an
        attempt whose outcome is unknown.
        """
        return self.status in OPEN_JOB_STATUSES or (
            self.status == JobStatus.FAILED and not self.held_for_operator
            and (self.awaits_retry or self.executor == JobExecutor.ENGINE))

    required_outputs: on_card(Identifier[Texts], CardPlace.ASSIGNMENT, "Required outputs") = []
    validation_requirements: Rows[ValidationRequirement] = []
    parent_job_id: on_card(Identifier[Text], CardPlace.ASSIGNMENT, "Parent job") = ""
    deferred_from_run: Identifier[Text] = ""
    deferred_from_job: Identifier[Text] = ""
    origin: Identifier[Text] = JobOrigin.ENGINE
    required: Flag = True
    phase: Identifier[Text] = ""
    queue_name: Identifier[Text] = ""
    queue_item: Identifier[Text] = ""
    source_verdict_id: Identifier[Text] = ""
    #: Opaque scenario-defined resource identity. Jobs with the same non-empty key do not overlap.
    concurrency_key: on_card(Identifier[Text], CardPlace.ASSIGNMENT, "Concurrency key") = ""
    status: Identifier[Text] = JobStatus.PENDING
    disposition: Identifier[Text] = ""
    disposition_reason: Text = ""
    not_before: Text = ""
    publication_failures: Count = 0
    operations: list[OwnedOperation] = Field(default_factory=list)
    #: Every handout, whatever it ended in. It names the attempt's session and per-attempt artifacts, so it
    #: is identity, never a retry bound: a job reopened because its answer went stale is handed out again.
    attempt: Count = 0
    #: Handouts that ended without a result — a failure, a claim found interrupted, or one its holder gave
    #: back. What `RetryPolicy.max_attempts` bounds.
    failed_attempts: Count = 0
    #: Failed handouts whose outcome another attempt would reproduce, a subset of `failed_attempts`. An
    #: interruption is never one, so it spends only the wider bound.
    futile_attempts: Count = 0
    #: How each handout that is no longer the job's current state ended, written only by the store transition
    #: that ended it. Read through `attempt_outcome`. A ledger written before these were recorded has none.
    ended_attempts: Rows[EndedAttempt] = []
    #: `verdict_queues.related_subjects` when this derived job was last raised: added, or reopened for others.
    #: It is reopened only when they differ from these, however it was settled, so each change raises it once.
    #: None once its report was withdrawn or its verdict was answered again: whatever the verdict owes then has to
    #: be done.
    raised_for: dict[str, list[str]] | None = {}
    #: Set by the reopening of a completed job, and replaced by the next one.
    asked_again: AskedAgain | None = None
    #: The verdicts an operator had this completed job answer again, by identity; empty once it has, or once it
    #: could not and its earlier answer stands. Work that rests on one of them waits.
    answers_again: Identifier[Texts] = []
    #: Phase-6 dispatch wave assigned atomically with the first claim. Zero means not handed out yet.
    #: It is lifecycle bookkeeping, not an instruction the agent may choose or change.
    wave: Count = 0
    #: The attempt whose session carries this job's work. Zero until one is opened.
    #:
    #: A session is a unit of context, not of handout: a job handed out again for the same question —
    #: because its answer went stale, or because the host asked it to repair its own result — is answered
    #: by the session that already holds what it read, which is why that session has to outlive the attempt
    #: that opened it. The identity of a session is therefore this field rather than `attempt`, and
    #: everything that addresses a session derives it from here: the launcher that opens or continues one,
    #: and the registry reader that decides which processes are live.
    #:
    #: Set by the claim that opens the session; kept by a `reopen`, by a finished host operation and by the
    #: retry `retry_continues_session` allows; cleared otherwise.
    session_attempt: Count = 0
    claimed_by: Identifier[Text] = ""
    #: The claim's own proof, which its holder presents back to settle the job: an altered copy releases
    #: nothing and the claim can only time out.
    claim_token: Identifier[Text] = ""
    claimed_at: Text = ""
    updated_at: Text = ""
    result_ref: Identifier[Text] = ""
    error_ref: Identifier[Text] = ""
    #: Set only when recovery found a mechanical effect whose policy forbids an automatic repeat.
    restart_blocked: Flag = False
    retry: RetryPolicy = RetryPolicy()
    #: Repair is the only agent contract allowed to author a staged derived-artifact candidate. These
    #: fields are explicit ledger data rather than untyped extras so host publication can consume them
    #: without rediscovering intent from prose.
    repair_scope: Identifier[Text] = ""
    repair_source: Identifier[Text] = ""
    repair_destinations: Identifier[Texts] = []
    repair_decision_keys: Rows[RepairDecisionIdentity] = []


class WorkflowEvent(ArtifactModel):
    """A durable operator-facing lifecycle event mirrored into the integration log page."""

    event_id: Identifier[Text] = ""
    timestamp: Text = ""
    level: Identifier[Text] = EventLevel.INFO
    operation: Identifier[Text] = ""
    #: The one authored field of an event, and the only one redaction has anything to find in.
    message: Text = ""
    job_id: Identifier[Text] = ""
    phase: Identifier[Text] = ""
    duration_ms: Count = 0


class ExecutionFailure(BaseModel):
    """The session or process failed rather than the work, and whether it had started on the target."""

    model_config = ConfigDict(frozen=True)

    #: Whether the lost process may have acted on the stand. A process that never started also left no session
    #: for the next attempt to continue.
    started: bool = True


class FailureCause(BaseModel):
    """How a failed handout ended, as only the site settling it can tell. `store.fail` reads it whole.

    `futile`: another attempt would reproduce the outcome, so it spends the same-way bound.
    `terminal`: no later attempt can succeed, so the job stops at once under `on_restart: fail`.
    `execution`: set when the session or process failed rather than the work.
    `awaits_answer`: the handout stopped to ask a person a question — a gate — rather than failing, so it
    spends no attempt against the retry bound and the next one does not wait out the backoff.
    `answered`: the handout returned a result and the run did not accept it, as against returning none.
    """

    model_config = ConfigDict(frozen=True)

    futile: bool = False
    terminal: bool = False
    execution: ExecutionFailure | None = None
    awaits_answer: bool = False
    answered: bool = False


class JobRefusal(ArtifactModel):
    """One refusal an attempt of a job was given, kept for the attempts after it."""

    attempt: Count = 0
    detail: Text = ""


AWAITS_PLACE = "waits for a place among this run's checks"


class RejectedProposal(QuestionHistory):
    """A retained lead; not executable work or expanded authority until it is admitted.

    Its state changes only through the methods here, so the flag, the reason and the review never disagree.
    """

    proposal: WorkflowJob
    reason: on_card(Text, CardPlace.LEAD, "Reason")
    #: Whether the run could perform it: it then waits for its place in the queue, and otherwise for a correction.
    admissible: Flag = False
    resolved_at: Text = ""
    admitted_job_id: Identifier[Text] = ""
    raw_proposal: Any = None
    #: Whether its author could have it admitted by restating a field. Read while the answer is judged, never stored.
    correctable: bool = Field(default=False, exclude=True)

    @classmethod
    def waiting_for_review(cls, proposal, history: QuestionHistory) -> RejectedProposal:
        """A check the run could perform, waiting for the queue review."""
        return cls(proposal=proposal, reason=AWAITS_PLACE, admissible=True, review=history.review,
                   recorded_at=history.recorded_at, carried=history.carried)

    @property
    def is_waiting(self) -> bool:
        return self.admissible and not self.resolved_at

    def made_admissible(self) -> RejectedProposal:
        """This refused lead once the run can perform it."""
        return self.model_copy(update={"admissible": True, "reason": AWAITS_PLACE})

    def refused(self, reason) -> RejectedProposal:
        """This lead once the run turned out unable to perform it."""
        return self.model_copy(update={"admissible": False, "reason": reason})

    def reviewed(self, review, *, now) -> RejectedProposal:
        """This question with its review: resolved by it, or waiting for a place."""
        settled = review.decision != QuestionDecision.NEW
        return self.model_copy(update={
            "review": review, "reason": review.reason if settled else AWAITS_PLACE,
            "resolved_at": now if settled else "",
        })

    def admitted(self, job_id, *, now) -> RejectedProposal:
        """This lead resolved into the job that carries it out."""
        return self.model_copy(update={"resolved_at": now, "admitted_job_id": job_id})

    @property
    def admission_order(self) -> tuple[bool, int, str]:
        """Its place among the waiting questions: what can be settled now, then the review's grounds, then age.

        One no review answered counts as a grade below the weakest grounds. Each run that left a question to a
        later one raises it by a grade, so newer questions of stronger grounds do not keep passing it over. One with
        an obstacle still stands after every question without one.
        """
        blocked, grade = (
            self.review.admission_order if self.review is not None else (False, len(QuestionGrounds))
        )
        return blocked, max(grade - self.carried, 0), self.recorded_at


class JobLedger(ArtifactModel):
    """All jobs a run has accumulated, including agent-created required children."""

    model_config = ConfigDict(frozen=False, extra="allow", populate_by_name=True)

    version: Count = 1
    revision: Count = 0
    run_id: Identifier[Text] = ""
    updated_at: Text = ""
    jobs: Rows[WorkflowJob] = []
    events: Rows[WorkflowEvent] = []
    rejected_proposals: Rows[RejectedProposal] = []
    holds: Rows[QueueHold] = []
    operator_requests: Rows[QueueReceipt] = []
    annotations: Rows[RunAnnotation] = []

    def job(self, job_id) -> WorkflowJob | None:
        """The job with this id, or None when the run never raised it."""
        return next((job for job in self.jobs if job.job_id == job_id), None)

    @property
    def waiting_questions(self) -> tuple[RejectedProposal, ...]:
        """The proposed checks waiting for a place, in the order they are to be admitted."""
        return tuple(sorted(
            (row for row in self.rejected_proposals if row.is_waiting),
            key=lambda row: row.admission_order,
        ))

    def question_behind(self, job_id) -> RejectedProposal | None:
        """The proposed check this job was admitted from; none for work nobody had to place."""
        return next((row for row in self.rejected_proposals if job_id and row.admitted_job_id == job_id), None)

    @property
    def standing_pauses(self) -> tuple[QueueHold, ...]:
        """The pauses not yet released, each of which stops this run issuing work."""
        return tuple(hold for hold in self.holds if not hold.released_at)


class ScopeRelation(ArtifactModel):
    """One asset an agent proved related to a seed asset, and accepted into the run's engagement.

    `relation` is the agent's explanation. `evidence_seqs` addresses the run's activity
    log, so an explanation alone cannot expand the work a run is allowed to schedule. What IS closed is
    whether the asset is inside the engagement, which the scenario answers and this row records with the
    reason.
    """

    model_config = ConfigDict(frozen=False, extra="allow", populate_by_name=True)

    asset: Text = ""
    seed_asset: Text = ""
    relation: Text = ""
    evidence_seqs: EvidenceSeqs = []
    accepted_because: Text = ""
    parent_job_id: Text = ""
    recorded_at: Text = ""


class RefusedScopeRelation(ArtifactModel):
    """A related asset an agent reported that the engagement does not admit, kept as a fact.

    Not authority: nothing is scheduled on it. It records what the run saw outside its boundary and why
    it stayed outside, so the host can be weighed when the target's scope is next reviewed.
    """

    model_config = ConfigDict(frozen=False, extra="allow", populate_by_name=True)

    asset: Text = ""
    seed_asset: Text = ""
    relation: Text = ""
    evidence_seqs: EvidenceSeqs = []
    refused_because: Text = ""
    parent_job_id: Text = ""
    recorded_at: Text = ""


class ScopeRelations(ArtifactModel):
    """The run's accepted related assets, and the ones it refused. One writer, in the run folder."""

    #: Mutable, against the base's default: the store appends a relation and re-stamps the file, the way
    #: `RunState` is updated in place by `state-set`.
    model_config = ConfigDict(frozen=False)

    version: Count = 1
    run_id: Text = ""
    updated_at: Text = ""
    relations: Rows[ScopeRelation] = []
    refused: Rows[RefusedScopeRelation] = []


@dataclass(frozen=True, slots=True)
class ScopePublication:
    """What one publication adds to a run's scope ledger in one revision: the relations it accepted and refused,
    the child jobs they let it add, and the proposals it did not admit — any of them empty."""

    relations: tuple[ScopeRelation, ...] = ()
    jobs: tuple[WorkflowJob, ...] = ()
    rejected: tuple[RejectedProposal, ...] = ()
    refused: tuple[RefusedScopeRelation, ...] = ()


class WorkflowProgress(StrEnum):
    """Where a run's work stands, as its status reports it while its queue is issuing work."""

    RUNNING = "running"
    BLOCKED = "blocked"
    COMPLETE = "complete"


#: Where a run stands as its status reports it: its progress, or the queue's own state once an operator
#: pause stops it issuing work.
RunOutcome = WorkflowProgress | Literal[QueueState.PAUSING, QueueState.PAUSED]


class WorkflowStatus(ArtifactModel):
    """A run's fully computed workflow status projection."""

    version: Count = 1
    run_id: Text = ""
    target_name: Text = ""
    scenario_type: Text = ""
    phase: Text = ""
    phase_name: Text = ""
    #: Typed: this model is only ever projected, never read back from a stored artifact.
    outcome: RunOutcome = WorkflowProgress.RUNNING
    plan: PlanSummary = Field(default_factory=PlanSummary)
    verdicts: VerdictSummary = Field(default_factory=VerdictSummary)
    findings: FindingSummary = Field(default_factory=FindingSummary)
    #: The gates this run passed by degrading, as the run records them; a gate still open is a wait.
    gates: Rows[GateDegradation] = []
    coverage: SurfaceCoverage = Field(default_factory=SurfaceCoverage)
    tokens: TokenSummary = Field(default_factory=TokenSummary)
    artifacts: Texts = []
    completion: CompletionStatus = Field(default_factory=CompletionStatus)
