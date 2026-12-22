"""Domain models for executable scan plans."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from pydantic import AfterValidator, ConfigDict, Field, model_validator

from dastlib import run_folder
from dastlib.domain.check_result_models import NON_VERDICT_STATUSES, VERDICT_STATUSES
from dastlib.domain.domain_base import ArtifactModel, Count, Flag, OmitWhenBlank, Rows, Text, Texts
from dastlib.integration_contract import DastRunState


class PlanRowStatus(StrEnum):
    """The status a plan row carries, named rather than spelled at each reader.

    It shares two spellings with the ledger's `JobStatus` by coincidence, not by contract: the two
    vocabularies are mapped at one boundary, in `run.plan_mutations`, and a reader comparing a row
    against a job status couples them so that renaming either one silently stops matching.
    """

    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    BLOCKED = "blocked"
    #: A row this run's scope excludes. Phase 6 launches rows whose status is `pending`, so this is what
    #: settles a prior finding without spending a check-runner on it.
    OUT_OF_SCOPE = "out-of-scope"
    #: A row that is in scope but not due: an explore item this rotation skipped, or a prior finding still
    #: inside its regression cooldown or past the run's share of them.
    DEFERRED_ROTATION = "deferred-rotation"
    #: A row whose check REQUIRES a value this run will never supply — the callback host on a run with no
    #: channel, the second principal on a target whose spec declares one. The skill declares what it needs,
    #: so this is a fact rather than a guess, and the row's rationale names the argument and where it is
    #: read from. Settling it in the plan keeps the job from being minted and refused with no verdict, and
    #: keeps one such row from taking its work unit's other checks down with it.
    CANNOT_PERFORM = "cannot-perform"
    #: A settled spelling stored plans carry; the planner writes `cannot-perform` for the same case.
    NO_CALLBACK_CHANNEL = "no-callback-channel"
    #: What an operator disposition leaves on the rows its job covered; the job status that causes each
    #: one is mapped at the boundary, in `run.plan_mutations`.
    OPERATOR_CANCELLED = "operator-cancelled"
    OPERATOR_DELAYED = "operator-delayed"


#: What an agent may SET a row's status to (`plan-mark`).
SETTABLE_PLAN_ROW_STATUSES = (
    PlanRowStatus.PENDING, PlanRowStatus.RUNNING, PlanRowStatus.DONE, PlanRowStatus.BLOCKED,
)

#: The statuses that settle a row without a verdict, so nothing launches it and the audit names it. Each is
#: the planner's or the operator's to compute, which is why an agent may set none of them.
SETTLED_PLAN_ROW_STATUSES = tuple(status for status in PlanRowStatus if status not in SETTABLE_PLAN_ROW_STATUSES)


class RunType(StrEnum):
    """How much of the worklist a run takes on: the whole explore menu, or a rotation slice of it."""

    DEEP = "deep"
    LIGHT = "light"


class RunPhase(StrEnum):
    """The ordered phases a run moves through.

    The member's value is the id stored in artifacts and matched by the engine; `phase_name` gives
    the reader-facing wording, from `monthly-dast`'s own headings. `PROD_VALIDATION` sits between
    verify and audit, which is why its id is not a whole number.
    """

    SPEC = "0"
    AUTH = "1"
    SNAPSHOT = "2"
    PRECONDITIONS = "3"
    PLAN = "4"
    REGRESSION = "5"
    DEPTH = "6"
    VERIFY = "7"
    PROD_VALIDATION = "7b"
    AUDIT = "8"
    TEARDOWN = "9"


#: Accepted phase values for state updates, in order. Stored state remains permissive on read.
#: Values, not members: this is also argparse `choices`, whose refusal prints each one with `repr`.
PHASES = tuple(phase.value for phase in RunPhase)

class PlanSection(StrEnum):
    """The sections of a check plan, each a `CheckPlan` field of the same name."""

    FLOOR = "floor"
    EXPLORE = "explore"
    REGRESSION = "regression"
    CHANGE_DRIVEN = "change_driven"


#: Each plan section with the phase that executes its rows, declared together so a section cannot exist
#: without a phase that runs it: a section no phase claims is work nothing hands out, and the run then
#: holds rows it never settles while reporting no reason for them.
SECTION_PHASE = {
    PlanSection.FLOOR: RunPhase.DEPTH,
    PlanSection.EXPLORE: RunPhase.DEPTH,
    PlanSection.REGRESSION: RunPhase.REGRESSION,
    PlanSection.CHANGE_DRIVEN: RunPhase.DEPTH,
}

if set(SECTION_PHASE) != set(PlanSection):
    raise RuntimeError("every plan section needs the phase that executes its rows")

#: Values, not members, for `PHASES`' reason: this is also argparse `choices`.
PLAN_SECTIONS = tuple(section.value for section in PlanSection)

class PlanRowOrigin(StrEnum):
    """Where one plan row came from, persisted as the row's `from`.

    A different vocabulary from a ledger job's `JobOrigin`: a row records which source the planner
    materialised it from, a job records who declared the work.
    """

    REQUIRED = "required"
    SCENARIO = "scenario"
    EXPLORATION = "exploration"
    REGRESSION = "regression"
    CHANGE_ANALYSIS = "change-analysis"
    CHANGE_ANALYSIS_ENDPOINT = "change-analysis-endpoint"
    BACKLOG = "backlog"


PHASE_NAMES = {
    RunPhase.SPEC: "spec & environment",
    RunPhase.AUTH: "auth & history",
    RunPhase.SNAPSHOT: "snapshot & logging canary",
    RunPhase.PRECONDITIONS: "preconditions",
    RunPhase.PLAN: "drift & check plan",
    RunPhase.REGRESSION: "regression",
    RunPhase.DEPTH: "depth: floor, explore, discovery",
    RunPhase.VERIFY: "verify",
    RunPhase.PROD_VALIDATION: "prod cross-validation",
    RunPhase.AUDIT: "audit, report, durability",
    RunPhase.TEARDOWN: "teardown",
}


def phase_name(phase):
    """`phase` as a reader-facing name, or the bare id when the phase has none."""
    return PHASE_NAMES.get(str(phase), str(phase))


#: Accepted verdict statuses for `dast check --status`, and the label values a run's verdict counts are
#: reported under. Re-exported from the model that owns the vocabulary, so narrowing the flag, the
#: metric and the artifact cannot come apart.
CHECK_STATUSES = (*VERDICT_STATUSES, *NON_VERDICT_STATUSES)


#: A text field whose blank means a named state rather than emptiness, composed onto `Text` rather than
#: re-deriving its predicate. A row with no status is `pending`, which is what the floor gate and `plan_status_map`
#: treat as not done; a state with no phase is `2`, the phase a run is in once its plan exists. Read as `""` either
#: would sit in a state no reader has an arm for. Any other status outside `PlanRowStatus` is refused.
Status = Annotated[Text, AfterValidator(lambda value: PlanRowStatus(value or PlanRowStatus.PENDING))]
Phase = Annotated[Text, AfterValidator(lambda value: value or RunPhase.SNAPSHOT)]


def _declared_lifecycle(value: str) -> str:
    """Validate against the sole lifecycle vocabulary shared with the gateway."""
    return DastRunState(value or DastRunState.RUNNING.value).value


Lifecycle = Annotated[Text, AfterValidator(_declared_lifecycle)]

#: A version of `0`, `null` or junk still means version 1 — the only version there has been. Read as `0` a stored
#: plan looks older than every plan the engine writes.
Version = Annotated[Count, AfterValidator(lambda value: value or 1)]


class DeliveryQuality(StrEnum):
    """What a finished run delivered, weakest first — the order IS the comparison, so the ranking and
    the vocabulary cannot name different words. `findings.aist_validation` refuses these same words on
    the published envelope against this declaration."""

    PARTIAL = "partial"
    DEGRADED = "degraded"
    COMPLETE = "complete"

    @classmethod
    def for_status(cls, status) -> DeliveryQuality:
        """The delivery a terminal status asserts, before any stage's own record weakens it."""
        return {
            DastRunState.SUCCEEDED: cls.COMPLETE,
            DastRunState.COMPLETED_WITH_DEGRADATION: cls.DEGRADED,
        }.get(DastRunState(status), cls.PARTIAL)

    @classmethod
    def weaker_of(cls, implied, recorded) -> DeliveryQuality:
        """The worse of what a status asserts and what a stage already recorded, so a shortfall the
        stage knew about is not recomputed away by a status that never saw it. A `recorded` outside
        this vocabulary is no record at all rather than a reason to refuse the run."""
        try:
            recorded = cls(recorded)
        except ValueError:
            return cls(implied)
        return min(cls(implied), recorded, key=tuple(cls).index)


class AuditState(StrEnum):
    """What the run's evidence audit reached, `unavailable` included — it may not have run."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    FAILED = "failed"
    UNAVAILABLE = "unavailable"


class TeardownState(StrEnum):
    """Whether the run released what it held."""

    COMPLETE = "complete"
    INCOMPLETE = "incomplete"

    @classmethod
    def of(cls, released: bool) -> TeardownState:
        """The word a cleanup fact is filed under, so its producer names no second spelling."""
        return cls.COMPLETE if released else cls.INCOMPLETE


class ReportRef(StrEnum):
    """The report filenames a terminal record may name; the filename itself stays `run_folder`'s."""

    NONE = ""
    AIST = run_folder.AIST_REPORT_FILENAME


#: The membership sets `findings.aist_validation` refuses a raw envelope word against, derived from the
#: declarations above so a word added once reaches the acceptor, the producer and the envelope together.
DELIVERY_QUALITIES = frozenset(DeliveryQuality)
AUDIT_STATES = frozenset(AuditState)

#: The quality group, named once in the order the envelope's metadata declares it. The terminal record
#: and the published envelope each carry a copy of these three facts and the gateway refuses the pair
#: when they disagree, so the group is one statement rather than a tuple remembered at each reader.
QUALITY_FIELDS = ("delivery_quality", "audit_state", "findings_complete")


def _declared(vocabulary, default):
    """A stored word validated against its vocabulary and stored back as plain text, the shape
    `Lifecycle` already uses — so the artifact keeps the spelling every reader compares against."""

    def validate(value: str) -> str:
        return vocabulary(value or default).value

    return validate


DeliveryQualityValue = Annotated[Text, AfterValidator(_declared(DeliveryQuality, DeliveryQuality.PARTIAL))]
AuditStateValue = Annotated[Text, AfterValidator(_declared(AuditState, AuditState.UNAVAILABLE))]
TeardownStateValue = Annotated[Text, AfterValidator(_declared(TeardownState, TeardownState.INCOMPLETE))]
ReportRefValue = Annotated[Text, AfterValidator(_declared(ReportRef, ReportRef.NONE))]


class TerminalOutcome(ArtifactModel):
    """Quality details for the terminal lifecycle stored once on ``RunState.lifecycle``."""

    version: Version = 1
    delivery_quality: DeliveryQualityValue = "partial"
    audit_state: AuditStateValue = "unavailable"
    source_verified: Flag = False
    findings_complete: Flag = False
    report_ref: ReportRefValue = ""
    teardown_state: TeardownStateValue = "incomplete"
    operator_action_ids: Texts = []
    finalized_at: Text = ""

    def quality(self) -> tuple:
        """This record's half of the quality group the published envelope also carries."""
        return tuple(getattr(self, field) for field in QUALITY_FIELDS)

    @model_validator(mode="before")
    @classmethod
    def _without_a_second_status(cls, payload):
        if isinstance(payload, dict) and "status" in payload:
            raise ValueError("terminal outcome must not duplicate run lifecycle")
        return payload

    def validate_for(self, status) -> TerminalOutcome:
        """Validate terminal quality against the canonical lifecycle value."""
        state = DastRunState(status)
        if not state.terminal:
            raise ValueError("run outcome is not terminal")
        # The terminal state is `workflow.completion.terminal_state`'s decision, taken over inputs this
        # outcome does not record (the durability publish, the report schema, `operator_actions_persisted`),
        # so it is read as settled; only what these fields themselves answer about it is checked here.
        # Each field's own vocabulary is enforced by its type.
        if state.importable and not self.report_ref:
            raise ValueError(f"{state.value} outcome must name the report it delivered")
        if state is DastRunState.FAILED_WITH_PARTIAL_RESULTS and self.delivery_quality != DeliveryQuality.PARTIAL:
            raise ValueError("partial-results outcome requires partial delivery")
        return self


class SupersededOutcome(ArtifactModel):
    """One terminal verdict a run held, kept whole when a later finalization observed a different one."""

    lifecycle: Lifecycle = DastRunState.RUNNING.value
    outcome: TerminalOutcome = Field(default_factory=TerminalOutcome)
    superseded_at: Text = ""


class PlanRow(ArtifactModel):
    #: Mutable, against the base's default: `plan-mark` and `check --check-id` update a row's `status` and
    #: `last_tested` in place, and each assignment is validated as construction is.
    model_config = ConfigDict(frozen=False, validate_assignment=True)

    id: Text = ""
    #: Historical/source check id carried by a regression row.  The current row's ``id`` registers this
    #: run's work and is what its verdict records as ``check_id``; this field never addresses a verdict.
    check_id: Text = ""
    #: Exact business-result identity only when this row already names a known result (principally a
    #: regression).  A new floor/exploration/change hypothesis leaves it blank because its claimant authors
    #: the stable result statement after investigating; blank here never makes ``check_id`` optional.
    item: Text = ""
    skill: Text = ""
    scope: Text = ""
    rationale: Text = ""
    status: Status = PlanRowStatus.PENDING
    source_run: Text = ""
    source_date: Text = ""
    last_tested: Text = ""
    #: Persisted as `from`, because `from` is a Python keyword. A `PlanRowOrigin` member when the planner
    #: writes it, kept as text because a stored plan is read back whatever it recorded.
    origin: Text = Field(default="", alias="from")
    #: The concrete asset on which this row executes — the host/endpoint written to a verdict's ``target``.
    #: The logical product is ``CheckPlan.target_name`` and must not be copied here.  A blank is meaningful
    #: only when this run genuinely has no attributable single asset, not as an alias for the product name.
    target: Text = ""
    #: Rows sharing a non-empty value are one investigative context and are handed to one agent job.
    #: Empty preserves the ordinary one-row unit. The scenario declares this when it materialises its floor;
    #: core never infers a scenario from an id prefix or an origin string.
    work_unit: Text = ""
    #: The target source repository this row is about, as the spec's `required_checks[]` declares it. Blank
    #: is the ordinary answer for a target naming one repository, and for a row whose subject is the running
    #: service rather than one codebase; the export then places the row under the target's first declared
    #: integration repository key.
    repository: Text = ""
    updated_at: Text = ""


class GateDegradation(ArtifactModel):
    """One gate a run passed by degrading rather than by meeting it.

    Recorded so the work that was skipped is visible in the run record, in the integrator's log stream and
    on the metrics endpoint — a run that quietly tested less than it was asked to reads as a clean run.
    """

    #: The scenario gate's own name, as `scenarios.registry` declares it.
    gate: Text = ""
    #: The `autonomous_policy` setting that answered it, as `ScenarioGate.policy_path` renders it.
    policy_path: Text = ""
    #: The value that let the run continue — the gate's `degrades_to`.
    answer: Text = ""
    #: Who authorised it: `operator` in person, `registered` by the integrator, or `schema-default` where
    #: admission supplied it. Empty on a row written before the field, which established no authority.
    answer_source: Text = ""
    #: What the run lost by continuing, and why the gate could not be met. Reaches the run record, the
    #: report, and the integrator's own log line for this gate.
    detail: Text = ""
    recorded_at: Text = ""


class CoverageUnit(StrEnum):
    """What one counted piece of a run's surface is."""

    ASSET = "asset"
    ENDPOINT = "endpoint"


class SurfaceCoverage(ArtifactModel):
    """How much of its surface a run analysed, as a scenario's `coverage()` produced it.

    Consumed by name at four boundaries — the export envelope, the journald record, the integrator's log
    stream and the metrics endpoint — so this field set is the whole consumed schema. `recorded()` is the
    test those consumers ask rather than each re-deriving one.
    """

    #: Mutable, against the base's default, for `RunState`'s reason: `record-coverage` replaces this on a
    #: state it just read.
    model_config = ConfigDict(frozen=False)

    #: A `CoverageUnit` member as the scenario wrote it; read tolerantly like every field of the artifact.
    unit: Text = ""
    discovered: Count = 0
    reachable: Count = 0
    analysed: Count = 0
    planned: Count = 0
    analysed_names: Texts = []
    beyond_plan_names: Texts = []

    def recorded(self) -> bool:
        """Whether a run recorded coverage at all.

        One owner for this test, because three consumers ask it — the export envelope, the gateway's log
        line and the metrics family — and a sentinel re-derived in three modules is one that can only be
        changed in three. `unit` and not truthiness of the whole record: a run whose surface came back empty
        records its unit with zeros beside it, and reading that as "not recorded" hides the run worth asking
        about.
        """
        return bool(self.unit)

    @classmethod
    def of(cls, payload) -> SurfaceCoverage:
        """One recorded coverage read off a raw artifact mapping. Anything that is not a mapping is none."""
        return cls.model_validate(payload if isinstance(payload, dict) else {})


class RunState(ArtifactModel):
    #: Mutable, against the base's default: `state-set` updates `phase`, `wave` and the done-flags in place, and
    #: the audit sets `audit_done`.
    model_config = ConfigDict(frozen=False)

    version: Version = 1
    run_id: Text = ""
    target_name: Text = ""
    updated_at: Text = ""
    phase: Phase = RunPhase.SNAPSHOT
    wave: Count = 0
    runbook_done: Flag = False
    change_analysis_done: Flag = False
    audit_done: Flag = False
    #: The sole persisted terminal status. Quality details live in ``terminal_outcome`` but never repeat it.
    lifecycle: Lifecycle = DastRunState.RUNNING.value
    terminal_outcome: TerminalOutcome | None = None
    #: What this run was finalized as before, oldest first. A run finalized while work was wedged, and then
    #: recovered and completed, has a different terminal verdict to publish — and the earlier one is a record
    #: of what was true at the time rather than something to overwrite.
    superseded_outcomes: Rows[SupersededOutcome] = []
    degradations: Rows[GateDegradation] = []
    coverage: SurfaceCoverage = Field(default_factory=SurfaceCoverage)
    #: The analysed check ids the coverage stage last measured from, recorded with its answer — and also
    #: when the scenario counts no surface and `coverage` stays empty. Kept beside the record rather than
    #: in it: `SurfaceCoverage`'s field set is the schema four consumers read by name.
    coverage_counted: Texts = []


#: The per-run steps whose completion a run records, derived from the flags `RunState` declares rather
#: than listed again: a flag added or removed there changes this set with it.
RUN_STEPS = tuple(name.removesuffix("_done") for name in RunState.model_fields if name.endswith("_done"))


class CheckPlan(ArtifactModel):
    #: Mutable, against the base's default: `plan-build` rewrites rows and `updated_at` on a plan it just read.
    model_config = ConfigDict(frozen=False)

    version: Version = 1
    run_id: Text = ""
    target_name: Text = ""
    run_type: Text = ""
    tier: Text = ""
    target_host: Text = ""
    env_rules: Text = ""
    generated_at: Text = ""
    tracker_status: Text = ""
    floor: Rows[PlanRow] = []
    explore: Rows[PlanRow] = []
    regression: Rows[PlanRow] = []
    change_driven: Rows[PlanRow] = []
    updated_at: OmitWhenBlank[Text] = ""
    #: When `plan-build` materialised this plan; blank for the placeholder a run is created with, whose empty
    #: sections state no worklist at all.
    built_at: OmitWhenBlank[Text] = ""

    def section_rows(self, section):
        return getattr(self, section)

    def is_built(self):
        """Whether `plan-build` materialised this plan: it says so, or it holds rows. The placeholder a run is
        created with holds none and says nothing, so it states no worklist at all."""
        return bool(self.built_at) or bool(self.all_rows())

    def all_rows(self):
        """Every row of this plan, every section, in section order.

        Here rather than open-coded at each caller: a section added to `PLAN_SECTIONS` has to reach
        every consumer of "the whole plan" or each one quietly counts a different plan.
        """
        return [row for section in PLAN_SECTIONS for row in self.section_rows(section)]
