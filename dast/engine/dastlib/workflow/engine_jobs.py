"""Core workflow job contracts and plan-row job construction."""

from __future__ import annotations

import dataclasses
import hashlib
import re

from pydantic import ConfigDict, field_validator

from dastlib.domain import plan_models as plan_models_mod, run_phases, workflow_models as workflow_models_mod
from dastlib.domain.plan_models import PlanSection
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import (
    AgentContractName,
    CoreJob,
    JobExecutor,
    JobOrigin,
    JobPurpose,
    RequiredOutput,
    WorkflowJob,
)
from dastlib.run import teardown as teardown_mod
from dastlib.workflow import (
    engine_models as engine_models_mod,
    facts as facts_mod,
    stage_facts as stage_facts_mod,
)
from dastlib.workflow.agent_result_policy import AGENT_CHECK_PHASE

DECISION_KINDS = engine_models_mod.DECISION_KINDS
ENGINE_CLAIMANT = engine_models_mod.ENGINE_CLAIMANT

#: An operator objective is depth research the run owes. It is not a plan section and becomes no plan row,
#: so this borrows the depth phase from the section that names it rather than restating "6" — a second
#: place stating which phase depth runs in is what drifts. `agent_result.AGENT_CHECK_PHASE` borrows it the
#: same way, for work that likewise creates no plan row.
OPERATOR_OBJECTIVE_PHASE = plan_models_mod.SECTION_PHASE[PlanSection.EXPLORE]

#: The closing job that proposes skill growth. Its phase, `SKILL_AUDIT_PHASE`, is read from the row
#: that declares it rather than restated, for `OPERATOR_OBJECTIVE_PHASE`'s reason. A proposed body is
#: challenged in the phase that proposed it, so the ruling exists before the same phase's stage applies
#: what it accepted.
SKILL_GROWTH_JOB = CoreJob.SKILL_GROWTH

#: The mechanical checkpoint between two Phase-6 waves: the composition root supplies one callable that
#: durably syncs the run tree. A failure is recorded as a failed required job and the run continues —
#: the decision-trace guard that runs before it is what can hold a wave.
WAVE_BARRIER = "wave_barrier"
_WAVE_BARRIER_ID = re.compile(r"phase-6-wave-[1-9][0-9]*-barrier")


def is_wave_barrier_id(stage_id):
    """Whether an id names the dynamically materialised non-repeatable Phase-6 checkpoint."""
    return bool(_WAVE_BARRIER_ID.fullmatch(str(stage_id or "")))


#: The callables the engine invokes outside a stage: announcing the phase the run has moved into,
#: and two operations the dispatch loop performs itself rather than looking up by handler id. They
#: live in the mapping the loop already carries, because a facts structure is for what is true of a
#: run, not for behaviour something injected into it.
ANNOUNCE_PHASE = "announce_phase"
#: Take the artifact-backed facts again, because their artifact owners may have run earlier in this
#: same dispatch. Performed on each visit to a phase, before that phase's stages are selected.
REFRESH_ARTIFACT_FACTS = "refresh_artifact_facts"
#: Offer what this run leaves to a later one and take up what earlier runs left, on each visit to a phase, before
#: its work is handed out.
RECONCILE_BACKLOG = "reconcile_backlog"
#: Take the reports the run no longer stands behind out of the report tree.
WITHDRAW_REPORTS = "withdraw_reports"


StageFailed = engine_models_mod.StageFailed
RunNotDriven = engine_models_mod.RunNotDriven
DecisionTraceNeed = engine_models_mod.DecisionTraceNeed
Decision = engine_models_mod.Decision
unbuildable_job_decision = engine_models_mod.unbuildable_job_decision


def work_order(job, *, caveats=()):
    """The agent-facing contract of one job: what to do, where, and what it owes back.

    Every field of the job except its lifecycle bookkeeping, taken from the model so a field added to
    `WorkflowJob` reaches the agent rather than being dropped by a hand-written list. Inputs are addresses
    rather than content, so a work order does not carry the run's artifacts into the agent's context.
    """
    payload = job.model_copy(deep=True)
    if caveats:
        payload.__pydantic_extra__ = dict(payload.__pydantic_extra__ or {}) | {"caveats": list(caveats)}
    return payload


def work_order_for(store, run_id, job):
    return work_order(job, caveats=facts_mod.degradation_caveats(store.runs_dir, run_id))


def agent_jobs(ledger, phase):
    """Agent work of this phase and of every earlier one, oldest phase first.

    An earlier phase's job can still be open: a run whose phase was announced past it keeps whatever was
    queued there, and work nobody hands out is work the run reports done without doing. Handing out in
    phase order also means the oldest open wave drains before a later phase's does.
    """
    reached = run_phases.PHASES.index(phase)

    def priority(job):
        # Phase 6's business order is semantic, not the accident of which minting function appended a
        # ledger row first. Discovery sits between broad explore work and source change-driven work: the
        # former fingerprints the live stack it sweeps, and the latter then acts on the run's newest
        # source hypotheses. Unknown/agent-created research stays beside discovery rather than being
        # pushed behind the declared channels, so the engine does not turn research into a closed list.
        channel = {
            PlanSection.FLOOR: 0,
            PlanSection.EXPLORE: 1,
            PlanSection.CHANGE_DRIVEN: 3,
        }.get(getattr(job, "plan_section", ""), 2)
        if job.job_id == CoreJob.DISCOVERY:
            channel = 2
        return run_phases.PHASES.index(job.phase), channel

    return sorted(
        (
            job
            for job in ledger.jobs
            if job.executor != JobExecutor.ENGINE
            and job.phase in run_phases.PHASES
            and run_phases.PHASES.index(job.phase) <= reached
        ),
        key=priority,
    )


def stage_row(ledger, handler_id):
    """The ledger's row for one stage, or None where the stage has not been started."""
    return next((job for job in ledger.jobs if job.job_id == handler_id), None)


class CoreJobRow(WorkflowJob):
    """One universal job this engine declares, plus the name of the fact that gates it.

    `extra="forbid"` where `WorkflowJob` allows extras, because these rows are source literals rather
    than payloads: a misspelled field would otherwise ride into the ledger as an extra, leaving
    `required_outputs` empty, so the job would settle with nothing to produce. `applies` is
    resolved against the facts
    structure at declaration time for the same reason — a name that stops resolving must not wait for
    the one dispatch that reaches that phase to discover that a required job is missing.
    """

    # `frozen` for the reason `Handler` is: `CORE_JOBS` is a process-wide declaration table, and
    # `WorkflowJob` is deliberately mutable because the store re-stamps the rows it holds. A
    # declaration is never stored, so freezing it costs nothing and keeps the reasoning local.
    model_config = ConfigDict(extra="forbid", frozen=True)

    #: The fact that must be true for this run to owe the job; blank means every run owes it.
    applies: str = ""

    @field_validator("applies")
    @classmethod
    def _names_a_declared_fact(cls, value):
        declared = {field.name for field in dataclasses.fields(stage_facts_mod.StageFacts)}
        if value and value not in declared:
            raise ValueError(f"{value!r} is not a fact StageFacts declares")
        return value

    def as_work(self, authority):
        """This declaration as the job a run is handed, without the gate that selected it.

        A row may not restate an authority field. `_grant_run_authority` refuses a job that declares
        one differently rather than overwriting it, because silently replacing it would hand an agent
        authority it did not ask for — and a merge here would make that refusal unreachable for every
        core row by settling the disagreement before the store ever sees it.

        `exclude_unset`: the produced job records only the fields this row declared, so the later
        dumps and `says_anything` that read `model_fields_set` do not see a model default as a value
        someone set.
        """
        restated = sorted(self.model_fields_set & set(authority.job_fields()))
        if restated:
            raise ValueError(
                f"core job {self.job_id!r} restates run authority it is granted: {', '.join(restated)}"
            )
        return WorkflowJob.model_validate(
            self.model_dump(exclude={"applies"}, exclude_unset=True)
            | {"origin": JobOrigin.ENGINE, "required": True, **authority.job_fields()}
        )


#: Agent work every run owes that no plan row declares. The audit gates on the CVE sweep for every target,
#: so a run whose worklist is only its plan rows can never pass its own audit — the sweep is not optional
#: breadth, it is a required output of the run. One row, declared here rather than by each scenario,
#: because the gate it satisfies is core and not a scenario's addition.
CORE_JOBS = (
    CoreJobRow(
        # The agent provisioner and the mechanical verifier are deliberately different ledger rows.
        # Sharing an id would let the agent's completed result make `_run_stage` skip the credential-store
        # verification entirely.
        job_id=CoreJob.ACCOUNT_PROVISION,
        agent_contract=AgentContractName.ACCOUNT_PROVISION,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.TROUBLESHOOT,
        objective="Provision and self-verify every credential ref named as missing in "
        "`work/launch.json` under this run's environment rules. Store secrets only in the "
        "configured credential store and preserve any existing runbook records.",
        phase=RunPhase.AUTH,
        inputs=["work/launch.json"],
        required_outputs=["account-preconditions-result"],
        applies="missing_account_refs",
    ),
    CoreJobRow(
        job_id=CoreJob.ENVIRONMENT_PREPARATION,
        agent_contract=AgentContractName.ENVIRONMENT_PREPARATION,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.TROUBLESHOOT,
        objective="Prepare the complete test environment: resolve every unmet `depends_on`, populate "
        "the product fixtures/resources needed for meaningful depth, and return the exact identity of "
        "every resource; reuse but never claim pre-existing resources",
        phase=RunPhase.PRECONDITIONS,
        inputs=["snapshot/resolved-target.json"],
        required_outputs=["artifacts/runbook.json"],
        validation_requirements=[workflow_models_mod.ValidationRequirement(
            id="preparation-postconditions",
            objective="Verify every required dependency and fixture postcondition in the target's setup "
            "procedure against the live environment, including authenticated identity and ownership. "
            "Cite the observations in detail. An unread procedure, denied probe, unavailable account or "
            "unprepared required fixture means this requirement failed; merely recording the target URL "
            "or deferring preparation to checks does not pass it. A dependency marked `optional` that could not be "
            "prepared, and a fixture only it makes possible, do not fail it once their reason is recorded.",
        )],
        applies="needs_environment_preparation",
    ),
    CoreJobRow(
        job_id=CoreJob.DISCOVERY,
        agent_contract=AgentContractName.DISCOVERY,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose=JobPurpose.DISCOVER,
        objective="Sweep CVE sources for this run's deployed build — pinned, or fingerprinted from the live "
        "service — and tech stack, exercise the "
        "methodologies the live surface calls for, and record what was checked",
        phase=RunPhase.DEPTH,
        required_outputs=["artifacts/discovery.json"],
        applies="owes_research",
    ),
    CoreJobRow(
        job_id=SKILL_GROWTH_JOB,
        agent_contract=AgentContractName.CLOSE,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        # One Phase-9 agent keeps product-specific cleanup beside the runbook knowledge it requires and
        # performs the final skill-growth judgement in the same context. Python subsequently validates the
        # structured cleanup result and drops the connection; neither side writes the other's artifact.
        purpose=JobPurpose.CUSTOM,
        objective="Finish the run as `.claude/agents/dast-closer.md` states it: clean only resources "
        "the runbook ledger proves were created by this run, return each one's evidenced outcome, and "
        "decide which CONFIRMED techniques merit skill growth",
        phase=RunPhase.TEARDOWN,
        inputs=["artifacts/runbook.json", "artifacts/discovery.json", "artifacts/tool-growth/"],
        required_outputs=list(teardown_mod.CLOSER_OUTPUTS),
    ),
)

SKILL_AUDIT_PHASE = next(row.phase for row in CORE_JOBS if row.job_id == SKILL_GROWTH_JOB)


def repair_job(runs_dir, run_id, **work) -> WorkflowJob:
    """One repair the engine asks for: `work` states what to repair, and the rest is the same for every repair.

    It declares no outputs: what it must hand in is a candidate for each of its `repair_destinations`.
    """
    return WorkflowJob(
        agent_contract=AgentContractName.REPAIR,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        origin=JobOrigin.ENGINE,
        repair_scope=workflow_models_mod.REPAIR_SCOPE,
        concurrency_key=f"repair:{run_id}",
        **facts_mod.authority(runs_dir, run_id).job_fields(),
        **work,
    )


def core_jobs(authority, facts, *, phase=""):
    """One projection for universal work in the scheduler and operator queue."""
    return tuple(
        row.as_work(authority)
        for row in CORE_JOBS
        if (not phase or row.phase == phase)
        # `applies` names a field of `StageFacts`, validated against it when the row is declared, so
        # this read cannot resolve to nothing and quietly drop a required job from the run.
        and (not row.applies or getattr(facts, row.applies))
    )


def check_outputs(required_outputs):
    """What check work owes: the outputs it declared, plus the verdicts on its inputs every check owes."""
    owed = list(required_outputs)
    if RequiredOutput.VERDICTS_INPUTS not in owed:
        owed.append(RequiredOutput.VERDICTS_INPUTS)
    return owed


def check_job(*, job_id, agent_contract=AgentContractName.CHECK, **business_fields):
    """Build executable check work while leaving its source in charge of identity and scope decisions."""
    payload = dict(business_fields)
    required_outputs = check_outputs(WorkflowJob(required_outputs=payload.pop("required_outputs", ())).required_outputs)
    payload.update(
        purpose=JobPurpose.CHECK,
        agent_contract=agent_contract,
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        required_outputs=required_outputs,
    )
    return WorkflowJob(job_id=job_id, **payload)


def agent_check_job(*, parent_job_id, objective, skill, scope, inputs, repository=""):
    """Check work an agent proposed beyond its run's plan: one shape, whichever result proposed it.

    Its id is the store's to derive from this content (`agent_job_id`), so it is left blank here, and a
    blank repository is left unset so it does not enter that content.
    """
    return check_job(
        job_id="",
        objective=objective,
        skill=skill,
        scope=list(scope),
        inputs=list(inputs),
        **({"repository": repository} if repository else {}),
        parent_job_id=parent_job_id,
        origin=JobOrigin.AGENT,
        phase=AGENT_CHECK_PHASE,
    )


def _plan_origin(section):
    """The origin plan work of one section is minted under: the floor's own, or a scenario's."""
    return JobOrigin.FLOOR if section == PlanSection.FLOOR else JobOrigin.SCENARIO


def plan_row_job(section, row, authority):
    """One ordinary pending plan row as the job that executes it."""
    return check_job(
        job_id=f"row-{section}-{row.id}",
        agent_contract=AgentContractName.RETEST if section == PlanSection.RETEST else AgentContractName.CHECK,
        objective=f"Execute plan row {row.id} of the {section} section",
        inputs=[row.id],
        scope=[row.target] if row.target else [],
        origin=_plan_origin(section),
        phase=plan_models_mod.SECTION_PHASE[section],
        required=True,
        # The row's own address, as fields rather than as a sentence: `dast plan-row` takes the section and
        # the id, and reading them back out of the objective would be prose parsing.
        plan_section=section,
        plan_rows=[row.id],
        concurrency_key=row.work_unit,
        **authority.job_fields(),
    )


def planned_jobs(plan, authority, *, phase=""):
    """The shared projection of unmaterialized plan work for scheduling and operator queries."""
    jobs = []
    for section in plan_models_mod.PLAN_SECTIONS:
        if phase and plan_models_mod.SECTION_PHASE[section] != phase:
            continue
        units = {}
        for row in plan.section_rows(section):
            if row.status == plan_models_mod.PlanRowStatus.PENDING:
                units.setdefault(("unit", row.work_unit) if row.work_unit else ("row", row.id), []).append(row)
        for rows in units.values():
            jobs.append(plan_work_unit_job(section, rows, authority) if rows[0].work_unit
                        else plan_row_job(section, rows[0], authority))
    return tuple(jobs)


def plan_work_unit_job(section, rows, authority):
    """One agent context for every row a scenario deliberately grouped into one work unit.

    The engine groups only on the explicit field. It knows neither the scenario nor the row id grammar.
    A perimeter scenario uses the asset as this value, so all skills for one asset share recon and
    authentication context while each row still owes its own verdict.
    """
    unit = rows[0].work_unit
    digest = hashlib.sha256(unit.encode("utf-8")).hexdigest()[:16]
    row_ids = [row.id for row in rows]
    return check_job(
        job_id=f"rows-{section}-unit-{digest}",
        objective=f"Execute {len(rows)} plan rows for work unit {unit}",
        inputs=row_ids,
        scope=[unit],
        origin=_plan_origin(section),
        phase=plan_models_mod.SECTION_PHASE[section],
        required=True,
        plan_section=section,
        plan_rows=row_ids,
        work_unit=unit,
        concurrency_key=unit,
        **authority.job_fields(),
    )
