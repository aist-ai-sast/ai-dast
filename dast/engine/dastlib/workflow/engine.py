"""What the run does next, decided from its own artifacts rather than by a model.

`workflow-next` drives ONE phase at a time: it performs that phase's mechanical stages, hands out the
agent work the phase owes under the wave cap, and announces the next phase only once this one holds no
required work. Every outcome is a job in the ledger, so the answer survives a crash — a stage that
completed is not performed again, and one interrupted mid-flight returns under its declared restart policy.

A run is driven by this dispatcher or by the orchestrator contract, never by both: a run that announced a
phase without a single stage row of this dispatcher's was driven by hand, and performing "its" stages now
would repeat effects that already happened. Such a run is refused rather than adopted.
"""

from __future__ import annotations

import dataclasses

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.workflow_models import (
    AgentContractName,
    JobStatus,
    RestartPolicy,
    RetryPolicy,
    WorkflowJob,
)
from dastlib.findings import check_publication
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    engine_jobs as engine_jobs_mod,
    engine_models as engine_models_mod,
    engine_review as engine_review_mod,
    facts as facts_mod,
    gate_resolution as gate_resolution_mod,
    handlers as handlers_mod,
    operations,
    queue_updates as queue_updates_mod,
    scenario_steps as scenario_steps_mod,
    stage_execution as stage_execution_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.store_core import job_is_due
from dastlib.workflow.store_transitions import CLAIM_REFUSALS

DECISION_KINDS = engine_jobs_mod.DECISION_KINDS
ENGINE_CLAIMANT = engine_jobs_mod.ENGINE_CLAIMANT
OPERATOR_OBJECTIVE_PHASE = engine_jobs_mod.OPERATOR_OBJECTIVE_PHASE
SKILL_GROWTH_JOB = engine_jobs_mod.SKILL_GROWTH_JOB
WAVE_BARRIER = engine_jobs_mod.WAVE_BARRIER
is_wave_barrier_id = engine_jobs_mod.is_wave_barrier_id
ANNOUNCE_PHASE = engine_jobs_mod.ANNOUNCE_PHASE
REFRESH_ARTIFACT_FACTS = engine_jobs_mod.REFRESH_ARTIFACT_FACTS
RECONCILE_BACKLOG = engine_jobs_mod.RECONCILE_BACKLOG
StageFailed = engine_jobs_mod.StageFailed
RunNotDriven = engine_jobs_mod.RunNotDriven
DecisionTraceNeed = engine_jobs_mod.DecisionTraceNeed
Decision = engine_jobs_mod.Decision
WaitReason = engine_models_mod.WaitReason
DecisionKind = engine_models_mod.DecisionKind
unbuildable_job_decision = engine_jobs_mod.unbuildable_job_decision
work_order = engine_jobs_mod.work_order
CORE_JOBS = engine_jobs_mod.CORE_JOBS
SKILL_AUDIT_PHASE = engine_jobs_mod.SKILL_AUDIT_PHASE

def advance(
    store, run_id, *, callables, facts, mode="unattended", load_spec=None, stages=handlers_mod.STAGES,
    closing=False, operations_only=False,
):
    """Drive the current phase and return the caller's single next action."""
    invoked_at = store.now()
    store.reconcile_dispositions(run_id)
    performed = []
    _refuse_a_run_this_dispatcher_did_not_drive(
        store, run_id, _known_phase(run_id, store.strict_state(run_id).phase), stages, closing=closing
    )
    if closing:
        _enter_closing_phase(store, run_id, callables, performed)
    while True:
        phase = _known_phase(run_id, store.strict_state(run_id).phase)
        gate = _gate_decision(
            store, run_id, phase, performed, closing=closing, operations_only=operations_only
        )
        if gate is not None:
            return gate
        _engine_operation(callables, REFRESH_ARTIFACT_FACTS, facts)
        applicable = [handler for handler in stages if handler.phase == phase and handler.applies_to(facts)]
        universal = _universal_hold(store, run_id, phase, closing=closing, mode=mode, load_spec=load_spec)
        if universal is not None:
            return universal.model_copy(update={"performed": tuple(performed)})
        before_agent = _before_agent_handlers(store, run_id, phase, applicable, closing)
        held = _run_stage_group(
            store,
            run_id,
            before_agent,
            invoked_at,
            callables,
            facts,
            performed,
            mode=mode,
            load_spec=load_spec,
            honor_ends_call=True,
        )
        if held is not None:
            return held
        gated = scenario_steps_mod.scenario_steps(
            store, run_id, phase, mode=mode, load_spec=load_spec, callables=callables, performed=performed
        )
        if gated is not None:
            return gated.model_copy(update={"performed": tuple(performed)})
        first = [row for row in applicable if closing and row.first_when_closing]
        held = _run_stage_group(
            store,
            run_id,
            first,
            invoked_at,
            callables,
            facts,
            performed,
            mode=mode,
            load_spec=load_spec,
            honor_ends_call=False,
        )
        if held is not None:
            return held
        work = _phase_work(
            store,
            run_id,
            phase,
            closing=closing,
            facts=facts,
            callables=callables,
            performed=performed,
            mode=mode,
            load_spec=load_spec,
        )
        if work is not None:
            return work.model_copy(update={"performed": tuple(performed)})
        closed = _close_phase(
            store,
            run_id,
            phase,
            [row for row in applicable if row not in first and row not in before_agent],
            invoked_at,
            callables,
            facts,
            performed,
            mode=mode,
            load_spec=load_spec,
        )
        if closed is not None:
            return closed


def _close_phase(store, run_id, phase, remaining, invoked_at, callables, facts, performed, *, mode,
                 load_spec):
    """Run what this phase still owes and move on. Returns a decision only when the run stops here."""
    held = _run_stage_group(
        store,
        run_id,
        remaining,
        invoked_at,
        callables,
        facts,
        performed,
        mode=mode,
        load_spec=load_spec,
        honor_ends_call=True,
    )
    if held is not None:
        return held
    if phase == plan_models_mod.PHASES[-1]:
        return _done_decision(store, run_id, phase, performed)
    _announce_next_phase(store, run_id, phase, callables)
    return None


def _gate_decision(store, run_id, phase, performed, *, closing, operations_only):
    """A host experiment, or an operator hold, answers before any stage of this phase runs."""
    operation = operations.next_action(store, run_id)
    if operation is not None:
        return operation
    if operations_only:
        return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, wait_reason=WaitReason.NO_OPERATION_READY)
    if not closing and store.queue_blocked(run_id):
        return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=phase,
                        wait_reason=WaitReason.OPERATOR_HOLD,
                        reasons=("operator hold: new work is paused",),
                        performed=tuple(performed))
    return None


def _enter_closing_phase(store, run_id, callables, performed):
    current = _known_phase(run_id, store.strict_state(run_id).phase)
    closing_phase = plan_models_mod.PHASES[-1]
    if current == closing_phase:
        return
    status = callables[ANNOUNCE_PHASE](closing_phase)
    if status not in (None, 0):
        raise StageFailed(
            f"phase-{closing_phase}-announcement",
            f"closing phase announcement exited {status}",
        )
    if store.strict_state(run_id).phase != closing_phase:
        raise StageFailed(
            f"phase-{closing_phase}-announcement",
            "the run state did not record the closing phase",
        )
    performed.append(
        {
            "stage": f"phase-{closing_phase}-announcement",
            "ok": True,
            "detail": f"closing moved the run from phase {current}",
        }
    )


def _engine_operation(callables, name, *arguments):
    """Perform one operation the dispatch loop owns itself, if this caller supplied it.

    Absence is tolerated rather than refused: a caller may drive the loop with a partial callable
    table, as the unit tests do, and these are not stages, so none of them has a postcondition that
    would be judged against work that did not happen. The composition root always installs both.
    The refresh is handed the structure this loop selects stages from, rather than refreshing one it
    closed over: the two used to be the same object only because the caller passed a matching pair,
    and a mismatched pair refreshed facts the loop never read while every artifact-gated stage
    silently stopped applying. What each operation means is stated where its name is declared.
    """
    operation = (callables or {}).get(name)
    if operation is not None:
        operation(*arguments)


def _universal_hold(store, run_id, phase, *, closing, mode, load_spec):
    if closing:
        return None
    return gate_resolution_mod.universal_gates(store, run_id, phase, mode=mode, load_spec=load_spec)


def _before_agent_handlers(store, run_id, phase, applicable, closing):
    before_agent = [row for row in applicable if row.before_agent]
    if closing:
        return before_agent
    prior_open = any(
        job.required
        and job.status in (JobStatus.PENDING, JobStatus.RUNNING)
        and job.phase in plan_models_mod.PHASES
        and plan_models_mod.PHASES.index(job.phase) < plan_models_mod.PHASES.index(phase)
        for job in store.ledger(run_id).jobs
    )
    return [] if prior_open else before_agent


def _run_stage_group(
    store,
    run_id,
    handlers,
    invoked_at,
    callables,
    facts,
    performed,
    *,
    mode,
    load_spec,
    honor_ends_call,
):
    for handler in handlers:
        settled_before = honor_ends_call and _stage_settled(store, run_id, handler)
        held = run_stage(
            store,
            run_id,
            handler,
            invoked_at,
            callables,
            facts,
            performed,
            mode=mode,
            load_spec=load_spec,
        )
        if held is not None:
            return held.model_copy(update={"performed": tuple(performed)})
        if honor_ends_call and handler.ends_call and not settled_before:
            return Decision(
                kind=DecisionKind.WAIT_WORK,
                run_id=run_id,
                phase=handler.phase,
                stage=handler.handler_id,
                reasons=(f"{handler.handler_id} is observable to the next call, not to this one",),
                call_again=True,
                performed=tuple(performed),
            )
    return None


def _done_decision(store, run_id, phase, performed):
    status = store.status(run_id)
    return Decision(
        kind=DecisionKind.DONE,
        run_id=run_id,
        phase=phase,
        outcome=status.outcome,
        complete=bool(status.completion.complete),
        reasons=tuple(status.completion.reasons),
        performed=tuple(performed),
    )


def _announce_next_phase(store, run_id, phase, callables):
    next_phase = plan_models_mod.PHASES[plan_models_mod.PHASES.index(phase) + 1]
    callables[ANNOUNCE_PHASE](next_phase)
    if store.strict_state(run_id).phase != next_phase:
        raise StageFailed(
            f"phase-{next_phase}-announcement",
            "the run state did not record the phase",
        )


def _known_phase(run_id, phase):
    """The run's phase, refused when it is not one this engine knows.

    `RunState` is permissive on read, so a hand-edited or foreign state file can carry anything; indexing
    the vocabulary with it would end the command in a traceback where the caller's contract has 3 and 4.
    """
    if phase not in plan_models_mod.PHASES:
        raise workflow_store_mod.WorkflowRunInvalid(
            f"run {run_id!r} records phase {phase!r}, which is not one of {plan_models_mod.PHASES}"
        )
    return phase


def _refuse_a_run_this_dispatcher_did_not_drive(store, run_id, phase, stages, *, closing=False):
    """Require dispatcher provenance and an armed target before any claim or effect.

    Earlier dispatcher phases leave stage rows. Their absence on an advanced run identifies a different
    orchestration contract, which this dispatcher must not replay. A complete pre-armed launch is accepted
    only through Phase 1; later phases require the immutable armed target snapshot.
    """
    armed = run_folder.armed_target_spec(store.runs_dir, run_id)
    if armed is None:
        # Present and unreadable is a different fact from absent, and its remedy is a different one: the
        # run WAS armed and its spec copy is torn, which no re-arming fixes.
        raise workflow_store_mod.WorkflowRunInvalid(
            f"run {run_id!r} has an armed target spec that cannot be read, so what it was armed with is unknown"
        )
    launch = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(store.runs_dir, run_id), None)
    if not armed and (closing or plan_models_mod.PHASES.index(phase) < plan_models_mod.PHASES.index("2")):
        launch_spec = kernel_mod.json_file_or_default(
            run_folder.workflow_launch_spec_file(store.runs_dir, run_id), None
        )
        if isinstance(launch, dict) and launch.get("phase_0_prepared") and isinstance(launch_spec, dict):
            return
    if not armed:
        raise RunNotDriven(
            f"run {run_id!r} was never armed: it carries neither a complete pre-armed launch nor a "
            "Phase 2 target snapshot"
        )
    earlier = [
        handler
        for handler in stages
        if plan_models_mod.PHASES.index(handler.phase) < plan_models_mod.PHASES.index(phase)
    ]
    if not earlier:
        return
    ledger = store.ledger(run_id)
    if any(engine_jobs_mod.stage_row(ledger, handler.handler_id) is not None for handler in earlier):
        return
    raise RunNotDriven(
        f"run {run_id!r} announced phase {phase} with no stage of an earlier phase recorded, so it was "
        "driven by the orchestrator contract; this dispatcher drives a run from its first phase or not "
        "at all"
    )


def _stage_settled(store, run_id, handler):
    """Whether this stage is already completed, asked before it is performed.

    `ends_call` reads this: a stage already settled by an earlier call must not end this one, or a run
    whose canary is long verified would answer `WAIT_WORK` for ever.
    """
    row = engine_jobs_mod.stage_row(store.ledger(run_id), handler.handler_id)
    return row is not None and row.status == JobStatus.COMPLETED


def run_stage(store, run_id, handler, invoked_at, callables, facts, performed, *, mode, load_spec):
    return stage_execution_mod.run_stage(
        store,
        run_id,
        handler,
        invoked_at,
        callables,
        facts,
        performed,
        mode=mode,
        load_spec=load_spec,
        decision_for_claim=_decision_for_claim,
    )


def _settle_reduced(store, run_id, handler, outcome, facts, performed):
    return stage_execution_mod.settle_reduced(store, run_id, handler, outcome, facts, performed)


#: The queue whose work each phase derives from what the run has recorded, and the verdict statuses that
#: earn a place in it. The contract path queues these by hand with `state-set --verify-add/--report-add`;
#: a dispatcher-driven run has no such hand, so the phase would pass with the false-positive challenge and
#: the finding reports never asked for.
DERIVED_QUEUES = queue_updates_mod.QUEUE_PHASES


def _mint_derived_queue_jobs(store, run_id, phase, facts, *, mode, load_spec, callables=None, performed=None):
    """Declare this phase's queue work from the verdicts the run recorded.

    QueueUpdater projects identities for both automatic and explicit admission. Its planned projection
    omits every obligation this run has already materialized, including operator tombstones.
    """
    # This phase's queue AND every earlier one's: a verdict first recorded after its phase closed would
    # otherwise skip that queue entirely — a finding found while writing up another gets a report and never
    # the challenge doctrine requires of it. The hand-out path already tolerates an earlier phase's job.
    due = [
        (queue_phase, queue_name)
        for queue_phase, queue_name in DERIVED_QUEUES.items()
        if plan_models_mod.PHASES.index(queue_phase) <= plan_models_mod.PHASES.index(phase)
    ]
    if not due:
        return
    status = store.status(run_id)
    scenario = scenarios_registry_mod.resolve(status.scenario_type) if status.scenario_type else None
    spec = load_spec(status.target_name) if load_spec is not None and status.target_name else None
    queue_steps = {
        step.requests_queue: step
        for step in (scenario.steps() if scenario is not None else ())
        if step.requests_queue and facts_mod.step_applies(scenario, step, spec=spec)
    }
    owed = queue_updates_mod.owed_queues(scenario, spec) if scenario is not None else queue_updates_mod.QUEUE_NAMES
    for queue_phase, queue_name in due:
        if queue_name not in owed:
            continue
        candidates = store.planned_queue_jobs(
            run_id, queue_name, report_tracker_required=facts.report_tracker_required,
        )
        if not candidates:
            continue
        step = queue_steps.get(queue_name)
        if step is not None:
            # Work arriving after its phase closed needs that phase's own preparation re-driven before its
            # gate is judged: the prod-access measurement taken when nothing owed a production verdict
            # answers a different question than the one now being asked, and its step reports itself
            # unsettled for exactly that reason.
            held = scenario_steps_mod.scenario_steps(
                store,
                run_id,
                queue_phase,
                mode=mode,
                load_spec=load_spec,
                callables=callables or {},
                performed=performed if performed is not None else [],
            )
            if held is not None:
                return held
            held = gate_resolution_mod.settle_step_gate(
                store,
                run_id,
                step,
                queue_phase,
                detail=f"required before late {queue_name} work from {step.id}",
                mode=mode,
                load_spec=load_spec,
            )
            if held is not None:
                return held
        for candidate in candidates:
            store.add_job(run_id, candidate)
    return None


def _mint_core_jobs(store, run_id, phase, facts):
    """Declare the universal agent work of this phase. Idempotent by the row's own stable id.

    A row may name one fact that makes it apply (`applies`), read the way a stage's does: work a target
    does not owe — preconditions for a spec that declares no dependency — must not hold its phase open.
    """
    declared = {job.job_id for job in store.ledger(run_id).jobs}
    for job in engine_jobs_mod.core_jobs(
        facts_mod.authority(store.runs_dir, run_id), facts, phase=phase
    ):
        if job.job_id not in declared:
            store.add_job(run_id, job)


def _finding_missing_decisions(store, run_id):
    """Confirmed findings whose authored decision trace has not landed yet.

    This is the Phase-6 between-wave guard, deliberately read from run artifacts rather than from chat or
    a job's claimed result. Phase 8's full audit remains the final authority and applies the same adequacy
    bar; this earlier guard catches the omission while the producing wave can still repair it.
    """
    with lifecycle_mod.transaction(store.runs_dir, run_id):
        rows = check_result_models_mod.RecordedCheckResults.from_list(
            lifecycle_mod.load_json(run_folder.check_results_file(store.runs_dir, run_id), [])
        )
        traces = analysis_models_mod.DecisionTraceSet.from_dict(
            check_publication.load_decisions(store.runs_dir, run_id)
        )
    missing = []
    for row in rows.rows:
        check_id = str(row.check_id or "")
        item = str(row.item or "")
        upper_id = check_id.upper()
        if row.status != VerdictStatus.VULN:
            continue
        if check_result_models_mod.is_derived_check_id(upper_id):
            continue
        target = str(row.target or "")
        trace = traces.get(row.identity)
        if trace is None or not trace.is_adequate_for_finding():
            missing.append(
                DecisionTraceNeed(
                    key=row.identity,
                    target=target,
                    item=item,
                )
            )
    return tuple({row.key: row for row in missing}.values())


def _claim_decision(store, run_id, job, *, wave=0):
    """Claim one job and project the ordinary RUN_AGENT decision."""
    try:
        claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=job.job_id, wave=wave)
    except workflow_store_mod.JobConflict:
        claim = None
    if claim is None:
        return Decision(
            kind=DecisionKind.WAIT_WORK,
            run_id=run_id,
            phase=job.phase,
            reasons=(f"{job.job_id} was claimed by another caller between the read and the claim",),
            job_ids=(job.job_id,),
        )
    return _decision_for_claim(store, run_id, claim)


def _decision_for_claim(store, run_id, claim):
    from dastlib.workflow.agent_contracts import contract_for

    contract = contract_for(claim.agent_contract)
    return Decision(
        kind=DecisionKind.RUN_AGENT,
        run_id=run_id,
        phase=claim.phase,
        job_id=claim.job_id,
        claim_token=claim.claim_token,
        attempt=claim.attempt,
        session_attempt=claim.session_attempt,
        concurrency_key=claim.concurrency_key,
        work_order=engine_jobs_mod.work_order_for(store, run_id, claim),
        agent_contract=claim.agent_contract,
        agent_profile=contract.profile,
        result_schema=contract.result_schema(claim.launch_mode),
    )


def _claim_eligible_decision(store, run_id, candidates, *, capacity, wave=0):
    claim = store.claim_eligible(
        run_id,
        ENGINE_CLAIMANT,
        candidate_job_ids=[job.job_id for job in candidates],
        capacity=capacity,
        wave=wave,
    )
    if claim is None:
        # Why it could not be claimed is the store's answer, not a guess here. An operator pause is
        # answered before this point, so what reaches it is an occupied session, concurrency key or
        # research reservation — each clears on its own, and the reason is what says so.
        obstacle = store.claim_obstacle_for(run_id, candidates[0]) if candidates else None
        return Decision(
            kind=DecisionKind.WAIT_WORK,
            run_id=run_id,
            phase=candidates[0].phase if candidates else "",
            wait_reason=obstacle,
            reasons=((CLAIM_REFUSALS[obstacle],) if obstacle is not None
                     else ("eligible work changed before the atomic claim",)),
            job_ids=tuple(job.job_id for job in candidates),
        )
    return _decision_for_claim(store, run_id, claim)


def _eligible_by_concurrency_key(pending, running):
    """Pending jobs whose opaque scenario key is not held by a running job."""
    held = {job.concurrency_key for job in running if job.concurrency_key}
    return [job for job in pending if not job.concurrency_key or job.concurrency_key not in held]


def _wave_repair(store, run_id, wave, missing):
    """Hand out the judgement work that repairs a failed between-wave decision-trace guard."""
    prefix = f"repair-phase-6-wave-{wave}-decisions-"
    repairs = [job for job in store.ledger(run_id).jobs if job.job_id.startswith(prefix)]
    open_repair = next((job for job in repairs if job.status in (JobStatus.PENDING, JobStatus.RUNNING)), None)
    if open_repair is not None:
        if open_repair.status == JobStatus.RUNNING:
            return Decision(
                kind=DecisionKind.WAIT_WORK,
                run_id=run_id,
                phase="6",
                reasons=(f"decision-trace repair for Phase 6 wave {wave} is in flight",),
                job_ids=(open_repair.job_id,),
            )
        return _claim_decision(store, run_id, open_repair, wave=wave)
    if repairs:
        previous = repairs[-1]
        if len(repairs) >= previous.retry.max_attempts or previous.restart_blocked:
            return Decision(
                kind=DecisionKind.WAIT_WORK,
                run_id=run_id,
                phase="6",
                wait_reason=WaitReason.REPAIR_BLOCKED,
                job_ids=(previous.job_id,),
                reasons=("Decision publication repair is bounded; reconcile its recorded failure before retrying",),
            )
        if not job_is_due(previous, store.now()):
            return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase="6", wait_reason=WaitReason.RETRY_BACKOFF,
                            job_ids=(previous.job_id,), reasons=("Decision repair retry is delayed",))
    job = WorkflowJob(
        job_id=f"{prefix}{len(repairs) + 1}",
        agent_contract="repair",
        agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
        purpose="troubleshoot",
        objective=(
            f"Before Phase 6 wave {wave + 1}, record an adequate authored decision trace for each "
            "confirmed finding produced so far. Preserve the verdicts and use their real evidence. "
            "Missing traces: " + "; ".join(row.item for row in missing)
        ),
        inputs=[row.key for row in missing],
        required_outputs=["decision-traces"],
        origin="engine",
        required=True,
        phase="6",
        wave_barrier_repair=True,
        repair_scope=workflow_models_mod.REPAIR_SCOPE,
        repair_source="check_results.json and decisions.json",
        repair_destinations=["decisions.json"],
        repair_decision_keys=[dataclasses.asdict(row) for row in missing],
        concurrency_key=f"repair:{run_id}",
        **facts_mod.authority(store.runs_dir, run_id),
    )
    store.add_job(run_id, job)
    return _claim_decision(store, run_id, job, wave=wave)


@dataclasses.dataclass(frozen=True)
class _WaveState:
    current_wave: int
    current: tuple
    running: tuple
    unassigned: tuple
    eligible_current: tuple
    eligible_unassigned: tuple
    capacity: int


@dataclasses.dataclass(frozen=True)
class _WaveProgress:
    resolved: bool
    decision: Decision | None = None


def _phase_six_wave_work(store, run_id, jobs, *, callables, performed):
    """Claim Phase-6 work in durable waves and close every non-final wave mechanically."""
    wave = _wave_state(store, run_id, jobs)
    progress = _wave_progress(store, run_id, wave)
    if progress.resolved:
        return progress.decision
    missing = _finding_missing_decisions(store, run_id)
    if missing:
        return _wave_repair(store, run_id, wave.current_wave, missing)
    barrier, held = _prepare_wave_barrier(store, run_id, wave.current_wave)
    if held is not None:
        return held
    if barrier.status != JobStatus.COMPLETED:
        _perform_wave_barrier(
            store, run_id, barrier,
            current_wave=wave.current_wave, callables=callables, performed=performed,
        )
    return _claim_eligible_decision(
        store,
        run_id,
        wave.unassigned,
        capacity=wave.capacity,
        wave=wave.current_wave + 1,
    )


def _wave_state(store, run_id, jobs):
    research = tuple(job for job in jobs
                     if job.phase == RunPhase.DEPTH and not getattr(job, "wave_barrier_repair", False))
    pending = tuple(job for job in research if job.status == JobStatus.PENDING)
    assigned = tuple(job for job in research if job.wave)
    current_wave = max((job.wave for job in assigned), default=0)
    current = tuple(job for job in research if job.wave == current_wave) if current_wave else ()
    running = tuple(job for job in current if job.status == JobStatus.RUNNING)
    current_pending = tuple(job for job in current if job.status == JobStatus.PENDING)
    unassigned = tuple(job for job in pending if not job.wave)
    return _WaveState(
        current_wave=current_wave,
        current=current,
        running=running,
        unassigned=unassigned,
        eligible_current=tuple(_eligible_by_concurrency_key(current_pending, running)),
        eligible_unassigned=tuple(_eligible_by_concurrency_key(unassigned, running)),
        capacity=facts_mod.execution_capacity(store.runs_dir, run_id),
    )


def _wave_progress(store, run_id, wave):
    if wave.eligible_current:
        return _WaveProgress(
            True,
            _claim_eligible_decision(
                store,
                run_id,
                wave.eligible_current,
                capacity=wave.capacity,
                wave=wave.current_wave,
            ),
        )
    if wave.running and wave.eligible_unassigned and len(wave.current) < wave.capacity:
        return _WaveProgress(
            True,
            _claim_eligible_decision(
                store,
                run_id,
                wave.eligible_unassigned,
                capacity=wave.capacity,
                wave=wave.current_wave,
            ),
        )
    if wave.running:
        held = f", {len(wave.unassigned)} held by execution capacity {wave.capacity}" if wave.unassigned else ""
        return _WaveProgress(
            True,
            Decision(
                kind=DecisionKind.WAIT_WORK,
                run_id=run_id,
                phase="6",
                reasons=(f"{len(wave.running)} job(s) in Phase 6 wave {wave.current_wave} in flight{held}",),
                job_ids=tuple(job.job_id for job in wave.running),
            ),
        )
    if wave.eligible_unassigned and (not wave.current_wave or len(wave.current) < wave.capacity):
        return _WaveProgress(
            True,
            _claim_eligible_decision(
                store,
                run_id,
                wave.eligible_unassigned,
                capacity=wave.capacity,
                wave=wave.current_wave or 1,
            ),
        )
    return _WaveProgress(not wave.unassigned)


def _prepare_wave_barrier(store, run_id, current_wave):
    barrier_id = f"phase-6-wave-{current_wave}-barrier"
    barrier = stage_execution_mod.prepare_mechanical_job(
        store,
        run_id,
        WorkflowJob(
            job_id=barrier_id,
            executor=ENGINE_CLAIMANT,
            purpose="mechanical",
            objective=f"Validate and durably sync Phase 6 wave {current_wave}",
            origin="engine",
            required=True,
            phase="6",
            retry=RetryPolicy(on_restart=RestartPolicy.FAIL),
        ),
        interrupted_before=store.now(),
    )
    if barrier.status != JobStatus.FAILED or not barrier.restart_blocked:
        return barrier, None
    return barrier, Decision(
        kind=DecisionKind.WAIT_WORK,
        run_id=run_id,
        phase="6",
        stage=barrier_id,
        reasons=(
            f"{barrier_id} may already have committed its durable snapshot; after the operator "
            "checks the destination, explicitly acknowledge a retry with "
            f"`{workflow_models_mod.retry_stage_command(run_id, barrier_id)}`",
        ),
    )


def _perform_wave_barrier(store, run_id, barrier, *, current_wave, callables, performed):
    def outcome_for(status, error):
        if error is not None:
            return handlers_mod.HandlerOutcome(ok=False, detail=f"{type(error).__name__}: {error}")
        if status not in (None, 0):
            return handlers_mod.HandlerOutcome(ok=False, detail=f"{WAVE_BARRIER} exited {status}")
        return handlers_mod.HandlerOutcome(ok=True)

    executed = stage_execution_mod.execute_mechanical_job(
        store,
        run_id,
        barrier.job_id,
        lambda: callables[WAVE_BARRIER](),
        outcome_for=outcome_for,
        result_for=lambda outcome: (
            {"outcome": "settled", "wave": current_wave}
            if outcome.ok
            else {"outcome": "failed", "detail": outcome.detail}
        ),
    )
    outcome = executed.outcome
    if not executed.claimed:
        outcome = handlers_mod.HandlerOutcome(ok=False, detail=f"{barrier.job_id} is claimed by another worker")
    performed.append({"stage": barrier.job_id, **outcome.to_dict()})


def _phase_work(
    store,
    run_id,
    phase,
    *,
    closing=False,
    facts,
    callables=None,
    performed=None,
    mode="unattended",
    load_spec=None,
):
    """Mint and hand out the agent work this run owes. Returns a decision to answer with, or None when
    nothing is open — which is what lets the run move to the next phase.

    A decision's `phase` names the phase the WORK belongs to, which is what a caller spawning an agent
    reads; it is not always the phase the run has announced, because an earlier phase's job can still be
    open.
    """
    gated = _mint_phase_jobs(
        store, run_id, phase, facts, mode=mode, load_spec=load_spec, callables=callables, performed=performed
    )
    if gated is not None:
        return gated
    _engine_operation(callables, RECONCILE_BACKLOG)
    jobs = _agent_jobs(store, run_id, phase, closing=closing)
    publication = _publication_decision(store, run_id, phase, jobs)
    if publication is not None:
        return publication
    handed_back = _handed_back_jobs(jobs)
    waiting_for_retry = _apply_retry_policy(store, run_id, handed_back)
    if handed_back:
        jobs = _agent_jobs(store, run_id, phase, closing=closing)
    if waiting_for_retry and not _any_job_is_open(jobs):
        return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=phase, wait_reason=WaitReason.RETRY_BACKOFF,
                        reasons=("retry delayed by the durable retry policy",),
                        job_ids=tuple(job.job_id for job in waiting_for_retry))
    wave = _wave_work_if_owed(
        store, run_id, phase, jobs, closing=closing, callables=callables, performed=performed
    )
    if wave is not None:
        return wave
    return _dispatch_decision(store, run_id, phase, jobs)


def _mint_phase_jobs(store, run_id, phase, facts, *, mode, load_spec, callables, performed):
    """Mint everything this phase owes. Returns a decision only when minting itself is gated."""
    _mint_plan_jobs(store, run_id, phase)
    _mint_core_jobs(store, run_id, phase, facts)
    _mint_operator_objective_jobs(store, run_id, phase)
    engine_review_mod.mint_review_loop_jobs(store, run_id, phase)
    return _mint_derived_queue_jobs(
        store, run_id, phase, facts, mode=mode, load_spec=load_spec, callables=callables, performed=performed
    )


def _agent_jobs(store, run_id, phase, *, closing):
    ledger = store.ledger(run_id)
    return [job for job in engine_jobs_mod.agent_jobs(ledger, phase) if not closing or job.phase == phase]


def _publication_decision(store, run_id, phase, jobs):
    """An accepted answer is written down before anything else is handed out."""
    pending = next((job for job in jobs if job.status == JobStatus.PUBLICATION_PENDING), None)
    if pending is None:
        return None
    if not job_is_due(pending, store.now()):
        return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=phase, wait_reason=WaitReason.RETRY_BACKOFF,
                        reasons=("accepted result is waiting for its publication retry",))
    return Decision(
        kind=(DecisionKind.COMMIT_REPAIR if pending.agent_contract == AgentContractName.REPAIR
              else DecisionKind.COMMIT_RESULT),
        run_id=run_id,
        phase=pending.phase,
        job_id=pending.job_id,
        attempt=pending.attempt,
        concurrency_key=pending.concurrency_key,
        work_order=engine_jobs_mod.work_order_for(store, run_id, pending),
    )


def _handed_back_jobs(jobs):
    """`workflow-fail` means the session failed to produce its contract result. A business-negative answer
    is recorded as not-tested/inconclusive and COMPLETES the job; a failed agent claim is therefore
    retryable work. Closing mode follows the same policy: an incomplete Phase-9 cleanup must be handed
    out again before Python verifies it and disconnects. Jobs that chose a non-requeue policy stay
    terminal and make completion honestly false.
    """
    return [
        job for job in jobs
        if job.status == JobStatus.FAILED and job.required and job.retry.on_restart == RestartPolicy.REQUEUE
    ]


def _retry_is_affordable(job):
    """An attempt is a whole agent session paid in full, so work that has failed the same way as often as
    its policy allows stops being handed out and becomes a person's to settle. Only attempts another
    attempt would reproduce count; anything that may settle next time is handed back as before.
    """
    return job.futile_attempts < job.retry.max_futile_attempts and job.attempt < job.retry.max_attempts


def _apply_retry_policy(store, run_id, handed_back):
    """Requeue what may still settle, abandon what is exhausted, and return what is only waiting."""
    waiting_for_retry = []
    for job in handed_back:
        if not _retry_is_affordable(job):
            store.abandon_exhausted_retry(run_id, job.job_id)
        elif job_is_due(job, store.now()):
            store.requeue(run_id, job.job_id)
        else:
            waiting_for_retry.append(job)
    return waiting_for_retry


def _any_job_is_open(jobs):
    return any(job.status in (JobStatus.PENDING, JobStatus.RUNNING) for job in jobs)


def _earlier_phase_still_open(jobs):
    """Earlier-phase obligations retain priority. Once Phase 6 is the oldest open work, its own durable
    wave protocol owns claiming; the generic cap elsewhere remains for every other phase.
    """
    return any(
        job.status in (JobStatus.PENDING, JobStatus.RUNNING, JobStatus.WAITING)
        and plan_models_mod.PHASES.index(job.phase) < plan_models_mod.PHASES.index("6")
        for job in jobs
    )


def _wave_work_if_owed(store, run_id, phase, jobs, *, closing, callables, performed):
    if closing or phase != RunPhase.DEPTH or _earlier_phase_still_open(jobs):
        return None
    return _phase_six_wave_work(
        store, run_id, jobs, callables=callables or {}, performed=performed if performed is not None else []
    )


def _dispatch_decision(store, run_id, phase, jobs):
    """Claim what capacity allows, otherwise say what the run is waiting on.

    What occupies the ceiling is `workflow_models.running_agent_jobs`, asked rather than spelled
    again, so this gate and the claim path it fronts cannot come to answer the same number
    differently as conditions are added to one of them.
    """
    running = workflow_models_mod.running_agent_jobs(jobs)
    pending = [job for job in jobs if job.status == JobStatus.PENDING]
    eligible = _eligible_by_concurrency_key(pending, running)
    capacity = facts_mod.execution_capacity(store.runs_dir, run_id)
    if eligible and len(running) < capacity:
        return _claim_eligible_decision(store, run_id, eligible, capacity=capacity)
    if running:
        return Decision(
            kind=DecisionKind.WAIT_WORK,
            run_id=run_id,
            phase=running[0].phase,
            reasons=(
                f"{len(running)} job(s) in flight, oldest in phase {running[0].phase}"
                + (f", {len(pending)} held by execution capacity {capacity}" if pending else ""),
            ),
            job_ids=tuple(job.job_id for job in running),
        )
    waiting = [job for job in jobs if job.status == JobStatus.WAITING]
    if waiting:
        return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=waiting[0].phase,
                        wait_reason=WaitReason.OPERATION_WAIT,
                        job_ids=tuple(job.job_id for job in waiting),
                        reasons=("registered experiment is supervised by the host",))
    return None


def _mint_operator_objective_jobs(store, run_id, phase):
    """Mint sealed operator objectives as required research-phase jobs."""
    if phase != OPERATOR_OBJECTIVE_PHASE:
        return
    launch = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(store.runs_dir, run_id), None)
    if not isinstance(launch, dict):
        return
    # Job scope comes from the resolved armed surface, not the pre-snapshot launch approximation.
    scope = list(facts_mod.armed_assets(store.runs_dir, run_id))
    declared = {job.job_id for job in store.ledger(run_id).jobs}
    for row in launch.get("operator_objectives", []):
        if not isinstance(row, dict) or not row.get("id") or not row.get("objective"):
            continue
        if str(row["id"]) in declared:
            continue
        store.add_job(
            run_id,
            WorkflowJob(
                job_id=str(row["id"]),
                agent_contract="research",
                agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
                purpose="custom",
                objective=str(row["objective"]),
                scope=scope,
                inputs=[],
                required_outputs=["operator-objective-result"],
                origin="operator",
                required=True,
                phase=OPERATOR_OBJECTIVE_PHASE,
            ),
        )
        declared.add(str(row["id"]))


ReviewLoop = engine_review_mod.ReviewLoop
REVIEW_LOOPS = engine_review_mod.REVIEW_LOOPS


def _mint_plan_jobs(store, run_id, phase):
    """Declare one job per explicit work unit, otherwise one per pending plan row.

    Minting is idempotent by the row's own address: a row already declared is the same job, and a row the
    plan settled is not declared at all.
    """
    sections = [section for section in plan_models_mod.PLAN_SECTIONS if plan_models_mod.SECTION_PHASE[section] == phase]
    if not sections:
        return
    plan = plan_models_mod.CheckPlan.model_validate(
        kernel_mod.jload(run_folder.check_plan_file(store.runs_dir, run_id), {})
    )
    declared = {job.job_id for job in store.ledger(run_id).jobs}
    for job in engine_jobs_mod.planned_jobs(plan, facts_mod.authority(store.runs_dir, run_id), phase=phase):
        if job.job_id not in declared:
            store.add_job(run_id, job)
            declared.add(job.job_id)


def _state(store, run_id):
    return stage_execution_mod.state(store, run_id)
