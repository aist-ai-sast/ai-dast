"""Materialize and execute the scenario-owned steps of one workflow phase."""

from __future__ import annotations

from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import (
    JobExecutor,
    JobFailure,
    JobOrigin,
    JobPurpose,
    JobSettlement,
    JobStatus,
    SettlementOutcome,
    WorkflowJob,
)
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    facts as facts_mod,
    handlers as handlers_mod,
    stage_execution as stage_execution_mod,
)
from dastlib.workflow.engine_models import StageFailed
from dastlib.workflow.gate_resolution import settle_step_gate

#: What every scenario step's job is named by, before the step's own id.
_STEP_JOB_PREFIX = "step-"


def _step_job_id(step):
    return f"{_STEP_JOB_PREFIX}{step.id.replace(':', '-')}"


def run_scenario_handler(store, run_id, step, handler_callable, performed):
    """Run one scenario callable under the durable mechanical-job protocol."""
    job_id = _step_job_id(step)
    row = stage_execution_mod.prepare_mechanical_job(
        store,
        run_id,
        _scenario_job(step, job_id),
        interrupted_before=store.now(),
    )
    if row.status == JobStatus.COMPLETED:
        if store.step_settled(run_id, step):
            return
        raise StageFailed(step.id, f"completed job no longer satisfies {step.completion}")
    held = stage_execution_mod.held_decision(run_id, step.phase, row)
    if held is not None:
        raise StageFailed(step.id, "; ".join(held.reasons))

    executed = stage_execution_mod.execute_mechanical_job(
        store,
        run_id,
        job_id,
        handler_callable,
        outcome_for=lambda exit_status, error: _scenario_outcome(
            store, run_id, step, exit_status=exit_status, error=error
        ),
        result_for=lambda outcome: _scenario_result(step, outcome),
    )
    if not executed.claimed:
        raise StageFailed(step.id, "scenario operation is claimed by another worker")
    if not executed.outcome.ok:
        if executed.error is not None:
            raise StageFailed(step.id, executed.outcome.detail) from executed.error
        raise StageFailed(step.id, executed.outcome.detail)
    performed.append({"stage": step.id, "ok": True, "detail": ""})


def _scenario_outcome(store, run_id, step, *, exit_status, error):
    """Validate the callable result and the scenario-owned durable postcondition."""
    if error is not None:
        return handlers_mod.HandlerOutcome(ok=False, detail=f"raised {type(error).__name__}: {error}")
    if exit_status not in (None, 0):
        return handlers_mod.HandlerOutcome(ok=False, detail=f"handler {step.handler_id!r} exited {exit_status}")
    if not store.step_settled(run_id, step):
        return handlers_mod.HandlerOutcome(
            ok=False,
            detail=f"handler {step.handler_id!r} did not satisfy {step.completion}",
        )
    return handlers_mod.HandlerOutcome(ok=True)


def _scenario_result(step, outcome):
    """Project the scenario outcome to the existing mechanical result shape."""
    if outcome.ok:
        return JobSettlement(outcome=SettlementOutcome.SETTLED, outputs=[step.completion])
    return JobFailure(outcome=SettlementOutcome.FAILED, detail=outcome.detail)


def _scenario_job(step, job_id):
    return WorkflowJob(
        job_id=job_id,
        executor=JobExecutor.ENGINE,
        purpose=JobPurpose.MECHANICAL,
        objective=f"Perform this run's {step.id} scenario operation",
        required_outputs=[step.completion],
        origin=JobOrigin.SCENARIO,
        phase=step.phase,
        required=True,
    )


def scenario_steps(
    store, run_id, phase, *, mode, load_spec, callables, performed
):
    """Seed or execute every applicable scenario step of the current phase."""
    status = store.status(run_id)
    if not status.scenario_type:
        return None
    scenario = scenarios_registry_mod.resolve(status.scenario_type)
    # A run an earlier engine started may hold a mechanical step this scenario no longer has. Nothing here
    # would ever perform it, and the run would wait on it for good.
    store.withdraw_steps(
        run_id, phase, prefix=_STEP_JOB_PREFIX, declared={_step_job_id(step) for step in scenario.steps()},
    )
    spec = load_spec(status.target_name) if load_spec is not None else None
    steps = [
        step
        for step in scenario.steps()
        if step.phase == phase
        and facts_mod.step_applies(scenario, step, spec=spec)
    ]
    for step in steps:
        if _step_is_settled(store, run_id, step):
            continue
        held = settle_step_gate(
            store,
            run_id,
            step,
            phase,
            detail=f"required by {step.id}",
            mode=mode,
            load_spec=load_spec,
        )
        if held is not None:
            return held
        if step.seed_agent_job:
            _seed_agent_job(store, run_id, phase, step)
        elif step.handler_id:
            _execute_mechanical_step(store, run_id, step, callables, performed)
    return None


def _step_is_settled(store, run_id, step):
    """Whether the step owes nothing: its queue is settled, or its completion holds.

    A step the run reads no answer for — a completion form outside the vocabulary, or a verdicts file it
    cannot read — stops the phase with that named, rather than reading as settled or as owed.
    """
    try:
        if step.requests_queue:
            return store.queue_settled(run_id, step.requests_queue)
        return store.step_settled(run_id, step)
    except ValueError as unreadable:
        raise StageFailed(step.id, str(unreadable)) from unreadable


def _seed_agent_job(store, run_id, phase, step):
    job_id = _step_job_id(step)
    if any(job.job_id == job_id for job in store.ledger(run_id).jobs):
        return
    store.add_job(run_id, agent_job_for_step(step, facts_mod.authority(store.runs_dir, run_id)))


def agent_job_for_step(step, authority):
    """A scenario assignment before materialization; the queue and dispatcher share its identity."""
    return WorkflowJob(
            job_id=_step_job_id(step),
            agent_contract=step.agent_contract,
            agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
            purpose=step.seed_agent_job,
            objective=getattr(step, "objective", "")
            or f"Perform this run's {step.id} step",
            inputs=list(step.inputs),
            required_outputs=[step.completion],
            origin=JobOrigin.SCENARIO,
            phase=step.phase,
            required=True,
            concurrency_key=step.concurrency_key,
            **authority.job_fields(),
    )


def _execute_mechanical_step(store, run_id, step, callables, performed):
    callable_name = handlers_mod.scenario_callable(step.handler_id)
    handler_callable = callables.get(callable_name)
    if handler_callable is None:
        raise StageFailed(
            step.id,
            f"scenario declares handler_id {step.handler_id!r} but composition registered no callable",
        )
    run_scenario_handler(store, run_id, step, handler_callable, performed)
