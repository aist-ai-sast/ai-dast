"""Execute one mechanical workflow stage under its durable ledger claim."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from dastlib import aist_export as aist_export_mod, kernel as kernel_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod, workflow_models as workflow_models_mod
from dastlib.domain.workflow_models import (
    AgentContractName,
    EventLevel,
    FailureCause,
    JobExecutor,
    JobFailure,
    JobOrigin,
    JobPurpose,
    JobSettlement,
    JobStatus,
    RetryPolicy,
    SettlementOutcome,
    UnrecoverablePolicy,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.workflow import (
    facts as facts_mod,
    gates as gates_mod,
    handlers as handlers_mod,
)
from dastlib.workflow.engine_models import ENGINE_CLAIMANT, Decision, DecisionKind, StageFailed, WaitReason
from dastlib.workflow.store_core import job_is_due


@dataclass(frozen=True)
class _StagePreparation:
    row: Any = None
    decision: Decision | None = None
    should_perform: bool = True


@dataclass(frozen=True)
class MechanicalExecution:
    """The result of one claimed callable, before its caller applies business policy."""

    outcome: Any = None
    error: Exception | None = None
    claimed: bool = True


def prepare_mechanical_job(
    store,
    run_id,
    job,
    *,
    interrupted_before,
    reopen_completed=False,
):
    """Materialize and recover one mechanical row without deciding what completion means.

    `reopen_completed` is the caller's judgement that a completed row's answer went stale. A failed row
    within its retry bound is returned to pending; one that spent its bound stays failed and terminal,
    with a person told, so `held_decision` answers for it and the stage is not performed again.
    """
    row = stage_row(store.ledger(run_id), job.job_id)
    if row is None:
        return store.add_job(run_id, job)
    if row.status == JobStatus.COMPLETED and reopen_completed:
        # A mechanical job opens no model session, so there is none to continue.
        store.reopen(run_id, job.job_id, continues_session=False)
        row = stage_row(store.ledger(run_id), job.job_id)
    if row is not None and row.status == JobStatus.RUNNING:
        store.recover(run_id, interrupted_before=interrupted_before, job_id=job.job_id)
        row = stage_row(store.ledger(run_id), job.job_id)
    if row is not None and row.spent_its_bound:
        return store.abandon_exhausted_retry(run_id, job.job_id)
    if row is not None and row.status == JobStatus.FAILED and not row.restart_blocked:
        row = store.requeue(run_id, job.job_id)
    return row


def held_decision(run_id, phase, row):
    """The wait a prepared mechanical row holds dispatch with, or `None` when it may be performed.

    A row that may already have produced its non-repeatable effect, and one that spent its retry bound,
    each wait for an operator to release it with `workflow-retry-stage`; the reason names the command.
    """
    if row is None or row.status != JobStatus.FAILED:
        return None
    if row.restart_blocked:
        reason = (
            f"{row.job_id} may already have produced its non-repeatable effect; after the operator checks "
            "the durable destination, explicitly acknowledge a retry with "
            f"`{workflow_models_mod.retry_stage_command(run_id, row.job_id)}`"
        )
    elif row.spent_its_bound:
        reason = (
            f"{row.job_id} spent its retry bound; after the operator resolves the cause its operator action "
            f"names, release it with `{workflow_models_mod.retry_stage_command(run_id, row.job_id)}`"
        )
    else:
        return None
    return Decision(kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=phase, stage=row.job_id, reasons=(reason,))


def execute_mechanical_job(
    store,
    run_id,
    job_id,
    handler_callable,
    *,
    outcome_for: Callable[[Any, Exception | None], Any],
    result_for: Callable[[Any], JobSettlement | JobFailure],
):
    """Claim, invoke and settle one prepared mechanical job exactly once.

    `result_for` answers a `JobSettlement` for an outcome that is ok and a `JobFailure` for one that is not.
    """
    claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=job_id)
    if claim is None:
        return MechanicalExecution(claimed=False)
    exit_status = None
    error = None
    try:
        exit_status = handler_callable()
    except SystemExit as refusal:
        exit_status = refusal.code if isinstance(refusal.code, int) else 1
    except Exception as caught:  # noqa: BLE001 - every fault must settle the held claim
        error = caught
    outcome = outcome_for(exit_status, error)
    if outcome.ok:
        store.complete(run_id, job_id, claim.claim_token, result_for(outcome))
    else:
        store.fail(run_id, job_id, claim.claim_token, result_for(outcome),
                   cause=FailureCause(awaits_answer=outcome.gate_request is not None))
    return MechanicalExecution(outcome=outcome, error=error)


def run_stage(
    store,
    run_id,
    handler,
    invoked_at,
    callables,
    facts,
    performed,
    *,
    mode,
    load_spec,
    decision_for_claim: Callable[..., Decision],
):
    """Perform or resume one stage and return any decision that holds dispatch."""
    prepared = _prepare_stage(store, run_id, handler, invoked_at, facts)
    if prepared.decision is not None:
        return prepared.decision
    if not prepared.should_perform:
        return None
    outcome = perform(
        store,
        run_id,
        handler,
        callables=callables,
        facts=facts,
    )
    performed.append({"stage": handler.handler_id, **outcome.to_dict()})
    if outcome.gate_request is not None:
        return _resolve_outcome_gate(
            store,
            run_id,
            handler,
            outcome,
            mode=mode,
            load_spec=load_spec,
        )
    if outcome.ok:
        return None
    return _handle_failed_outcome(
        store,
        run_id,
        handler,
        outcome,
        facts,
        performed,
        decision_for_claim,
    )


def stage_job(handler):
    """The registered stage's work order, shared by query and execution."""
    return WorkflowJob(
        job_id=handler.handler_id,
        executor=JobExecutor.ENGINE,
        purpose=JobPurpose.MECHANICAL,
        objective=handler.objective,
        origin=JobOrigin.ENGINE,
        phase=handler.phase,
        # The handler states whether the run depends on this stage; `required` is how the completion
        # predicate reads that statement, so it is derived here rather than decided a second time.
        required=handler.on_unrecoverable is not UnrecoverablePolicy.UNAFFECTED,
        required_outputs=[handler.postcondition_output],
        retry=RetryPolicy(on_restart=handler.restart),
    )


def _prepare_stage(store, run_id, handler, invoked_at, facts):
    current = stage_row(store.ledger(run_id), handler.handler_id)
    if (handler.honours_retry_delay and current is not None and current.status == JobStatus.FAILED
            and not current.restart_blocked and not job_is_due(current, store.now())):
        return _StagePreparation(row=current, decision=Decision(
            kind=DecisionKind.WAIT_WORK, run_id=run_id, phase=handler.phase, stage=handler.handler_id,
            wait_reason=WaitReason.RETRY_BACKOFF, job_ids=(current.job_id,),
            reasons=("mechanical stage retry is delayed; its dependent repair cannot be regenerated yet",),
        ))
    job = stage_job(handler)
    row = prepare_mechanical_job(
        store,
        run_id,
        job,
        interrupted_before=invoked_at,
        reopen_completed=handler.stale is not None and handler.stale(facts),
    )
    if row is not None and row.status == JobStatus.COMPLETED:
        return _StagePreparation(row=row, should_perform=False)
    held = held_decision(run_id, handler.phase, row)
    if held is not None:
        return _StagePreparation(row=row, decision=held)
    if row is not None and row.status != JobStatus.PENDING:
        return _StagePreparation(
            row=row,
            decision=Decision(
                kind=DecisionKind.WAIT_WORK,
                run_id=run_id,
                phase=handler.phase,
                stage=handler.handler_id,
                reasons=(f"{handler.handler_id} is held by its restart policy ({row.status})",),
            ),
        )
    return _StagePreparation(row=row)


def _resolve_outcome_gate(store, run_id, handler, outcome, *, mode, load_spec):
    try:
        gate, _answer = gates_mod.settle(
            store.runs_dir,
            run_id,
            outcome.gate_request,
            mode=mode,
            load_spec=load_spec,
            event=lambda operation, message: store.record_event(
                run_id, operation, message, phase=handler.phase, level=EventLevel.WARN
            ),
        )
    except gates_mod.GateUnanswerable as unanswered:
        return Decision(
            kind=DecisionKind.WAIT_GATE,
            run_id=run_id,
            phase=handler.phase,
            stage=handler.handler_id,
            gate=outcome.gate_request.gate_name,
            reasons=(str(unanswered), outcome.gate_request.detail),
        )
    store.requeue(run_id, handler.handler_id)
    return Decision(
        kind=DecisionKind.WAIT_WORK,
        run_id=run_id,
        phase=handler.phase,
        stage=handler.handler_id,
        reasons=(f"gate {gate.name!r} settled; retrying its mechanical stage",),
        call_again=True,
    )


def _handle_failed_outcome(
    store,
    run_id,
    handler,
    outcome,
    facts,
    performed,
    decision_for_claim,
):
    failed = stage_row(store.ledger(run_id), handler.handler_id)
    # A stage that spent its retry bound is not performed again, so a repair for it would answer nothing.
    repairable = callable(handler.failure_work) and not (failed is not None and failed.spent_its_bound)
    repair = handler.failure_work(facts) if repairable else None
    destinations = (
        aist_export_mod.repairable_primary_finding_destinations(store.runs_dir, run_id, store.reports_dir)
        if repair
        else ()
    )
    if repair and destinations:
        return _create_repair_job(
            store,
            run_id,
            handler,
            repair,
            destinations,
            decision_for_claim,
            attempt=failed.attempt if failed is not None else 1,
        )
    if settle_reduced(store, run_id, handler, outcome, facts, performed):
        return None
    raise StageFailed(handler.handler_id, outcome.detail)


def _create_repair_job(
    store,
    run_id,
    handler,
    repair,
    destinations,
    decision_for_claim,
    *,
    attempt,
):
    job_id = f"repair-{handler.handler_id}-{attempt}"
    store.add_job(
        run_id,
        WorkflowJob(
            job_id=job_id,
            agent_contract=AgentContractName.REPAIR,
            agent_execution_version=workflow_models_mod.AGENT_EXECUTION_VERSION,
            origin=JobOrigin.ENGINE,
            phase=handler.phase,
            required=handler.on_unrecoverable is not UnrecoverablePolicy.UNAFFECTED,
            repair_scope=workflow_models_mod.REPAIR_SCOPE,
            repair_destinations=list(destinations),
            concurrency_key=f"repair:{run_id}",
            purpose=repair.purpose,
            objective=repair.objective,
            inputs=list(repair.inputs),
            required_outputs=list(repair.required_outputs),
            **facts_mod.authority(store.runs_dir, run_id).job_fields(),
        ),
    )
    claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=job_id)
    if claim is None:
        return Decision(
            kind=DecisionKind.WAIT_WORK,
            run_id=run_id,
            phase=handler.phase,
            stage=handler.handler_id,
            job_ids=(job_id,),
            reasons=(f"{job_id} was claimed by another caller",),
        )
    return decision_for_claim(store, run_id, claim).model_copy(update={"stage": handler.handler_id})


def settle_reduced(store, run_id, handler, outcome, facts, performed):
    """Settle a reduced effect only when the handler explicitly permits it.

    Never for a stage the failure just held at its retry bound: a person has been told to release it, and
    settling it here would complete what that operator action says is held.
    """
    if handler.on_unrecoverable != UnrecoverablePolicy.CONTINUE:
        return False
    failed = stage_row(store.ledger(run_id), handler.handler_id)
    if failed is not None and failed.spent_its_bound:
        return False
    postcondition = handler.check(state(store, run_id), exit_status=None, context=facts)
    if not postcondition.ok:
        return False
    detail = f"{outcome.detail}; its effect is present but reduced"
    store.requeue(run_id, handler.handler_id)
    claim = store.claim(run_id, ENGINE_CLAIMANT, job_id=handler.handler_id)
    if claim is None:
        return False
    store.complete(
        run_id,
        handler.handler_id,
        claim.claim_token,
        JobSettlement(
            outcome=SettlementOutcome.SETTLED, outputs=[handler.postcondition_output], ok=True, detail=detail,
        ),
    )
    store.record_event(
        run_id,
        WorkflowOperation.STAGE_DEGRADED,
        f"{handler.handler_id}: {detail}",
        level=EventLevel.WARN,
        phase=handler.phase,
    )
    if performed and performed[-1].get("stage") == handler.handler_id:
        performed[-1] = {
            "stage": handler.handler_id,
            "ok": True,
            "detail": detail,
        }
    return True


def perform(store, run_id, handler, *, callables, facts):
    """Run one stage under a claim and persist its postcondition result."""
    def outcome_for(exit_status, error):
        if isinstance(error, gates_mod.GateRequest):
            return handlers_mod.HandlerOutcome(
                ok=False,
                detail=f"waiting for gate {error.gate_name}: {error.detail}",
                gate_request=error,
            )
        if error is not None:
            return handlers_mod.HandlerOutcome(
                ok=False,
                detail=f"{handler.callable_name} raised {type(error).__name__}: {error}",
            )
        return handler.check(state(store, run_id), exit_status=exit_status, context=facts)

    def result_for(outcome):
        if outcome.gate_request is not None:
            return JobFailure(outcome=SettlementOutcome.WAITING_GATE, **outcome.to_dict())
        if outcome.ok:
            return JobSettlement(
                outcome=SettlementOutcome.SETTLED, outputs=[handler.postcondition_output], **outcome.to_dict()
            )
        return JobFailure(outcome=SettlementOutcome.FAILED, outputs=[], **outcome.to_dict())

    executed = execute_mechanical_job(
        store,
        run_id,
        handler.handler_id,
        lambda: callables[handler.callable_name](),
        outcome_for=outcome_for,
        result_for=result_for,
    )
    if not executed.claimed:
        return handlers_mod.HandlerOutcome(ok=False, detail=f"{handler.handler_id} is claimed by another worker")
    return executed.outcome


def stage_row(ledger, handler_id):
    return next((job for job in ledger.jobs if job.job_id == handler_id), None)


def state(store, run_id):
    return plan_models_mod.RunState.model_validate(
        kernel_mod.jload(run_folder.run_state_file(store.runs_dir, run_id), {})
    )
