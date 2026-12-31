"""Drive workflow decisions while the deployment runner owns process supervision."""

from __future__ import annotations

import contextlib
import logging
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from pydantic import ValidationError

from dastlib.domain.domain_base import refused_fields
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import LaunchMode, OperatorClassification, OperatorImpact
from dastlib.observability import token_usage
from dastlib.run import gateway_spool
from dastlib.run.runner_models import (
    PreparedJobDecision,
    RecoveredJobClaim,
    RepairFinalizationDecision,
)
from dastlib.session_pool import ExecutionKind
from dastlib.workflow import engine_models
from dastlib.workflow.engine_models import DecisionKind, DispatchRefusal

logger = logging.getLogger("dast-runner")


@dataclass(frozen=True)
class WorkflowRunRequest:
    """Immutable host context for one dispatcher attachment."""

    runs_root: str
    project_root: str
    run_id: str
    launch_request: Mapping[str, Any]
    scan_cli: str
    scan_run_dir: str
    spool_dir: str
    grace_seconds: int
    poll_seconds: int
    popen: Any
    engine_run: Callable[..., Any]
    session_capacity: int | None
    mode: str

    @property
    def target(self) -> str:
        return str(self.launch_request["target"])


@dataclass(frozen=True)
class WorkflowRunServices:
    """Late-bound operations supplied by the deployed runner entry point."""

    bind_run: Callable[[str], Any]
    configured_session_capacity: Callable[[int | None], int]
    record_execution_policy: Callable[[str, int], None]
    stop_requested: Callable[[str], bool]
    run_has_footprint: Callable[[str], bool]
    terminal_outcome_status: Callable[[str], dict]
    settle_workflow_run: Callable[..., int]
    engine_json: Callable[..., tuple[int, Any]]
    record_terminal_issue: Callable[..., None]
    hand_back: Callable[..., None]
    session_pool: Callable[[int], Any]
    fail_recovered_job: Callable[..., None]
    install_requested_host_packages: Callable[..., None]
    finalize_settled_repair: Callable[..., None]
    run_job_session: Callable[..., Any]
    replay_agent_result: Callable[..., Any]


@dataclass
class _DispatchState:
    closing: bool
    next_usage_capture: float = 0.0
    pending_installs: list[str] = field(default_factory=list)
    attempted_package_sets: set[frozenset[str]] = field(default_factory=set)


class _Action(Enum):
    CONTINUE = "continue"
    STOP = "stop"
    RETURN = "return"


@dataclass(frozen=True)
class _Step:
    action: _Action
    result: dict | None = None


_CONTINUE = _Step(_Action.CONTINUE)
_STOP = _Step(_Action.STOP)


class _Attended:
    """An operator's session drives the run: what needs a person or a session goes back to it."""

    def bootstrap_arguments(self, _request) -> list[str]:
        return []

    def hand_over(self, decision: dict) -> _Step | None:
        """The step that gives `decision` to whoever called, or None when this process acts on it."""
        return _Step(_Action.RETURN, decision)

    def settle(self, request, services, *, stopped: bool = False) -> int | dict:
        del stopped
        return services.terminal_outcome_status(request.scan_run_dir)


class _Unattended:
    """Nobody is asked: this process runs the sessions and settles the run it was given."""

    def bootstrap_arguments(self, request) -> list[str]:
        return ["--target", request.target, "--mode", request.mode]

    def hand_over(self, decision: dict) -> _Step | None:
        del decision
        return None

    def settle(self, request, services, *, stopped: bool = False) -> int | dict:
        return services.settle_workflow_run(
            request.runs_root,
            request.project_root,
            request.run_id,
            request.scan_run_dir,
            request.spool_dir,
            stopped=stopped,
            run=request.engine_run,
        )


#: What differs between the launch modes. The dispatcher asks it and never the mode.
_SUPERVISION = {LaunchMode.ATTENDED: _Attended(), LaunchMode.UNATTENDED: _Unattended()}


def drive_workflow_run(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
) -> int | dict:
    """Drive one run through bootstrap, dispatch, and terminal hand-back."""
    if request.mode not in _SUPERVISION:
        raise ValueError(f"unsupported immutable workflow mode {request.mode!r}")
    services.bind_run(request.run_id)
    logger.info(
        "Driving run %s for target %s through the workflow",
        request.run_id,
        request.target,
    )
    capacity = services.configured_session_capacity(request.session_capacity)
    services.record_execution_policy(request.scan_run_dir, capacity)
    stopped_before_dispatch = _stop_requested(request, services)
    early_result = _stop_before_start(request, services, stopped_before_dispatch)
    if early_result is not None:
        return early_result

    bootstrap_result = _bootstrap(request, services)
    if bootstrap_result is not None:
        return bootstrap_result

    logger.info("run %s: session pool capacity is %s", request.run_id, capacity)
    returned = _dispatch(
        request,
        services,
        capacity=capacity,
        closing=stopped_before_dispatch,
    )
    if returned is not None:
        return returned
    return _close_and_settle(request, services)


def _stop_before_start(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    stopped: bool,
) -> int | dict | None:
    if not stopped:
        return None
    if services.run_has_footprint(request.scan_run_dir):
        logger.info(
            "run %s: stop predates this driver; existing run work will drain into closing",
            request.run_id,
        )
        return None
    logger.info(
        "run %s: stop requested before it started; nothing is dispatched",
        request.run_id,
    )
    return _SUPERVISION[request.mode].settle(request, services, stopped=True)


def _bootstrap(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
) -> int | dict | None:
    supervision = _SUPERVISION[request.mode]
    arguments = ["workflow-bootstrap", request.run_id, *supervision.bootstrap_arguments(request)]
    status, decision = services.engine_json(
        request.project_root,
        [*arguments, "--json"],
        run=request.engine_run,
    )
    try:
        outcome = engine_models.BootstrapOutcome.model_validate(decision)
    except ValidationError:
        outcome = None
    if status == 0 and outcome is not None and outcome.kind is engine_models.BootstrapKind.READY:
        return None
    if status == 0 and isinstance(decision, dict) and (handed := supervision.hand_over(decision)) is not None:
        return handed.result
    reasons = "; ".join(outcome.reasons) if outcome is not None else ""
    logger.error(
        "run %s: its mechanical bootstrap did not become READY (exit %s)%s",
        request.run_id,
        status,
        f": {reasons}" if reasons else "",
    )
    if services.run_has_footprint(request.scan_run_dir):
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.AUTHORITY_REQUIRED,
            impact=OperatorImpact.COVERAGE,
            action="Resolve the recorded bootstrap refusal before starting another autonomous run",
            error=reasons or f"workflow bootstrap exited {status}",
            phase=RunPhase.SPEC,
            stage="workflow-bootstrap",
            run=request.engine_run,
        )
        _close_run(request, services)
    return _SUPERVISION[request.mode].settle(request, services)


def _dispatch(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    *,
    capacity: int,
    closing: bool,
) -> dict | None:
    state = _DispatchState(closing=closing)
    try:
        with services.session_pool(capacity) as pool:
            while True:
                _publish_live_usage(request, state)
                _observe_stop(request, services, state)
                if state.closing and pool.active:
                    _reap_completions(request, services, pool)
                    continue
                _install_requested_packages(request, services, state)
                if pool.model_active >= pool.capacity:
                    step = _next_step(request, services, state, pool, operations_only=True)
                    if step.action is _Action.STOP:
                        break
                    _reap_completions(request, services, pool)
                    continue
                step = _next_step(request, services, state, pool)
                if step.action is _Action.CONTINUE:
                    continue
                if step.action is _Action.RETURN:
                    _drain(request, services, pool)
                    return step.result
                break
            _drain(request, services, pool)
    finally:
        _publish_live_usage(request, state, force=True)
    return None


def _publish_live_usage(request: WorkflowRunRequest, state: _DispatchState, *, force=False) -> None:
    """The host can read its private transcripts; the gateway receives only the canonical report."""
    now = time.monotonic()
    if not force and now < state.next_usage_capture:
        return
    state.next_usage_capture = now + max(request.poll_seconds, 1)
    try:
        token_usage.write(os.path.dirname(request.scan_run_dir), request.run_id, include_economy=False)
    except (OSError, ValueError):
        logger.warning("run %s: usage sample unavailable", request.run_id, exc_info=True)


def _drain(request: WorkflowRunRequest, services: WorkflowRunServices, pool: Any) -> None:
    """Read every running supervision task's outcome, so none of their failures goes unreported."""
    while pool.active:
        _reap_completions(request, services, pool)


def _stop_requested(request: WorkflowRunRequest, services: WorkflowRunServices) -> bool:
    """Whether the run was asked to stop, recorded in its own tree, where the engine reads it."""
    if not services.stop_requested(request.spool_dir):
        return False
    gateway_spool.carry_stop_into_run(request.scan_run_dir)
    return True


def _observe_stop(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
) -> None:
    if state.closing or not _stop_requested(request, services):
        return
    logger.info(
        "run %s: stop requested, draining active work before the closing assignment",
        request.run_id,
    )
    state.closing = True


def _install_requested_packages(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
) -> None:
    services.install_requested_host_packages(
        request.project_root,
        request.run_id,
        request.scan_run_dir,
        state.pending_installs,
        state.attempted_package_sets,
        run=request.engine_run,
    )


@dataclass(frozen=True)
class _Reply:
    """One decision of the dispatcher: `raw` as an attended caller receives it, `said` as this process reads it."""

    raw: dict
    said: engine_models.Decision


def _next_step(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    *,
    operations_only: bool = False,
) -> _Step:
    status, decision = services.engine_json(
        request.project_root,
        [
            "workflow-next",
            request.run_id,
            "--target",
            request.target,
            "--mode",
            request.mode,
            *(["--closing"] if state.closing else []),
            *(["--operations-only"] if operations_only else []),
            *([] if pool.operation_active else ["--operation-slot-free"]),
            "--json",
        ],
        run=request.engine_run,
    )
    if status != 0 or not isinstance(decision, dict):
        refused = DispatchRefusal(refusal="it gave no reason")
        with contextlib.suppress(ValidationError):
            refused = DispatchRefusal.model_validate(decision)
        logger.error("run %s: the dispatcher refused to advance it (exit %s): %s", request.run_id, status,
                     refused.refusal)
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=refused.classification,
            impact=OperatorImpact.COVERAGE,
            action="Act on the stated refusal; repair the host, the engine or run artifacts, whichever it names",
            error=f"workflow dispatcher exited {status}: {refused.refusal}",
            stage="workflow-next",
            run=request.engine_run,
        )
        return _STOP
    try:
        reply = _Reply(decision, engine_models.Decision.model_validate(decision))
    except ValidationError as error:
        logger.error("run %s: the dispatcher's decision is not one: %s", request.run_id, error)
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.ENGINE_DEFECT,
            impact=OperatorImpact.COVERAGE,
            action="Repair the engine: the runner cannot read what its dispatcher answered",
            error=f"invalid dispatcher decision: {refused_fields(error, 'decision')}",
            stage="workflow-next",
            run=request.engine_run,
        )
        return _STOP
    handlers = {
        DecisionKind.DONE: _handle_done,
        DecisionKind.WAIT_GATE: _handle_wait_gate,
        DecisionKind.COMMIT_REPAIR: _handle_commit_repair,
        DecisionKind.COMMIT_RESULT: _handle_commit_result,
        DecisionKind.RUN_AGENT: _handle_run_agent,
        DecisionKind.RUN_OPERATION: _handle_run_operation,
    }
    handler = handlers.get(reply.said.kind, _handle_other)
    if operations_only and reply.said.kind == DecisionKind.WAIT_WORK:
        return _CONTINUE
    return handler(request, services, state, pool, reply)


def _handle_run_operation(request, services, state, pool, reply):
    """Run the experiment this claim delegated to the host; it occupies no model session."""

    def execute():
        status, _result = services.engine_json(
            request.project_root,
            ["workflow-operation", request.run_id, "--job", reply.said.job_id,
             "--claim", reply.said.claim_token, "--attempt", str(reply.said.attempt)],
            run=request.engine_run,
        )
        if status:
            raise RuntimeError(f"host experiment for {reply.said.job_id} exited {status}")

    submitted = pool.submit(
        job_id=reply.said.job_id, attempt=reply.said.attempt, function=execute,
        execution_kind=ExecutionKind.OPERATION,
    )
    if not submitted:
        raise RuntimeError("engine issued a second experiment while one was already running")
    return _CONTINUE


def _handle_done(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    reply: _Reply,
) -> _Step:
    del state
    if pool.active:
        _reap_completions(request, services, pool)
        return _CONTINUE
    logger.info(
        "run %s: the workflow reports it complete=%s",
        request.run_id,
        reply.said.complete,
    )
    return _STOP


def _handle_wait_gate(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    reply: _Reply,
) -> _Step:
    del state
    if pool.active:
        _reap_completions(request, services, pool)
        return _CONTINUE
    if (handed := _SUPERVISION[request.mode].hand_over(reply.raw)) is not None:
        return handed
    reasons = "; ".join(reply.said.reasons)
    logger.error("run %s: blocked on a gate — %s", request.run_id, reasons)
    services.record_terminal_issue(
        request.project_root,
        request.run_id,
        classification=OperatorClassification.AUTHORITY_REQUIRED,
        impact=OperatorImpact.COVERAGE,
        action="Resolve the named gate before launching a replacement run",
        error=reasons or "unattended gate cannot be resolved",
        phase=reply.said.phase,
        stage=reply.said.stage,
        run=request.engine_run,
    )
    return _STOP


def _handle_commit_repair(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    reply: _Reply,
) -> _Step:
    del state
    if pool.active:
        _reap_completions(request, services, pool)
        return _CONTINUE
    try:
        prepared = RepairFinalizationDecision.model_validate(reply.raw)
    except (TypeError, ValueError) as error:
        logger.error(
            "run %s: invalid repair finalization decision: %s",
            request.run_id,
            error,
        )
        return _STOP
    services.finalize_settled_repair(
        request.project_root,
        request.run_id,
        prepared.job_id,
        prepared.attempt,
        decision=prepared,
        run=request.engine_run,
    )
    status, repair_job = services.engine_json(
        request.project_root,
        ["workflow-job", request.run_id, "--job", prepared.job_id, "--json"],
        run=request.engine_run,
    )
    if status != 0 or not isinstance(repair_job, dict) or repair_job.get("workflow_open"):
        return _STOP
    return _CONTINUE


def _handle_commit_result(request, services, state, pool, reply):
    """Finish an accepted result's local publication; no model session is started."""
    del state
    if pool.active:
        _reap_completions(request, services, pool)
        return _CONTINUE
    services.replay_agent_result(request.project_root, request.scan_run_dir, request.run_id, reply.said.job_id)
    return _CONTINUE


def _handle_run_agent(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    reply: _Reply,
) -> _Step:
    _install_requested_packages(request, services, state)
    try:
        prepared = PreparedJobDecision.model_validate(reply.raw, context={"expected_run_id": request.run_id})
    except (TypeError, ValueError) as error:
        logger.error("run %s: invalid prepared job decision: %s", request.run_id, error)
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.ENGINE_DEFECT,
            impact=OperatorImpact.AUDIT,
            action="Align the workflow engine and runner execution contracts",
            error=f"invalid prepared job decision: {error}",
            phase=reply.said.phase,
            stage=reply.said.stage,
            job=reply.said.job_id,
            run=request.engine_run,
        )
        return _STOP
    if (handed := _SUPERVISION[request.mode].hand_over(reply.raw)) is not None:
        logger.info(
            "run %s: handing job %s (phase %s) to the operator's session",
            request.run_id,
            prepared.job_id,
            prepared.phase,
        )
        return handed
    submitted = pool.submit(
        job_id=prepared.job_id,
        attempt=prepared.attempt,
        function=lambda handed_out=prepared: services.run_job_session(
            runs_root=request.runs_root,
            project_root=request.project_root,
            run_id=request.run_id,
            decision=handed_out,
            scan_cli=request.scan_cli,
            scan_run_dir=request.scan_run_dir,
            spool_dir=request.spool_dir,
            grace_seconds=request.grace_seconds,
            poll_seconds=request.poll_seconds,
            popen=request.popen,
            run=request.engine_run,
            pending_installs=state.pending_installs,
        ),
    )
    if submitted:
        return _CONTINUE
    logger.error(
        "run %s: engine handed out job %s that conflicts with active pool state",
        request.run_id,
        reply.said.job_id,
    )
    services.record_terminal_issue(
        request.project_root,
        request.run_id,
        classification=OperatorClassification.ENGINE_DEFECT,
        impact=OperatorImpact.COVERAGE,
        action="Compare the run's session capacity with the jobs its ledger holds as running",
        error=f"active session pool rejected job {reply.said.job_id}",
        phase=reply.said.phase,
        stage=reply.said.stage,
        job=reply.said.job_id,
        run=request.engine_run,
    )
    return _STOP


def _handle_other(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    state: _DispatchState,
    pool: Any,
    reply: _Reply,
) -> _Step:
    del state
    if reply.said.call_again:
        return _CONTINUE
    if pool.active:
        _reap_completions(request, services, pool)
        return _CONTINUE
    if (handed := _SUPERVISION[request.mode].hand_over(reply.raw)) is not None:
        return handed
    if reply.said.wait_reason in engine_models.TRANSIENT_WAIT_REASONS:
        threading.Event().wait(max(request.poll_seconds, 0.01))
        return _CONTINUE
    reasons = "; ".join(reply.said.reasons)
    logger.error(
        "run %s: workflow cannot progress without an active job: %s",
        request.run_id,
        reasons,
    )
    services.record_terminal_issue(
        request.project_root,
        request.run_id,
        classification=OperatorClassification.AUTHORITY_REQUIRED,
        impact=OperatorImpact.COVERAGE,
        action="Review the durable workflow blocker before launching a replacement run",
        error=reasons or "workflow has no autonomous next action",
        phase=reply.said.phase,
        stage=reply.said.stage,
        run=request.engine_run,
    )
    return _STOP


def _reap_completions(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    pool: Any,
) -> None:
    for completion in pool.wait(timeout=max(request.poll_seconds, 0.01)):
        if completion.error is None:
            continue
        logger.error(
            "run %s: supervision of job %s failed: %s",
            request.run_id,
            completion.job_id,
            type(completion.error).__name__,
        )
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.INFRASTRUCTURE,
            impact=OperatorImpact.COVERAGE,
            action="Inspect the failed session launch or supervision and its job ledger row",
            error=f"session supervision raised {type(completion.error).__name__}",
            job=completion.job_id,
            run=request.engine_run,
        )
        _fail_open_completion(request, services, completion.job_id, completion.attempt)


def _fail_open_completion(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    job_id: str,
    attempt: int,
) -> None:
    status, job = services.engine_json(
        request.project_root,
        ["workflow-job", request.run_id, "--job", job_id, "--json"],
        run=request.engine_run,
    )
    if status != 0 or not isinstance(job, dict) or not job.get("open"):
        return
    try:
        recovered = RecoveredJobClaim.model_validate(
            job,
            context={
                "expected": (request.run_id, job_id, attempt),
            },
        )
    except (TypeError, ValueError):
        logger.exception(
            "run %s: could not reconstruct the held claim for %s",
            request.run_id,
            job_id,
        )
        return
    services.fail_recovered_job(
        request.project_root,
        request.scan_run_dir,
        recovered,
        "session supervision failed before a structured result was applied",
    )


def _close_and_settle(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
) -> int | dict:
    stopped = _stop_requested(request, services)
    _close_run(request, services, stopped=stopped)
    return _SUPERVISION[request.mode].settle(request, services, stopped=stopped)


def _close_run(
    request: WorkflowRunRequest,
    services: WorkflowRunServices,
    *,
    stopped: bool = False,
) -> None:
    services.hand_back(request.project_root, request.run_id, stopped=stopped, run=request.engine_run)
