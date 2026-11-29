"""The observable predicate that decides whether a phase or a run is finished."""

from __future__ import annotations

from dastlib.domain.workflow_models import CompletionStatus
from dastlib.integration_contract import DastRunState


def evaluate_completion(
    *,
    handlers_complete,
    required_jobs_open,
    scenario_postconditions_complete,
    open_applicable_gates,
    checkpoint_recorded,
    required_jobs_failed=0,
    blocked_recoveries=(),
    required_jobs_uncovered=0,
    active_holds=0,
):
    """Return completion from all lifecycle obligations, never from phase text alone.

    ``required_jobs_open`` is just a count supplied by the store: it may include any number of engine-,
    operator-, scenario- or agent-created jobs, and this predicate neither knows nor restricts what they
    investigate.
    """
    reasons = []
    if active_holds:
        reasons.append(f"{active_holds} queue hold(s) remain active")
    if not handlers_complete:
        reasons.append("required handler postconditions are incomplete")
    if required_jobs_open:
        reasons.append(f"{required_jobs_open} required work item(s) remain open")
    # A failed required job is not open, so the count above cannot see it — and a run whose required work
    # failed is not a finished run. Without this, work that failed reads as work that never existed.
    if required_jobs_failed:
        reasons.append(f"{required_jobs_failed} required work item(s) failed")
    # Named apart from the count above, because the dispatcher brings the others back by itself and these
    # it cannot: a run waiting on one of them reads as a slow stage rather than as a wedged run. The
    # caller supplies each one's whole recovery command, so what an operator reads is runnable.
    if blocked_recoveries:
        reasons.append(
            f"{len(blocked_recoveries)} of them will not requeue themselves; release each with "
            + "; ".join(f"`{command}`" for command in blocked_recoveries))
    if not scenario_postconditions_complete:
        reasons.append("scenario postconditions are incomplete")
    if open_applicable_gates:
        reasons.append(f"{open_applicable_gates} applicable gate(s) remain open")
    if not checkpoint_recorded:
        reasons.append("final checkpoint is not recorded")
    return CompletionStatus(
        handlers_complete=handlers_complete,
        required_jobs_open=required_jobs_open,
        scenario_postconditions_complete=scenario_postconditions_complete,
        open_applicable_gates=open_applicable_gates,
        checkpoint_recorded=checkpoint_recorded,
        required_jobs_failed=required_jobs_failed,
        required_jobs_uncovered=required_jobs_uncovered,
        active_holds=active_holds,
        required_jobs_blocked=len(blocked_recoveries),
        complete=not reasons,
        reasons=reasons,
    )


def terminal_state(
    completion: CompletionStatus,
    *,
    stopped: bool = False,
    has_partial_results: bool = False,
    degraded: bool = False,
    terminal_postconditions_complete: bool = True,
) -> DastRunState:
    """Map the canonical completion predicate to the one terminal lifecycle vocabulary."""
    if stopped:
        return DastRunState.STOPPED
    if completion.complete and terminal_postconditions_complete:
        return (
            DastRunState.COMPLETED_WITH_DEGRADATION
            if degraded or completion.required_jobs_uncovered
            else DastRunState.SUCCEEDED
        )
    return (
        DastRunState.FAILED_WITH_PARTIAL_RESULTS
        if has_partial_results
        else DastRunState.FAILED
    )
