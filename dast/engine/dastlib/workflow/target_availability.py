"""Pauses a run whose target stopped answering, where the target's declaration asks for it.

Without it every remaining check meets the same silent address, and each settles as `inconclusive`.
"""

from __future__ import annotations

from dastlib import run_folder
from dastlib.domain.workflow_models import JobStatus, holds_research_reservation
from dastlib.registry.spec_models import TargetUnavailablePolicy
from dastlib.registry.targets import TargetSpec
from dastlib.run import snapshot_http
from dastlib.workflow import facts
from dastlib.workflow.store_transitions import execution_compatible


def _addresses_awaited(runs_dir, ledger):
    """The addresses that the work which could be handed out now would test."""
    return {
        address
        for job in ledger.jobs
        if job.status == JobStatus.PENDING and holds_research_reservation(job) and execution_compatible(ledger, job)
        for address in facts.work_addresses(runs_dir, ledger.run_id, job)
    }


def pause_if_unavailable(store, run_id):
    """Pause the queue when an address the pending work needs does not answer. Returns the hold, or None.

    Only a person releases the pause. The addresses are asked again before the next handout, so a release
    that came too early pauses the run again; work on an address that will not return is cancelled instead.
    """
    spec = TargetSpec.from_mapping(run_folder.armed_target_spec(store.runs_dir, run_id) or {})
    policy = spec.checks_setting("on_target_unavailable", TargetUnavailablePolicy.CONTINUE)
    if policy != TargetUnavailablePolicy.PAUSE:
        return None
    silent = snapshot_http.unanswered_addresses(_addresses_awaited(store.runs_dir, store.ledger(run_id)))
    if not silent:
        return None
    return store.hold_for_unavailable_target(run_id, f"the target does not answer: {', '.join(silent)}")
