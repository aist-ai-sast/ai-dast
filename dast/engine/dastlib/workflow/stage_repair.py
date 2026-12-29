"""The repair jobs a failed mechanical stage hands out: one for each artifact its owner lets a repair rewrite."""

from __future__ import annotations

from dastlib.domain.workflow_models import UnrecoverablePolicy
from dastlib.workflow import engine_jobs as engine_jobs_mod


def _repair_prefix(handler) -> str:
    return f"repair-{handler.handler_id}-"


def hand_out(store, run_id, handler, work, claim_decision):
    """The decision that hands out this failure's next repair, or None when every destination has had its one."""
    destinations = _unrepaired(store, run_id, handler, work.destinations)
    return _create_repair_jobs(store, run_id, handler, work, destinations, claim_decision) if destinations else None


def _unrepaired(store, run_id, handler, destinations):
    """The destinations no settled repair of this stage was given, however it ended: a second one would be
    handed the same work with a whole budget of its own."""
    given = {
        destination for job in store.ledger(run_id).jobs
        if job.job_id.startswith(_repair_prefix(handler)) and not job.handed_out_again
        for destination in job.repair_destinations
    }
    return tuple(destination for destination in destinations if destination not in given)


def _create_repair_jobs(store, run_id, handler, repair, destinations, claim_decision):
    """One repair for each destination, the first of them claimed.

    A repair is accepted whole, so a report that cannot be cured would take the others of its job with it.
    """
    minted = sum(job.job_id.startswith(_repair_prefix(handler)) for job in store.ledger(run_id).jobs)
    jobs = [
        engine_jobs_mod.repair_job(
            store.runs_dir, run_id,
            job_id=f"{_repair_prefix(handler)}{number}",
            phase=handler.phase,
            required=handler.on_unrecoverable is not UnrecoverablePolicy.UNAFFECTED,
            repair_destinations=[destination],
            purpose=repair.purpose,
            objective=repair.objective,
            inputs=list(repair.inputs),
        )
        for number, destination in enumerate(destinations, start=minted + 1)
    ]
    for job in jobs:
        store.add_job(run_id, job)
    return claim_decision(store, run_id, jobs[0]).model_copy(update={"stage": handler.handler_id})
