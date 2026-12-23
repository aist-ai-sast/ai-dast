"""Which run and job a command issued inside an agent session is about, when the command names neither."""

from __future__ import annotations

import sys

from dastlib import current_run as current_run_mod
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.workflow import store as workflow_store_mod


def asking_run(named, layout) -> str:
    """The run a command names, else the one this session was armed for; "" when there is neither."""
    return (named or "").strip() or current_run_mod.read_for_session(layout.history_dir) or ""


def asking_job(named, run_id, store) -> str:
    """The job a command names, else the one job of the run now working a target; "" with the reason on stderr."""
    if job_id := (named or "").strip():
        return job_id
    try:
        ledger = store.ledger(run_id)
    except workflow_store_mod.WorkflowRunNotFound:
        print(f"run {run_id!r} has no job ledger, so no job can be in flight", file=sys.stderr)
        return ""
    # The rule the claim path enforces, so the two cannot differ about which job works the target. It holds
    # while the job waits for a script the host runs for it, and that script asks here too.
    in_flight = [job.job_id for job in ledger.jobs if workflow_models_mod.occupies_research_environment(job)]
    if len(in_flight) != 1:
        print(
            f"run {run_id!r} has {len(in_flight)} investigating job(s) in flight, so which one is "
            f"asking cannot be told: {in_flight or '[]'}. Name it with --job.",
            file=sys.stderr,
        )
        return ""
    return in_flight[0]
