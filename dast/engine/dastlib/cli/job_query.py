"""Resolve the non-secret values exposed by the ``dast job`` command."""

from __future__ import annotations

import sys

from dastlib import current_run as current_run_mod, kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.registry import targets as targets_mod
from dastlib.workflow import (
    agent_input as agent_input_mod,
    skill_arguments as skill_arguments_mod,
    store as workflow_store_mod,
)


def queryable_values():
    """The values `dast job` answers, sorted: the argument sources a shared methodology may query."""
    return sorted(name for name, source in skill_arguments_mod.ARGUMENT_SOURCES.items() if source.job_queryable)


def configure_job(parser):
    parser.add_argument(
        "what",
        choices=queryable_values(),
        help=(
            "what this job's own values are, for a shared methodology that cannot be handed them; "
            "auth_methods prints descriptors only and never a credential"
        ),
    )
    parser.add_argument(
        "--run",
        default="",
        help="the run to answer for; defaults to the armed run named in .current_run",
    )
    parser.add_argument(
        "--job",
        default="",
        help="the check job to answer for; defaults to the one investigating job this run has claimed",
    )


def run_job(args, runtime, *, workflow_store):
    """Print one job value resolved through the packet builder's argument sources."""
    layout = runtime.layout
    run_id = (args.run or "").strip() or (
        current_run_mod.read_for_session(layout.history_dir) or ""
    )
    if not run_id:
        print(
            "no run is armed, so there is no job to answer for. This resolves a path INSIDE a run "
            "the engine launched — attended through monthly-dast, unattended through the launcher — "
            "and a check skill invoked by hand outside a run has no work dir of its own. Launch the "
            "run, or pass --run and --job.",
            file=sys.stderr,
        )
        return 4
    job_id = _resolve_job_id(args, runtime, run_id, workflow_store)
    if isinstance(job_id, int):
        return job_id
    job = _load_job(runtime, run_id, job_id, workflow_store)
    if isinstance(job, int):
        return job
    # Only a value about the job's asset needs the job to name one; the run's accounts, exclusions and
    # auth methods are the same for every job of it.
    target = ""
    if skill_arguments_mod.ARGUMENT_SOURCES[args.what].names_target:
        target = _single_target(layout, run_id, job_id, job)
        if isinstance(target, int):
            return target
    return _print_value(args.what, layout, run_id, job_id, target)


def _resolve_job_id(args, runtime, run_id, workflow_store):
    job_id = (args.job or "").strip()
    if job_id:
        return job_id
    try:
        ledger = workflow_store(runtime).ledger(run_id)
    except workflow_store_mod.WorkflowRunNotFound:
        print(
            f"run {run_id!r} has no job ledger, so no job can be in flight",
            file=sys.stderr,
        )
        return 4
    # Only a session that works a target can be the caller here: this command answers a methodology
    # running inside one, and the run admits one such session at a time whatever the session capacity
    # is. The rule is `workflow_models.holds_research_reservation`, asked rather than restated, so the
    # answer cannot drift from the one the claim path enforces — a reader that composed half of it
    # counted an engine stage as investigating and refused a check its own target.
    in_flight = [
        job.job_id
        for job in ledger.jobs
        if job.status == workflow_models_mod.JobStatus.RUNNING
        and workflow_models_mod.holds_research_reservation(job)
    ]
    if len(in_flight) != 1:
        print(
            f"run {run_id!r} has {len(in_flight)} investigating job(s) in flight, so which one is "
            f"asking cannot be told: {in_flight or '[]'}. Name it with --job.",
            file=sys.stderr,
        )
        return 4
    return in_flight[0]


def _load_job(runtime, run_id, job_id, workflow_store):
    try:
        job = next(
            (
                row
                for row in workflow_store(runtime).ledger(run_id).jobs
                if row.job_id == job_id
            ),
            None,
        )
    except workflow_store_mod.WorkflowRunNotFound:
        print(f"run {run_id!r} has no job ledger", file=sys.stderr)
        return 4
    if job is None:
        print(f"run {run_id!r} has no job {job_id!r}", file=sys.stderr)
        return 4
    return job


def _single_target(layout, run_id, job_id, job):
    try:
        targets = agent_input_mod.check_job_targets(
            kernel_mod.jload(run_folder.check_plan_file(layout.runs_dir, run_id), {}),
            job,
        )
    except (agent_input_mod.AgentInputBuildError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 4
    if len(targets) != 1:
        print(
            f"job {job_id!r} names {len(targets)} asset(s), and a check job runs against one: "
            f"{list(targets)}. This cannot be answered for it.",
            file=sys.stderr,
        )
        return 4
    return targets[0]


def _print_value(what, layout, run_id, job_id, target):
    source = skill_arguments_mod.ARGUMENT_SOURCES[what]
    try:
        snapshot = kernel_mod.jload(run_folder.resolved_target_file(layout.runs_dir, run_id), {})
        values = skill_arguments_mod.run_values(
            target=target,
            callback={},
            work_dir=run_folder.check_work_dir(layout.runs_dir, run_id, job_id),
            project_root=layout.project_root,
            run_id=run_id,
            job_id=job_id,
            auth_methods=skill_arguments_mod.resolved_auth_methods(snapshot),
            accounts=skill_arguments_mod.resolved_accounts(snapshot),
            excluded=targets_mod.engagement_exclusions(layout.runs_dir, run_id),
        )
    except ValueError as error:
        print(f"cannot resolve {what} for run {run_id!r}: {error}", file=sys.stderr)
        return 4
    value = str(source.read(values) or "")
    if not value and not source.empty_is_none:
        print(
            f"job {job_id!r} has no {what}; its source is {source.source}",
            file=sys.stderr,
        )
        return 4
    # An empty answer that means "none" — no accounts, no exclusions — is printed as such.
    print(value)
    return None
