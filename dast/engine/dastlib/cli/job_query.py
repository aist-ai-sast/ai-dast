"""Resolve the non-secret values exposed by the ``dast job`` command."""

from __future__ import annotations

import sys

from dastlib import kernel as kernel_mod, prepared_runbook, run_folder
from dastlib.cli.asking_job import asking_job, asking_run
from dastlib.workflow import (
    agent_input as agent_input_mod,
    facts as facts_mod,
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
    run_id = asking_run(args.run, layout)
    if not run_id:
        print(
            "no run is armed, so there is no job to answer for. This resolves a path INSIDE a run "
            "the engine launched — attended through monthly-dast, unattended through the launcher — "
            "and a check skill invoked by hand outside a run has no work dir of its own. Launch the "
            "run, or pass --run and --job.",
            file=sys.stderr,
        )
        return 4
    job_id = asking_job(args.job, run_id, workflow_store(runtime))
    if not job_id:
        return 4
    job = _load_job(runtime, run_id, job_id, workflow_store)
    if isinstance(job, int):
        return job
    # Only a value about the job's asset needs the job to name one; accounts and auth methods follow the
    # environment the job works in, and exclusions are the run's.
    target = ""
    if skill_arguments_mod.ARGUMENT_SOURCES[args.what].names_target:
        target = job.validation_asset or _single_target(layout, run_id, job_id, job)
        if isinstance(target, int):
            return target
    return _print_value(args.what, layout, run_id, job, target)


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


def _print_value(what, layout, run_id, job, target):
    job_id = job.job_id
    source = skill_arguments_mod.ARGUMENT_SOURCES[what]
    try:
        resolved = facts_mod.job_target(layout.runs_dir, run_id, job.validation_asset)
        values = skill_arguments_mod.run_values(
            target=target,
            callback={},
            work_dir=run_folder.check_work_dir(layout.runs_dir, run_id, job_id),
            project_root=layout.project_root,
            env_rules=job.env_rules,
            run_id=run_id,
            job_id=job_id,
            auth_methods=skill_arguments_mod.resolved_auth_methods(resolved),
            accounts=skill_arguments_mod.resolved_accounts(resolved),
            boundary=facts_mod.engagement_boundary(
                layout.runs_dir, run_id, validation_asset=job.validation_asset),
            scope=job.scope,
            resources=prepared_runbook.held_for(layout.runs_dir, run_id, job.validation_asset),
            sqlmap_allowed=facts_mod.sqlmap_allowed(layout.runs_dir, run_id),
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
