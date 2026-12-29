"""CLI adapters for preparing, inspecting, and finalizing workflow runs."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import dataclass

from dastlib.cli.job_query import load_job
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.policy import CONNECTION_MODES
from dastlib.domain.retest_models import RetestSubject
from dastlib.domain.target_context_models import EnvRules
from dastlib.domain.workflow_models import EventLevel, WorkflowOperation
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    host_release as host_release_mod,
    operator_actions as operator_actions_mod,
    skill_updates as skill_updates_mod,
)
from dastlib.workflow import (
    application as workflow_application_mod,
    gates as workflow_gates_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.engine_models import BootstrapKind


@dataclass(frozen=True, slots=True)
class WorkflowLifecycleServices:
    """Registry-owned seams used by lifecycle CLI adapters."""

    workflow_store: Callable
    require_driver_authority: Callable
    stage_callables: Callable
    publish_run_event: Callable
    query_refusal_types: tuple[type[BaseException], ...]


def configure_skill_draft(parser):
    parser.add_argument("path", help="the existing skill to propose a body for, as .claude/commands/….md")
    parser.add_argument("--run", required=True)
    parser.add_argument("--job", required=True)


def run_skill_draft(args, runtime, *, services):
    """Print the file in which a job drafts its replacement for one skill.

    Exits 3 when the draft cannot be opened, and as `load_job` answers when the run has no such job: a draft
    opened under a mistyped id is one the host never reads.
    """
    job = load_job(runtime, args.run, args.job, services.workflow_store)
    if isinstance(job, int):
        return job
    try:
        print(skill_updates_mod.open_draft(
            runs_dir=runtime.layout.runs_dir, project_root=runtime.layout.project_root,
            run_id=args.run, job_id=job.job_id, path=args.path))
    except (OSError, ValueError) as error:
        print(f"skill-draft: {error}", file=sys.stderr)
        return 3
    return 0


def configure_workflow_release_connection(parser):
    parser.add_argument("run_id")
    parser.add_argument("--json", action="store_true")


def run_workflow_release_connection(args, runtime, *, services):
    store = services.workflow_store(runtime, writes=True)
    try:
        result = host_release_mod.release_host(
            runtime.layout.runs_dir,
            args.run_id,
            services_dir=runtime.layout.run_services_dir,
            event=lambda operation, message: store.record_event(
                args.run_id, operation, message, phase=RunPhase.TEARDOWN,
            ),
        )
    except (OSError, ValueError) as error:
        print(f"workflow-release-connection: {error}", file=sys.stderr)
        return 4
    print(json.dumps(result.model_dump(mode="json"), sort_keys=True) if args.json
          else f"{result.connection.detail or result.connection.mode}; prepared services: {result.services}")
    return 0 if result.host_released else 4


def configure_workflow_status(parser):
    parser.add_argument("run_id")
    parser.add_argument("--json", action="store_true", help="print the stable machine-readable status")


def run_workflow_status(args, runtime):
    try:
        status = workflow_store_mod.WorkflowStore(
            runtime.layout.runs_dir,
            load_spec=runtime.load_spec,
            reports_dir=runtime.layout.reports_dir,
        ).status(args.run_id)
    except workflow_store_mod.WorkflowRunNotFound:
        print(f"workflow-status: run {args.run_id!r} not found", file=sys.stderr)
        return 3
    except workflow_store_mod.WorkflowRunInvalid as error:
        print(f"workflow-status: {error}", file=sys.stderr)
        return 3
    payload = status.model_dump(by_alias=True, exclude_unset=False)
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        completion = "complete" if status.completion.complete else "; ".join(status.completion.reasons)
        print(f"{status.run_id}: phase {status.phase} ({status.phase_name}) — {completion}")
    return None


def _retest_subjects(path):
    """The findings a `--retest` file names; argparse reports what is wrong with it against the flag."""
    try:
        with open(path, encoding="utf-8") as handle:
            rows = json.load(handle)
    except (OSError, ValueError) as fault:
        raise argparse.ArgumentTypeError(f"{path} is not a readable JSON file: {fault}") from fault
    try:
        return RetestSubject.requested(rows)
    except ValueError as fault:
        raise argparse.ArgumentTypeError(f"{path}: {fault}") from fault


def configure_workflow_bootstrap(parser):
    parser.add_argument("run_id", nargs="?", default="", help="the run to prepare or resume")
    parser.add_argument("--target", default="", help="target for a new interactive run, or an admitted match")
    parser.add_argument(
        "--mode",
        choices=workflow_gates_mod.MODES,
        default="",
        help="required for a new launch; a run-id-only resume uses the immutable recorded mode",
    )
    parser.add_argument("--stand", default="")
    parser.add_argument("--type", default="")
    parser.add_argument("--tier", default="")
    parser.add_argument("--env-rules", dest="env_rules", default="", choices=[rules.value for rules in EnvRules])
    parser.add_argument("--hosts", type=host_scope_mod.named_hosts, default=())
    parser.add_argument("--connection", default="", choices=CONNECTION_MODES)
    parser.add_argument("--note", default="")
    parser.add_argument("--scope", default="")
    parser.add_argument("--scope-file", dest="scope_is_file", action="store_true")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument(
        "--retest",
        type=_retest_subjects,
        default=(),
        metavar="FILE",
        help="re-test findings instead of looking for new ones: a JSON list of objects naming `finding_id` and, "
        "when needed, `source_run`, `address`, `note` and the exported `finding` itself",
    )
    parser.add_argument(
        "--scenario-input",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="scenario-owned launch input; repeat only for names declared by the selected plugin",
    )
    parser.add_argument(
        "--objective",
        action="append",
        default=[],
        help="additional attended research objective; repeat for more than one",
    )
    parser.add_argument(
        "--validation-requirement",
        action="append",
        default=[],
        help="additional factor every independent Phase 7 validation must answer; repeatable",
    )
    parser.add_argument("--json", action="store_true")


def run_workflow_bootstrap(args, runtime, *, services):
    """Prepare a new run or resume its Phase-0 admission protocol."""
    try:
        outcome = workflow_application_mod.bootstrap(
            runtime,
            workflow_application_mod.BootstrapRequest(
                run_id=args.run_id,
                target=args.target,
                mode=args.mode,
                stand=args.stand,
                run_type=args.type,
                tier=args.tier,
                env_rules=args.env_rules,
                hosts=args.hosts,
                connection=args.connection,
                note=args.note,
                scenario_inputs=tuple(args.scenario_input or ()),
                scope=args.scope,
                scope_is_file=args.scope_is_file,
                limit=args.limit,
                retest=tuple(getattr(args, "retest", ()) or ()),
                objectives=tuple(getattr(args, "objective", ()) or ()),
                validation_requirements=tuple(getattr(args, "validation_requirement", ()) or ()),
            ),
        )
    except workflow_application_mod.BootstrapRefused as refusal:
        record_bootstrap_outcome(
            runtime,
            args.run_id,
            f"Run preparation refused: {refusal}",
            services=services,
        )
        print(f"workflow-bootstrap: {refusal}", file=sys.stderr)
        return refusal.exit_code
    if outcome.kind is not BootstrapKind.READY:
        record_bootstrap_outcome(
            runtime,
            outcome.run_id or args.run_id,
            f"Run preparation held at gate {outcome.gate or 'unknown'}"
            + (f": {'; '.join(outcome.reasons)}" if outcome.reasons else ""),
            services=services,
        )
    print(json.dumps(outcome.to_dict(), sort_keys=True))
    return 0


def record_bootstrap_outcome(runtime, run_id, message, *, services):
    """Publish a preparation outcome that did not become ready."""
    if not run_id:
        print(
            f"workflow-bootstrap: no run was created, so this was not published: {message}",
            file=sys.stderr,
        )
        return
    services.publish_run_event(
        services.workflow_store(runtime, writes=True),
        run_id,
        WorkflowOperation.BOOTSTRAP_OUTCOME,
        message,
        level=EventLevel.ERROR,
        phase=RunPhase.SPEC,
    )


def configure_workflow_terminal_issue(parser, *, configure_driver_authority):
    parser.add_argument("run_id")
    configure_driver_authority(parser)
    parser.add_argument("--classification", required=True, choices=sorted(operator_actions_mod.CLASSIFICATIONS))
    parser.add_argument("--impact", required=True, choices=sorted(operator_actions_mod.IMPACTS))
    parser.add_argument("--action", required=True)
    parser.add_argument("--error", required=True)
    parser.add_argument("--phase", default="")
    parser.add_argument("--stage", default="")
    parser.add_argument("--job", default="")
    parser.add_argument("--session", default="")


def run_workflow_terminal_issue(args, runtime, *, services):
    services.require_driver_authority(args, runtime)
    store = services.workflow_store(runtime, writes=True)
    row = store.record_operator_issue(
        args.run_id,
        operator_actions_mod.OperatorAction(
            classification=args.classification,
            impact=args.impact,
            action_summary=args.action,
            error=args.error,
            phase=args.phase,
            stage=args.stage,
            job_id=args.job,
            session_id=args.session,
            authority_boundary=("The unattended runner cannot safely resolve this outcome inside the run"),
        ),
        phase=args.phase,
    )
    print(json.dumps(row, sort_keys=True))
    return 0


def configure_workflow_finalize(parser, *, configure_driver_authority):
    parser.add_argument("run_id", help="the run whose terminal result is finalized")
    configure_driver_authority(parser)
    parser.add_argument("--stopped", action="store_true", help="record an explicit operator stop outcome")
    parser.add_argument("--json", action="store_true")


def finalize_run_identity(runtime, run_id, *, services):
    """Read the run target and armed spec, degrading safely for a broken run."""
    try:
        target_name = str(services.workflow_store(runtime).status(run_id).target_name or "")
    except services.query_refusal_types:
        target_name = ""
    try:
        spec = targets_mod.launch_spec(runtime.layout.runs_dir, run_id)
    except targets_mod.LaunchSpecUnavailable:
        spec = None
    return target_name, spec


def run_workflow_finalize(args, runtime, *, services):
    """Run the canonical finalizer with the dispatcher's stage composition."""
    services.require_driver_authority(args, runtime)
    target_name, spec = finalize_run_identity(runtime, args.run_id, services=services)
    callables, facts = services.stage_callables(runtime, args.run_id, target_name, spec=spec)
    try:
        outcome = workflow_application_mod.finalize_run(
            runtime,
            args.run_id,
            callables=callables,
            facts=facts,
            stopped=bool(getattr(args, "stopped", False)),
        )
    except workflow_application_mod.BootstrapRefused as refusal:
        print(f"workflow-finalize: {refusal}", file=sys.stderr)
        return refusal.exit_code
    print(json.dumps(outcome, sort_keys=True))
    return 0
