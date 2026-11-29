"""Declarative CLI command registry."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass

from dastlib import (
    current_run as current_run_mod,
    kernel as kernel_mod,
    org_config as org_config_mod,
    run_folder,
    scenario_services as scenario_services_mod,
    secret_scrub as secret_scrub_mod,
)
from dastlib.cli import (
    admin_commands as admin_commands_mod,
    commands as cli_commands,
    plan_commands as plan_commands_mod,
    report_adapters as report_adapters_mod,
    run_commands as run_commands_mod,
)
from dastlib.cli.audit_commands import (
    configure_activity as _configure_activity,
    configure_audit as _configure_audit,
    configure_canary as _configure_canary,
    configure_canary_selfcheck as _configure_canary_selfcheck,
    configure_list_inconclusive_candidates as _configure_list_inconclusive_candidates,
    configure_tokens as _configure_tokens,
    run_activity,
    run_audit,
    run_canary,
    run_canary_selfcheck,
    run_list_inconclusive_candidates,
    run_reconcile,
    run_selftest,
    run_tokens,
    store_token_usage,
)
from dastlib.cli.credential_commands import configure_credentials, run_credentials
from dastlib.cli.finding_commands import (
    FindingCommandServices,
    configure_check as _configure_check,
    configure_retract_finding as _configure_retract_finding,
    configure_run_id_and_file as _configure_run_id_and_file,
    configure_set_decision as _configure_set_decision,
    render_finding,
    render_inconclusive_finding,
    run_check,
    run_retract_finding,
    run_set_analysis,
    run_set_decision,
    run_set_finding,
    run_set_inconclusive_finding,
    run_set_recon,
)
from dastlib.cli.job_query import configure_job as _configure_job, run_job
from dastlib.cli.model_commands import configure_model_check, run_model_check
from dastlib.cli.onboarding_commands import configure_onboarding, run_onboarding
from dastlib.cli.oob_commands import configure_oob as _configure_oob, print_interactions, run_oob, run_oob_capture
from dastlib.cli.query_commands import (
    configure_decision as _configure_decision,
    configure_plan_row as _configure_plan_row,
    configure_plan_rows as _configure_plan_rows,
    configure_recorded as _configure_recorded,
    configure_run_files as _configure_run_files,
    configure_schema as _configure_schema,
    configure_verdict as _configure_verdict,
    run_decision as _run_decision,
    run_plan_row as _run_plan_row,
    run_plan_rows as _run_plan_rows,
    run_recorded as _run_recorded,
    run_run_files as _run_run_files,
    run_schema as _run_schema,
    run_verdict as _run_verdict,
)
from dastlib.cli.queue_commands import configure_queue, run_queue
from dastlib.cli.stage_callables import StageCommands, build_stage_callables
from dastlib.cli.tracker_commands import (
    configure_tracker_issues as _configure_tracker_issues,
    configure_tracker_record as _configure_tracker_record,
    configure_tracker_sync as _configure_tracker_sync,
    run_tracker_issues as _run_tracker_issues,
    run_tracker_record as _run_tracker_record,
    run_tracker_sync as _run_tracker_sync,
)
from dastlib.cli.workflow_job_commands import (
    WorkflowJobServices,
    configure_workflow_add_job as _configure_workflow_add_job,
    configure_workflow_add_scope as _configure_workflow_add_scope,
    configure_workflow_apply as _configure_workflow_apply,
    configure_workflow_job as _configure_workflow_job,
    configure_workflow_job_result as _configure_workflow_job_result,
    configure_workflow_retry_stage as _configure_workflow_retry_stage,
    run_workflow_add_job,
    run_workflow_add_scope,
    run_workflow_apply,
    run_workflow_complete,
    run_workflow_fail,
    run_workflow_job,
    run_workflow_retry_stage,
)
from dastlib.cli.workflow_lifecycle_commands import (
    WorkflowLifecycleServices,
    configure_phase9_record as _configure_phase9_record,
    configure_workflow_bootstrap as _configure_workflow_bootstrap,
    configure_workflow_finalize,
    configure_workflow_release_connection as _configure_workflow_release_connection,
    configure_workflow_status as _configure_workflow_status,
    configure_workflow_terminal_issue,
    finalize_run_identity,
    record_bootstrap_outcome,
    run_phase9_record,
    run_workflow_bootstrap,
    run_workflow_finalize,
    run_workflow_release_connection,
    run_workflow_status,
    run_workflow_terminal_issue,
)
from dastlib.cli.workflow_next import WorkflowNextServices, run_workflow_next
from dastlib.domain import finding_models as finding_models_mod
from dastlib.findings import authored_artifact_store as artifact_store_mod
from dastlib.run import (
    driver_authority as driver_authority_mod,
    plan_state as _plan_state_mod,
    repair as repair_mod,
    skill_updates as _skill_updates_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod
from dastlib.workflow import (
    application as workflow_application_mod,
    engine as workflow_engine_mod,
    facts as workflow_facts_mod,
    gates as workflow_gates_mod,
    launch_authority as launch_authority_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.engine_models import DecisionKind

plan_state_mod = _plan_state_mod
skill_updates_mod = _skill_updates_mod


@dataclass(frozen=True)
class Subcommand:
    """One CLI registration row.

    `configure` adds parser arguments and `run` receives the parsed namespace plus the composition root.
    An integer returned by `run` is always the process exit status; `None` means success. Scenario rows
    are adapted by named fields because their record also carries gateway-only metadata.
    """

    name: str
    run: Callable[[argparse.Namespace, object], object]
    configure: Callable[[argparse.ArgumentParser], None] | None = None
    help: str = ""


def _no_arguments(parser):
    """A subcommand that takes none. Named so a row reads as a decision rather than as an omission."""


def _run_id_only(parser):
    parser.add_argument("run_id")


def _workflow_job_services():
    """Bind job command seams late so registry monkeypatches remain effective."""
    return WorkflowJobServices(
        workflow_store=lambda *args, **kwargs: _workflow_store(*args, **kwargs),
        workflow_refusal=lambda *args, **kwargs: _workflow_refusal(*args, **kwargs),
        refusal_types=(*_QUERY_REFUSAL, *_WORK_BLOCKER),
    )


def _workflow_lifecycle_services():
    """Bind lifecycle seams late so registry compatibility hooks remain effective."""
    return WorkflowLifecycleServices(
        workflow_store=lambda *args, **kwargs: _workflow_store(*args, **kwargs),
        require_driver_authority=lambda *args, **kwargs: _require_driver_authority(*args, **kwargs),
        stage_callables=lambda *args, **kwargs: _stage_callables(*args, **kwargs),
        publish_run_event=lambda *args, **kwargs: _publish_run_event(*args, **kwargs),
        query_refusal_types=_QUERY_REFUSAL,
    )


def _finding_command_services():
    """Bind board callbacks late for finding mutations and repair publication."""
    return FindingCommandServices(
        triage_refresh=lambda *args, **kwargs: _triage_refresh(*args, **kwargs),
        triage_export=lambda *args, **kwargs: _triage_export(*args, **kwargs),
        triage_board_write=lambda *args, **kwargs: _triage_board_write(*args, **kwargs),
    )


def _run_workflow_apply(args, runtime):
    return run_workflow_apply(args, runtime, services=_workflow_job_services())


def _run_phase9_record(args, runtime):
    return run_phase9_record(args, runtime)


def _run_workflow_release_connection(args, runtime):
    return run_workflow_release_connection(args, runtime, services=_workflow_lifecycle_services())


def _run_workflow_status(args, runtime):
    return run_workflow_status(args, runtime)


def _workflow_store(runtime, *, writes=False):
    """The store, with the redactor when this row settles a job — a result is authored by whoever settles
    it and both the stored file and the operator sentence lifted from it leave this box."""
    layout = runtime.layout
    return workflow_store_mod.WorkflowStore(
        layout.runs_dir,
        layout=layout,
        load_spec=runtime.load_spec,
        reports_dir=layout.reports_dir,
        project_root=layout.project_root,
        redactor=(secret_scrub_mod.project_redactor(layout.project_root, layout.database_path) if writes else None),
        required_output_validators=(workflow_application_mod.required_output_validators(runtime) if writes else None),
        authority_validator=(
            lambda run_id: (
                launch_authority_mod.validate(layout.runs_dir, run_id, database_path=layout.database_path)
                if writes
                else None
            )
        ),
    )


def _stage_callables(runtime, run_id, target_name, *, spec=None):
    """Build the fixed mechanical operations and facts for one workflow dispatch."""
    commands = StageCommands(
        workflow_store=lambda *args, **kwargs: _workflow_store(*args, **kwargs),
        scenario_context=lambda *args, **kwargs: _scenario_context(*args, **kwargs),
        state_set_args=lambda *args, **kwargs: _state_set_args(*args, **kwargs),
        changeset=lambda *args, **kwargs: _run_changeset(*args, **kwargs),
        tracker_sync=lambda *args, **kwargs: _run_tracker_sync(*args, **kwargs),
        plan_build=lambda *args, **kwargs: _run_plan_build(*args, **kwargs),
        export_findings=lambda *args, **kwargs: _run_export_findings(*args, **kwargs),
        reindex=lambda *args, **kwargs: _run_reindex(*args, **kwargs),
        audit=lambda *args, **kwargs: _run_audit(*args, **kwargs),
        publish=lambda *args, **kwargs: _run_publish(*args, **kwargs),
        selftest=lambda *args, **kwargs: _run_selftest(*args, **kwargs),
        sync=lambda *args, **kwargs: _run_sync(*args, **kwargs),
        state_set=lambda *args, **kwargs: _run_state_set(*args, **kwargs),
        plan_build_top=PLAN_BUILD_TOP,
    )
    return build_stage_callables(
        runtime,
        run_id,
        target_name,
        spec=spec,
        commands=commands,
    )


def _state_set_args(run_id, *, phase):
    """`state-set`'s namespace with every queue flag empty, so announcing a phase queues nothing."""
    empty = {f"{queue}_{action}": [] for queue in workflow_store_mod.QUEUE_NAMES for action in ("add", "remove")}
    return argparse.Namespace(
        run_id=run_id,
        phase=phase,
        wave=None,
        runbook_done=None,
        change_analysis_done=None,
        audit_done=None,
        lifecycle=None,
        **empty,
    )


def _configure_workflow_next(parser):
    parser.add_argument("run_id")
    _configure_driver_authority(parser)
    parser.add_argument("--target", default="", help="the run's target, as `audit` and `publish` take it")
    parser.add_argument(
        "--mode",
        choices=workflow_gates_mod.MODES,
        default="unattended",
        help="who may answer a gate this run's work requests: the operator, or the registered policy",
    )
    parser.add_argument(
        "--closing",
        action="store_true",
        help="hand out only the announced phase's own work — what a caller closing a run down wants, "
        "since the oldest open phase's work is otherwise offered first",
    )
    parser.add_argument("--json", action="store_true", help="print the decision as one JSON object")
    parser.add_argument("--operations-only", action="store_true",
                        help="issue only host-run experiments, which occupy no model session")
    parser.add_argument("--recover-operations", action="store_true",
                        help="reconcile experiments left by a lost executor, after taking the driver lease")


def _configure_workflow_operation(parser):
    parser.add_argument("run_id")
    _configure_driver_authority(parser)
    parser.add_argument("--job", required=True)
    parser.add_argument("--claim", required=True)
    parser.add_argument("--attempt", required=True, type=int)


def _run_workflow_operation(args, runtime):
    """Run one registered experiment the holder of this claim delegated to the host."""
    from dastlib.run import runner_operation

    _require_driver_authority(args, runtime)
    store = _workflow_store(runtime, writes=True)
    try:
        runner_operation.execute(store, args.run_id, args.job, args.claim,
                                 attempt=args.attempt, layout=runtime.layout)
    except Exception:
        store.recover_operations(args.run_id)
        raise
    return 0


def _configure_driver_authority(parser):
    parser.add_argument(
        "--authority-fd",
        required=True,
        type=int,
        help="the inherited file descriptor holding this run's driver-authority lease, which only the "
        "process that acquired it can pass on",
    )


def _require_driver_authority(args, runtime):
    try:
        driver_authority_mod.require_inherited(args.authority_fd, runtime.layout.project_root, args.run_id)
    except driver_authority_mod.DriverAuthorityInvalid as error:
        print(f"runner authority refused: {error}", file=sys.stderr)
        raise SystemExit(3) from error


#: What a workflow row answers with when the run cannot be read or addressed, against what it answers
#: when the run is readable and the WORK is what is wrong. The caller gates its next step on this, so a
#: refusal that escapes as a traceback (exit 1) is indistinguishable from an engine fault.
_QUERY_REFUSAL = (
    workflow_store_mod.WorkflowRunNotFound,
    workflow_store_mod.WorkflowRunInvalid,
    workflow_store_mod.JobNotFound,
    workflow_facts_mod.UnreadableAuthority,
    launch_authority_mod.LaunchAuthorityDrift,
)
_WORK_BLOCKER = (
    workflow_store_mod.JobConflict,
    workflow_store_mod.JobInvalid,
    workflow_engine_mod.StageFailed,
    workflow_engine_mod.RunNotDriven,
)


def _workflow_refusal(name, run_id, error):
    """Print one refusal and answer with this project's code for its kind."""
    if isinstance(error, workflow_store_mod.WorkflowRunNotFound):
        print(f"{name}: run {run_id!r} not found", file=sys.stderr)
        return 3
    print(f"{name}: {error}", file=sys.stderr)
    return 3 if isinstance(error, _QUERY_REFUSAL) else 4


def _workflow_target(store, run_id, requested=""):
    """Resolve the target from immutable run facts; an adapter flag may only confirm it.

    `monthly-dast` deliberately carries only the run id after bootstrap. Requiring it to remember the
    target would make the thin adapter a second state store, while accepting a different value would let a
    caller run audit/publish and scenario composition for another product.
    """
    store.status(run_id)
    launch = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(store.runs_dir, run_id), {})
    durable = str(launch.get("target") or "") if isinstance(launch, dict) else ""
    if requested and durable and requested != durable:
        raise workflow_store_mod.JobInvalid(f"workflow-next target {requested!r} differs from run target {durable!r}")
    if not durable:
        raise workflow_store_mod.WorkflowRunInvalid(f"run {run_id!r} has no target in its immutable workflow launch")
    return durable


#: Which dispatch answers are news for the operator, as the complement of the two that are not:
#: `RUN_AGENT` is already published by the job the ledger records, and `WAIT_WORK` is what a poll answers
#: while nothing has changed. Derived from the engine's own closed vocabulary rather than listed, so a
#: kind added there is published until someone decides it is noise — the other direction leaves a new
#: kind silently unpublished, which is the failure this record exists to prevent.
_UNPUBLISHED_DECISIONS = (DecisionKind.RUN_AGENT, DecisionKind.WAIT_WORK)
_PUBLISHED_DECISIONS = tuple(kind for kind in workflow_engine_mod.DECISION_KINDS if kind not in _UNPUBLISHED_DECISIONS)


def _publish_run_event(store, run_id, operation, message, *, level, phase=""):
    """Persist an operator event; report a missing ledger instead of hiding the loss."""
    try:
        store.record_event(run_id, operation, message, level=level, phase=phase, once=True)
    except workflow_store_mod.WorkflowRunNotFound:
        print(f"{operation}: run {run_id!r} has no ledger, so this was not published: {message}", file=sys.stderr)


def _record_decision(store, run_id, decision):
    """Mirror operator-relevant dispatch decisions without changing lifecycle state.

    `DONE` remains descriptive; terminal lifecycle belongs to the application finalizer.
    """
    if decision.kind not in _PUBLISHED_DECISIONS:
        return
    reasons = "; ".join(reason for reason in (decision.reasons or ()) if reason)
    if decision.kind == DecisionKind.WAIT_GATE:
        message = f"Run held at gate {decision.gate or 'unknown'}" + (f": {reasons}" if reasons else "")
        level = "ERROR"
    else:
        message = "Workflow reports the run complete" + (f": {reasons}" if reasons else "")
        level = "INFO"
    _publish_run_event(store, run_id, "dispatch-decision", message, level=level, phase=str(decision.phase or ""))


def _record_dispatch_refusal(store, run_id, error):
    """Publish a dispatch that refused to advance the run, for the same reason as `_record_decision`."""
    _publish_run_event(
        store,
        run_id,
        "dispatch-decision",
        f"Dispatch refused to advance the run: {type(error).__name__}: {error}",
        level="ERROR",
    )


def _record_dead_job(store, run_id, job_id, error):
    """Publish a settled input-build failure as an operator-visible coverage loss."""
    _publish_run_event(
        store,
        run_id,
        "dispatch-decision",
        f"Job {job_id} could not be given its input and was settled; the run continues: "
        f"{type(error).__name__}: {error}",
        level="ERROR",
    )


def _run_workflow_next(args, runtime):
    """Drive the run's current phase and print the one action left to take."""
    services = WorkflowNextServices(
        require_driver_authority=lambda *a, **kw: _require_driver_authority(*a, **kw),
        workflow_store=lambda *a, **kw: _workflow_store(*a, **kw),
        stage_callables=lambda *a, **kw: _stage_callables(*a, **kw),
        record_dispatch_refusal=lambda *a, **kw: _record_dispatch_refusal(*a, **kw),
        workflow_refusal=lambda *a, **kw: _workflow_refusal(*a, **kw),
        record_dead_job=lambda *a, **kw: _record_dead_job(*a, **kw),
        record_decision=lambda *a, **kw: _record_decision(*a, **kw),
        refusal_types=(*_QUERY_REFUSAL, *_WORK_BLOCKER),
    )
    return run_workflow_next(args, runtime, services=services)


def _run_workflow_retry_stage(args, runtime):
    return run_workflow_retry_stage(args, runtime, services=_workflow_job_services())


def _configure_workflow_finalize(parser):
    configure_workflow_finalize(parser, configure_driver_authority=_configure_driver_authority)


def _configure_workflow_terminal_issue(parser):
    configure_workflow_terminal_issue(parser, configure_driver_authority=_configure_driver_authority)


def _run_workflow_terminal_issue(args, runtime):
    return run_workflow_terminal_issue(args, runtime, services=_workflow_lifecycle_services())


def _configure_arm_activity(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--session", required=True, help="the CLI session id whose commands are to be logged against this run"
    )
    parser.add_argument(
        "--disarm",
        action="store_true",
        help="stop logging this session's commands against the run, once the session is over",
    )


def _run_arm_activity(args, runtime):
    """Bind one session's activity log to this run, without a global fallback."""
    layout = runtime.layout
    session = current_run_mod.session_id(args.session)
    if not session:
        print(f"arm-activity: {args.session!r} is not a session id", file=sys.stderr)
        return 3
    if not os.path.isdir(run_folder.run_dir(layout.runs_dir, args.run_id)):
        print(f"arm-activity: run {args.run_id!r} not found", file=sys.stderr)
        return 3
    if args.disarm:
        current_run_mod.clear_session(layout.history_dir, session=session)
        print(f"activity for session {session} -> disarmed")
        return 0
    current_run_mod.write_session(layout.history_dir, args.run_id, session=session)
    print(f"activity for session {session} -> {args.run_id}")
    return 0


def _run_workflow_job(args, runtime):
    return run_workflow_job(args, runtime, services=_workflow_job_services())


def _run_workflow_complete(args, runtime):
    return run_workflow_complete(args, runtime, services=_workflow_job_services())


def _run_workflow_fail(args, runtime):
    return run_workflow_fail(args, runtime, services=_workflow_job_services())


def _configure_workflow_repair_commit(parser):
    parser.add_argument("run_id")
    _configure_driver_authority(parser)
    parser.add_argument("--job", required=True)
    parser.add_argument("--attempt", required=True, type=int)
    parser.add_argument("--json", action="store_true")


def _run_workflow_repair_commit(args, runtime):
    """Cross the repair sandbox boundary only after the engine has validated the candidate.

    What that validation is belongs to the destination: a finding sidecar is replaced whole and keeps its
    expected-hash guard, while decisions.json is published per authorized key and has none.
    """
    _require_driver_authority(args, runtime)
    store = _workflow_store(runtime, writes=True)
    redactor = secret_scrub_mod.project_redactor(runtime.layout.project_root, runtime.layout.database_path)
    server, token = _oob_settings(runtime)
    try:
        committed = repair_mod.commit_completed(
            store,
            args.run_id,
            args.job,
            args.attempt,
            redactor=redactor,
            publish_primary=_primary_finding_publisher(runtime, redactor),
        )
    except (
        repair_mod.RepairPublicationError,
        workflow_store_mod.WorkflowRunNotFound,
        workflow_store_mod.WorkflowRunInvalid,
    ) as error:
        print(f"workflow-repair-commit: {error}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(committed, sort_keys=True))
    else:
        print(f"repair {args.job} published {len(committed.get('publications', ()))} artifact(s)")
    return 0


def _primary_finding_publisher(runtime, redactor):
    """Host-authorized publication through the same owners as the normal finding commands."""

    def publish(run_id, finding, expected_path):
        if isinstance(finding, finding_models_mod.InconclusiveFinding):
            published = artifact_store_mod.store_inconclusive_finding(
                finding,
                run_id=run_id,
                layout=runtime.layout,
                history_db=runtime.history_db(),
                load_spec=runtime.load_spec,
                render_inconclusive_finding=_render_inconclusive_finding(runtime),
                refresh_board=_triage_refresh(runtime),
                export_board=_triage_export(runtime),
                write_board=_triage_board_write(runtime),
                redactor=redactor,
                expected_path=expected_path,
            )
        else:
            published = artifact_store_mod.store_curated_finding(
                finding,
                run_id=run_id,
                layout=runtime.layout,
                history_db=runtime.history_db(),
                load_spec=runtime.load_spec,
                render_finding=_render_finding(runtime),
                redactor=redactor,
                expected_path=expected_path,
            )
        # A repair publishes a report whose first publication never completed, so this is the one route
        # where a contested production verdict has had no chance to be said before now.
        artifact_store_mod.say_disputes(published)
        return published.path

    return publish


def _run_workflow_repair_diagnose(args, runtime):
    _require_driver_authority(args, runtime)
    """Persist a typed failed-repair diagnosis without granting the repair session write authority."""
    store = _workflow_store(runtime, writes=True)
    try:
        outcome = repair_mod.record_terminal_diagnosis(store, args.run_id, args.job, args.attempt)
    except (
        repair_mod.RepairPublicationError,
        workflow_store_mod.WorkflowRunNotFound,
        workflow_store_mod.WorkflowRunInvalid,
    ) as error:
        print(f"workflow-repair-diagnose: {error}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(outcome, sort_keys=True))
    else:
        print(f"repair {args.job} diagnosis recorded: {bool(outcome.get('recorded'))}")
    return 0


def _run_workflow_add_job(args, runtime):
    return run_workflow_add_job(args, runtime, services=_workflow_job_services())


def _run_workflow_add_scope(args, runtime):
    return run_workflow_add_scope(args, runtime, services=_workflow_job_services())


# ---------------- the run's own commands ----------------
# Each handler passes the values a service may not resolve for itself. `dastlib/run/__init__.py` states why
# each arrives as an argument rather than as an import.

_configure_snapshot = run_commands_mod._configure_snapshot
_run_snapshot = run_commands_mod._run_snapshot
_configure_assert_synced = run_commands_mod._configure_assert_synced
_configure_pin_source = run_commands_mod._configure_pin_source
_configure_resolve_stand = run_commands_mod._configure_resolve_stand
_configure_subagent_canary = run_commands_mod._configure_subagent_canary
_configure_backfill_decisions = run_commands_mod._configure_backfill_decisions
_run_backfill_decisions = run_commands_mod._run_backfill_decisions
_run_reindex = run_commands_mod._run_reindex
_run_list = run_commands_mod._run_list
_run_changeset = run_commands_mod._run_changeset
_run_diff = run_commands_mod._run_diff
_configure_sync = run_commands_mod._configure_sync
_run_sync = run_commands_mod._run_sync
_run_verify_backup = run_commands_mod._run_verify_backup
_configure_restore = run_commands_mod._configure_restore
_run_restore = run_commands_mod._run_restore
_configure_reset = run_commands_mod._configure_reset
_run_reset = run_commands_mod._run_reset
_configure_diff = run_commands_mod._configure_diff


def _run_check(args, runtime):
    return run_check(args, runtime)


def _store_token_usage(runtime, run_id):
    return store_token_usage(runtime, run_id)


def _run_tokens(args, runtime):
    return run_tokens(args, runtime)


def _run_audit(args, runtime):
    return run_audit(args, runtime)


def _oob_settings(runtime):
    """Which interactsh server this organisation uses, and the token it requires."""
    org = org_config_mod.load_org_config(runtime.layout.project_root)
    return org_config_mod.oob_server(org), org_config_mod.oob_token(org, org.get("creds_path"))


def _run_job(args, runtime):
    """Print one non-secret value for the check job in this session."""
    return run_job(
        args,
        runtime,
        workflow_store=lambda *a, **kw: _workflow_store(*a, **kw),
    )


def _run_oob(args, runtime):
    return run_oob(
        args,
        runtime,
        workflow_store=lambda *a, **kw: _workflow_store(*a, **kw),
        oob_settings=lambda *a, **kw: _oob_settings(*a, **kw),
        capture=lambda *a, **kw: _run_oob_capture(*a, **kw),
        print_found=lambda *a, **kw: _print_interactions(*a, **kw),
    )


def _run_oob_capture(args, runtime):
    return run_oob_capture(
        args,
        runtime,
        workflow_store=lambda *a, **kw: _workflow_store(*a, **kw),
    )


def _print_interactions(runs_dir, run_id, job_id, found):
    return print_interactions(runs_dir, run_id, job_id, found)


def _run_activity(args, runtime):
    return run_activity(args, runtime)


def _run_list_inconclusive_candidates(args, runtime):
    return run_list_inconclusive_candidates(args, runtime)


def _run_reconcile(args, runtime):
    return run_reconcile(args, runtime)


def _run_canary(args, runtime):
    return run_canary(args, runtime)


def _run_canary_selfcheck(args, runtime):
    return run_canary_selfcheck(args, runtime)


def _run_selftest(args, runtime):
    return run_selftest(args, runtime)


def _run_set_analysis(args, runtime):
    return run_set_analysis(args, runtime)


def _run_set_recon(args, runtime):
    return run_set_recon(args, runtime)


def _run_retract_finding(args, runtime):
    return run_retract_finding(args, runtime)


def _render_finding(runtime):
    return render_finding(runtime)


def _render_inconclusive_finding(runtime):
    return render_inconclusive_finding(runtime)


def _run_set_finding(args, runtime):
    return run_set_finding(args, runtime)


def _run_set_inconclusive_finding(args, runtime):
    return run_set_inconclusive_finding(args, runtime, services=_finding_command_services())


def _run_set_decision(args, runtime):
    return run_set_decision(args, runtime)


# ---------------- the report tree ----------------
# The three board operations `reporting` takes as callbacks: this is where the locations and the spec
# loader they need are already resolved, and passing a bound callable is what keeps `reporting` from
# resolving either.


def _triage_refresh(runtime):
    return report_adapters_mod.triage_refresh(runtime)


def _triage_export(runtime):
    return report_adapters_mod.triage_export(runtime)


def _triage_board_write(runtime):
    return report_adapters_mod.triage_board_write(runtime)


def _build_run_archive(runtime):
    return report_adapters_mod.build_run_archive(runtime)


def _run_dashboard(args, runtime):
    return report_adapters_mod.run_dashboard(args, runtime)


def _run_report(args, runtime):
    return report_adapters_mod.run_report(args, runtime)


def _run_relink(args, runtime):
    return report_adapters_mod.run_relink(
        args,
        runtime,
        dashboard=lambda a: _run_dashboard(a, runtime),
        sync=lambda a: _run_sync(a, runtime),
        write_board=_triage_board_write(runtime),
    )


def _run_publish(args, runtime):
    return report_adapters_mod.run_publish(
        args,
        report=lambda a: _run_report(a, runtime),
        relink=lambda a: _run_relink(a, runtime),
    )


# ---------------- planning ----------------

_configure_explore_plan = plan_commands_mod._configure_explore_plan
_run_explore_plan = plan_commands_mod._run_explore_plan
PHASES = plan_commands_mod.PHASES
PLAN_SECTIONS = plan_commands_mod.PLAN_SECTIONS
SETTABLE_PLAN_ROW_STATUSES = plan_commands_mod.SETTABLE_PLAN_ROW_STATUSES
PLAN_BUILD_TOP = plan_commands_mod.PLAN_BUILD_TOP
_configure_plan_build = plan_commands_mod._configure_plan_build
_run_plan_build = plan_commands_mod._run_plan_build
_configure_plan_mark = plan_commands_mod._configure_plan_mark
_run_plan_mark = plan_commands_mod._run_plan_mark
_configure_state_set = plan_commands_mod._configure_state_set
_run_state_set = plan_commands_mod._run_state_set
_configure_record_coverage = plan_commands_mod._configure_record_coverage
_run_record_coverage = plan_commands_mod._run_record_coverage
_configure_gate_answer = plan_commands_mod._configure_gate_answer
_run_gate_answer = plan_commands_mod._run_gate_answer
_configure_gate_degraded = plan_commands_mod._configure_gate_degraded
_run_gate_degraded = plan_commands_mod._run_gate_degraded


_configure_targets = admin_commands_mod.configure_targets


# ---------------- triage ----------------


_configure_triage = admin_commands_mod.configure_triage


def _run_triage(args, runtime):
    return admin_commands_mod.run_triage(
        args,
        runtime,
        reindex=lambda a: _run_reindex(a, runtime),
    )


# ---------------- the external door's own commands ----------------


_configure_integrator = admin_commands_mod.configure_integrator


def _run_integrator(args, runtime):
    return admin_commands_mod.run_integrator(args, runtime)


def _run_request_stop(args, runtime):
    return admin_commands_mod.run_request_stop(args, runtime)


def _run_apply_skill_growth(args, runtime):
    return admin_commands_mod.run_apply_skill_growth(args, runtime)


_configure_export_findings = admin_commands_mod.configure_export_findings


def _run_export_findings(args, runtime):
    return admin_commands_mod.run_export_findings(args, runtime)


def _run_report_format(args, runtime):
    return admin_commands_mod.run_report_format(args, runtime)


def _run_workflow_bootstrap(args, runtime):
    return run_workflow_bootstrap(args, runtime, services=_workflow_lifecycle_services())


def _record_bootstrap_outcome(runtime, run_id, message):
    return record_bootstrap_outcome(runtime, run_id, message, services=_workflow_lifecycle_services())


def _finalize_run_identity(runtime, run_id):
    return finalize_run_identity(runtime, run_id, services=_workflow_lifecycle_services())


def _run_workflow_finalize(args, runtime):
    return run_workflow_finalize(args, runtime, services=_workflow_lifecycle_services())


#: Every subcommand the core itself declares, in the order the parser offers them. A scenario's own rows
#: are appended by `subcommands()` below.
CORE_SUBCOMMANDS = (
    Subcommand("queue", run_queue, configure_queue),
    Subcommand("init", cli_commands.cmd_init),
    Subcommand("phase9-record", _run_phase9_record, _configure_phase9_record),
    Subcommand(
        "workflow-release-connection",
        _run_workflow_release_connection,
        _configure_workflow_release_connection,
    ),
    Subcommand("snapshot", _run_snapshot, _configure_snapshot),
    Subcommand("assert-synced", cli_commands.cmd_assert_synced, _configure_assert_synced),
    Subcommand("pin-source", cli_commands.cmd_pin_source, _configure_pin_source),
    Subcommand("resolve-stand", cli_commands.cmd_resolve_stand, _configure_resolve_stand),
    Subcommand("ingest-agents", cli_commands.cmd_ingest_agents, _run_id_only),
    Subcommand("subagent-canary", cli_commands.cmd_subagent_canary, _configure_subagent_canary),
    Subcommand("backfill-decisions", _run_backfill_decisions, _configure_backfill_decisions),
    Subcommand("reindex", _run_reindex),
    Subcommand("list", _run_list),
    Subcommand("dashboard", _run_dashboard),
    Subcommand("sync", _run_sync, _configure_sync),
    Subcommand(
        "verify-backup",
        _run_verify_backup,
        help="check the durable repository against its own hashes (structure plus a sampled read of "
        "pack contents). Run it when a gap is suspected or before relying on the backup.",
    ),
    Subcommand("restore", _run_restore, _configure_restore),
    Subcommand("diff", _run_diff, _configure_diff),
    Subcommand("check", _run_check, _configure_check),
    Subcommand("audit", _run_audit, _configure_audit),
    Subcommand("tokens", _run_tokens, _configure_tokens),
    Subcommand("recorded", _run_recorded, _configure_recorded),
    Subcommand("verdict", _run_verdict, _configure_verdict),
    Subcommand("decision", _run_decision, _configure_decision),
    Subcommand("plan-row", _run_plan_row, _configure_plan_row),
    Subcommand("plan-rows", _run_plan_rows, _configure_plan_rows),
    Subcommand("activity", _run_activity, _configure_activity),
    Subcommand(
        "oob",
        _run_oob,
        _configure_oob,
        help="the run's out-of-band callback channel: bind it, take a check's callback host, poll what "
        "arrived. Refuses 3 when nothing arrived and 4 when the channel is unusable.",
    ),
    Subcommand(
        "job",
        _run_job,
        _configure_job,
        help="print the requested job value: work_dir, target_url, target_host or auth_methods; "
        "shared methodologies use this required selector to obtain the engine's values.",
    ),
    Subcommand("run-files", _run_run_files, _configure_run_files),
    Subcommand("schema", _run_schema, _configure_schema),
    Subcommand(
        "list-inconclusive-candidates",
        _run_list_inconclusive_candidates,
        _configure_list_inconclusive_candidates,
    ),
    Subcommand("targets", cli_commands.cmd_targets, _configure_targets),
    Subcommand("onboarding", run_onboarding, configure_onboarding),
    Subcommand("model-check", run_model_check, configure_model_check,
               help="validate the selected model configuration and required local authentication"),
    Subcommand("credentials", run_credentials, configure_credentials,
               help="trusted host credential storage; reads secret changes only from stdin"),
    Subcommand("reconcile", _run_reconcile, _run_id_only),
    Subcommand("canary", _run_canary, _configure_canary),
    Subcommand("canary-selfcheck", _run_canary_selfcheck, _configure_canary_selfcheck),
    Subcommand("report", _run_report, _run_id_only),
    Subcommand("changeset", _run_changeset, _run_id_only),
    Subcommand("set-analysis", _run_set_analysis, _configure_run_id_and_file),
    Subcommand("set-recon", _run_set_recon, _configure_run_id_and_file),
    Subcommand("retract-finding", _run_retract_finding, _configure_retract_finding),
    Subcommand("tracker-sync", _run_tracker_sync, _configure_tracker_sync),
    Subcommand("tracker-issues", _run_tracker_issues, _configure_tracker_issues),
    Subcommand("tracker-record", _run_tracker_record, _configure_tracker_record),
    Subcommand("set-finding", _run_set_finding, _configure_run_id_and_file),
    Subcommand("set-inconclusive-finding", _run_set_inconclusive_finding, _configure_run_id_and_file),
    Subcommand("set-decision", _run_set_decision, _configure_set_decision),
    Subcommand("reset", _run_reset, _configure_reset),
    Subcommand("relink", _run_relink),
    Subcommand("publish", _run_publish, _run_id_only),
    Subcommand("selftest", _run_selftest),
    Subcommand("explore-plan", _run_explore_plan, _configure_explore_plan),
    Subcommand("plan-build", _run_plan_build, _configure_plan_build),
    Subcommand("plan-mark", _run_plan_mark, _configure_plan_mark),
    Subcommand("state-set", _run_state_set, _configure_state_set),
    Subcommand("gate-answer", _run_gate_answer, _configure_gate_answer),
    Subcommand("gate-degraded", _run_gate_degraded, _configure_gate_degraded),
    Subcommand("record-coverage", _run_record_coverage, _configure_record_coverage),
    Subcommand("triage", _run_triage, _configure_triage),
    Subcommand("integrator", _run_integrator, _configure_integrator),
    Subcommand("export-findings", _run_export_findings, _configure_export_findings),
    Subcommand(
        "report-format",
        _run_report_format,
        _no_arguments,
        help="print the finding fields the AIST envelope carries, what belongs in each, and their limits",
    ),
    Subcommand("request-stop", _run_request_stop, _run_id_only),
    Subcommand(
        "apply-skill-growth",
        _run_apply_skill_growth,
        _run_id_only,
        help="re-attempt the landing of a run whose Phase-9 stage preserved its audited growth",
    ),
    Subcommand("arm-activity", _run_arm_activity, _configure_arm_activity),
    Subcommand("workflow-status", _run_workflow_status, _configure_workflow_status),
    Subcommand(
        "workflow-bootstrap",
        _run_workflow_bootstrap,
        _configure_workflow_bootstrap,
        help="prepare and arm an admitted run in one deterministic operation",
    ),
    Subcommand(
        "workflow-finalize",
        _run_workflow_finalize,
        _configure_workflow_finalize,
        help="finalize the run's terminal outcome, report, teardown and durability",
    ),
    Subcommand(
        "workflow-terminal-issue",
        _run_workflow_terminal_issue,
        _configure_workflow_terminal_issue,
        help="record an engine-owned issue that terminal finalization must expose",
    ),
    Subcommand(
        "workflow-next",
        _run_workflow_next,
        _configure_workflow_next,
        help="advance the run's mechanical stages and answer with the one action left to take",
    ),
    Subcommand(
        "workflow-retry-stage",
        _run_workflow_retry_stage,
        _configure_workflow_retry_stage,
        help="explicitly retry a non-repeatable stage held after process interruption",
    ),
    Subcommand("workflow-job", _run_workflow_job, _configure_workflow_job),
    Subcommand("workflow-operation", _run_workflow_operation, _configure_workflow_operation),
    Subcommand("workflow-complete", _run_workflow_complete, _configure_workflow_job_result),
    Subcommand(
        "workflow-apply",
        _run_workflow_apply,
        _configure_workflow_apply,
        help="apply a held job's typed result through its contract owner and settle it",
    ),
    Subcommand("workflow-fail", _run_workflow_fail, _configure_workflow_job_result),
    Subcommand(
        "workflow-repair-commit",
        _run_workflow_repair_commit,
        _configure_workflow_repair_commit,
        help="validate and atomically publish a completed staged repair",
    ),
    Subcommand(
        "workflow-repair-diagnose",
        _run_workflow_repair_diagnose,
        _configure_workflow_repair_commit,
        help="record a failed repair's typed out-of-authority diagnosis",
    ),
    Subcommand("workflow-add-job", _run_workflow_add_job, _configure_workflow_add_job),
    Subcommand("workflow-add-scope", _run_workflow_add_scope, _configure_workflow_add_scope),
)


def _scenario_context(
    runtime, *, run_id="", integration_context=None, event=None
) -> scenarios_base.ScenarioCommandContext:
    """The record a scenario's own command is handed, built from the composition root."""
    return scenarios_base.ScenarioCommandContext(
        operator_workspace_dir=runtime.layout.operator_workspace_dir,
        org=runtime.settings.org,
        load_spec=runtime.load_spec,
        open_db=runtime.open_connection,
        project_root=runtime.layout.instance_root,
        database_path=runtime.layout.database_path,
        target_specs_dir=runtime.layout.target_specs_dir,
        repos=runtime.settings.repos,
        runs_dir=runtime.layout.runs_dir,
        run_id=run_id,
        integration_context=integration_context or {},
        event=event,
        services=scenario_services_mod.build(),
    )


def _adapt(scenario_row):
    """A scenario's row as a core row: the same parser configuration, with the context built per call."""

    def run(args, runtime):
        return scenario_row.run(args, _scenario_context(runtime))

    return Subcommand(scenario_row.name, run, scenario_row.configure, scenario_row.help)


def subcommands() -> tuple[Subcommand, ...]:
    """Every subcommand this engine offers: the core's own, then each registered scenario's.

    A name a scenario claims that the core already declares is refused here rather than resolved, for
    the reason `scenarios.registry.subcommands` refuses a collision between two scenarios: which handler
    runs would otherwise depend on the order this tuple was assembled in.
    """
    rows = list(CORE_SUBCOMMANDS)
    core_names = {row.name for row in rows}
    for scenario_row in scenarios_registry_mod.subcommands():
        if scenario_row.name in core_names:
            raise ValueError(f"subcommand {scenario_row.name!r} is declared by both the core and a scenario")
        rows.append(_adapt(scenario_row))
    return tuple(rows)


class _TerseParser(argparse.ArgumentParser):
    """Report an unknown subcommand without repeating the full command catalogue."""

    #: How argparse names the failing action in an `invalid choice` message. Only the subcommand positional
    #: is rewritten: a `--status` or `--phase` refusal must keep naming its flag and its allowed values,
    #: which is the whole of what makes it self-correcting.
    _SUBCOMMAND_ARGUMENT = "argument cmd:"

    def error(self, message):
        if message.startswith(self._SUBCOMMAND_ARGUMENT) and "invalid choice" in message:
            unknown = message.partition("invalid choice: ")[2].partition(" (choose from")[0]
            message = f"unknown subcommand {unknown or '?'} — `dast --help` lists them"
        self.exit(2, f"{self.prog}: error: {message}\n")


def build_parser(rows=None) -> argparse.ArgumentParser:
    """The parser, built from the rows — so what the CLI offers and what it can run are one list."""
    parser = _TerseParser(prog="dast-engine")
    # No `metavar`: the choices argparse prints in this position ARE the catalogue `--help` exists to
    # show, and most rows carry no help text of their own to list instead.
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    for row in rows if rows is not None else subcommands():
        command_parser = subparsers.add_parser(row.name, **({"help": row.help} if row.help else {}))
        if row.configure is not None:
            row.configure(command_parser)
    return parser


def parse_args(argv=None, rows=None):
    return build_parser(rows).parse_args(argv)


def handler_for(rows, name):
    """Resolve the handler declared by a parsed command row."""
    return {row.name: row.run for row in rows}[name]
