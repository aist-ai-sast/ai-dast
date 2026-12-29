#!/usr/bin/env python3
"""
Host-side scan runner for the DAST integration gateway.

Runs as the operator's own user, outside the gateway container, because a scan needs what that
container deliberately does not have: an authenticated Claude Code session, the operator's AWS
SSO cache, git mirrors, and network tooling with real capabilities. The gateway keeps its
locked-down profile and publishes work through the file spool in `dastlib.host_run_spool`.

What this process will and will not do:

- it takes only a run id and a target name from the spool, and builds the command itself from
  `dastlib.scan_launch`. A compromised gateway cannot choose what executes here;
- it refuses any request whose run directory is not already present, so it can only act on runs
  the provider actually admitted and recorded;
- it starts an unattended run's job as a one-shot named-agent process, writes one prepared packet to
  stdin and accepts one structured stdout response, and fails the claim of a process it stopped rather
  than continuing an agent through a hidden control channel. An attended run's job is returned to the
  caller instead, whose session outlives every invocation, so its claim is left held;
- it owns the stop signal. The gateway writes the cooperative sentinel; escalation to SIGTERM
  after the grace period happens here, where the process actually lives.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

# Resolve the engine from this deployed script's repository-relative location.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dast" / "engine"))

from dastlib import (  # noqa: E402  (import follows sys.path setup)
    host_run_spool as spool,
    layout as layout_mod,
    observability,
    run_folder,
    settings as settings_mod,
)
from dastlib.domain import workflow_models as workflow_models_mod  # noqa: E402
from dastlib.reporting.command_display import EngineSubcommand  # noqa: E402
from dastlib.run import (  # noqa: E402
    driver_authority as driver_authority_mod,
    gateway_spool as gateway_spool_mod,
    plan_state as plan_state_mod,
    runner_cli as runner_cli_mod,
    runner_engine as runner_engine_mod,
    runner_host as runner_host_mod,
    runner_jobs as runner_jobs_mod,
    runner_packages as runner_packages_mod,
    session_processes as session_processes_mod,
    session_registry as session_registry_mod,
    snapshot_runtime as snapshot_runtime_mod,
)
from dastlib.run.runner_dispatch import (  # noqa: E402
    WorkflowRunRequest,
    WorkflowRunServices,
    drive_workflow_run,
)
from dastlib.run.runner_recovery import (  # noqa: E402
    OrphanRecovery as _OrphanRecovery,
    OrphanRecoveryServices,
)
from dastlib.scan_launch import (  # noqa: E402
    ScanCliUnavailable,
    resolve_scan_cli,
)
from dastlib.session_pool import SessionPool  # noqa: E402
from dastlib.workflow import (
    agent_result as agent_result_mod,  # noqa: E402
    launch_authority as launch_authority_mod,  # noqa: E402
    store as workflow_store_mod,  # noqa: E402
)

#: The only slash command a run invokes. Run preparation is mechanical and belongs to
#: `dast workflow-bootstrap`; a model session exists only for a job that needs judgement.
DEFAULT_POLL_SECONDS = 5
DEFAULT_STOP_GRACE_SECONDS = 1800
logger = logging.getLogger("dast-runner")


def _claimed_marker(run_directory: str) -> str:
    return os.path.join(run_directory, ".runner-claimed")


def _claim(run_directory: str) -> bool:
    """Take a run exactly once, even if a second runner is somehow started."""
    try:
        descriptor = os.open(_claimed_marker(run_directory), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return False
    os.close(descriptor)
    return True










_process_is_the_session_for = session_processes_mod.process_is_the_session_for
_AdoptedSession = session_processes_mod.AdoptedSession
_stop_sessions = session_processes_mod.stop_sessions


def _live_sessions_for_run(project_root: str, run_id: str, *, runs_dir: str = ""):
    scan_run_dir = run_folder.run_dir(runs_dir, run_id) if runs_dir else _scan_run_dir(project_root, run_id)
    return session_processes_mod.live_sessions_for_run(os.path.dirname(scan_run_dir), run_id)


def _claimed_unfinished_runs(runs_root: str) -> list[tuple[str, str]]:
    """Return claimed runs without an exit status; propagate an unreadable spool."""
    entries = sorted(os.listdir(runs_root))
    unfinished = []
    for entry in entries:
        directory = os.path.join(runs_root, entry)
        if not os.path.exists(_claimed_marker(directory)):
            continue
        if os.path.exists(os.path.join(directory, spool.EXIT_STATUS_FILENAME)):
            continue
        unfinished.append((entry, directory))
    return unfinished




def _supervise_adopted_sessions(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    sessions: tuple[session_registry_mod.SessionRecord, ...],
    spool_dir: str,
    scan_run_dir: str,
    grace_seconds: int,
    poll_seconds: int,
    run=subprocess.run,
) -> None:
    """Stop the orphan processes named, and fail the claims those exact processes held.

    Scoped to the sessions this call stopped, because a claim's worker being gone is what makes it
    orphaned. Failing every running claim instead destroys the work of a session that is still alive —
    an attended run's agent work is performed in the operator's own conversation, which outlives every
    driver invocation by contract.
    """
    del runs_root, spool_dir
    stopped = {(session.job_id, session.attempt) for session in sessions}
    _stop_sessions(sessions, grace_seconds=grace_seconds, poll_seconds=poll_seconds)
    for claim in runner_jobs_mod.running_agent_claims(project_root, scan_run_dir, run_id):
        if (claim.job_id, claim.attempt) not in stopped:
            continue
        runner_jobs_mod.fail_recovered_job(
            project_root,
            scan_run_dir,
            claim,
            "one-shot result channel was lost with its workflow driver",
        )




def _fail_claims_no_worker_holds(project_root, scan_run_dir, run_id, *, detail):
    """Fail every still-running agent claim of this run, so the dispatcher may retry the attempt.

    For a caller that has just stopped every worker it can see and knows no other kind holds one. An
    attended run's work is performed in the operator's own conversation and registers no process, so
    this must never be reached for one.
    """
    for claim in runner_jobs_mod.running_agent_claims(project_root, scan_run_dir, run_id):
        runner_jobs_mod.fail_recovered_job(project_root, scan_run_dir, claim, detail)


def _queue_needs_driver(project_root, run_id):
    directory = _scan_run_dir(project_root, run_id)
    if not os.path.isdir(directory):
        return False
    ledger = workflow_store_mod.WorkflowStore(os.path.dirname(directory)).ledger(run_id)
    # A running claim is the caller's to look for; the other held jobs wait on the driver alone.
    held = set(workflow_models_mod.HELD_JOB_STATUSES) - {workflow_models_mod.JobStatus.RUNNING}
    return any(not hold.released_at for hold in ledger.holds) or any(job.status in held for job in ledger.jobs)


class OrphanRecovery(_OrphanRecovery):
    """Bind orphan recovery to the deployed runner's process and session operations."""

    def __init__(
        self,
        runs_root: str,
        project_root: str,
        *,
        grace_seconds: int = DEFAULT_STOP_GRACE_SECONDS,
        poll_seconds: int = DEFAULT_POLL_SECONDS,
        scan_cli: str = "",
        run=subprocess.run,
    ) -> None:
        services = OrphanRecoveryServices(
            claimed_unfinished_runs=lambda root: _claimed_unfinished_runs(root),
            acquire_driver_authority=lambda project, run_id: driver_authority_mod.acquire(project, run_id),
            live_sessions_for_run=lambda *args, **kwargs: _live_sessions_for_run(*args, **kwargs),
            has_held_work=_queue_needs_driver,
            running_agent_claims=lambda *args, **kwargs: runner_jobs_mod.running_agent_claims(*args, **kwargs),
            scan_run_dir=lambda project, run_id: _scan_run_dir(project, run_id),
            held_driver_authority=lambda run_id, lease: runner_engine_mod.held_driver_authority(run_id, lease),
            engine_json=lambda *args, **kwargs: runner_engine_mod.engine_json(*args, **kwargs),
            bridge_result_into_spool=lambda *args: _bridge_result_into_spool(*args),
            end_run=lambda *args, **kwargs: _end_run(*args, **kwargs),
            stop_sessions=lambda *args, **kwargs: _stop_sessions(*args, **kwargs),
            fail_claims_no_worker_holds=lambda *args, **kwargs: _fail_claims_no_worker_holds(*args, **kwargs),
            spool_run_dir=spool.run_dir,
            read_launch_request=spool.read_launch_request,
            launch_request_filename=spool.LAUNCH_REQUEST_FILENAME,
            execute_workflow_run=lambda **kwargs: _execute_workflow_run(**kwargs),
            popen=subprocess.Popen,
            thread=lambda **kwargs: threading.Thread(**kwargs),
        )
        super().__init__(
            runs_root,
            project_root,
            services=services,
            grace_seconds=grace_seconds,
            poll_seconds=poll_seconds,
            scan_cli=scan_cli,
            run=run,
        )


def _pending_run_ids(runs_root: str) -> list[str]:
    pending = []
    try:
        entries = sorted(os.listdir(runs_root))
    except OSError:
        return pending
    for entry in entries:
        directory = os.path.join(runs_root, entry)
        if not os.path.isdir(directory):
            continue
        if not os.path.isfile(os.path.join(directory, spool.LAUNCH_REQUEST_FILENAME)):
            continue
        if os.path.exists(os.path.join(directory, spool.EXIT_STATUS_FILENAME)):
            continue
        if os.path.exists(_claimed_marker(directory)):
            continue
        pending.append(entry)
    return pending


SCAN_CONTEXT_FILENAME = gateway_spool_mod.SCAN_CONTEXT_FILENAME
SCAN_RESULT_FILENAME = gateway_spool_mod.SCAN_RESULT_FILENAME
SCAN_STATE_FILENAME = gateway_spool_mod.SCAN_STATE_FILENAME
_scan_run_dir = gateway_spool_mod.scan_run_dir
_bridge_context_into_scan_tree = gateway_spool_mod.bridge_context_into_scan_tree
_bridge_result_into_spool = gateway_spool_mod.bridge_result_into_spool
_mirror_workflow_live_state = gateway_spool_mod.mirror_workflow_live_state
_report_refused_tools = gateway_spool_mod.report_refused_tools


_terminal_outcome_status = runner_host_mod.terminal_outcome_status
_session_scratch_root = runner_host_mod.session_scratch_root
_stop_requested = runner_host_mod.stop_requested


def _driver_is_active(project_root: str, run_id: str) -> bool:
    lease = driver_authority_mod.acquire(project_root, run_id)
    if lease is None:
        return True
    lease.close()
    return False


_run_has_footprint = runner_host_mod.run_has_footprint


def _configured_session_capacity(value=None) -> int:
    return runner_host_mod.configured_session_capacity(value)


def _record_execution_policy(scan_run_dir: str, capacity: int) -> None:
    runner_host_mod.record_execution_policy(
        scan_run_dir,
        capacity,
        context_filename=SCAN_CONTEXT_FILENAME,
    )


def _execute_workflow_run(*, driver_lease, **arguments) -> int | dict:
    run_id = str(arguments.get("run_id") or "")
    with runner_engine_mod.held_driver_authority(run_id, driver_lease):
        return _drive_workflow_run(**arguments)


def _drive_workflow_run(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    request: dict,
    scan_cli: str,
    scan_run_dir: str,
    spool_dir: str,
    grace_seconds: int,
    poll_seconds: int,
    popen,
    run=subprocess.run,
    session_capacity: int | None = None,
    mode: workflow_models_mod.LaunchMode = workflow_models_mod.LaunchMode.UNATTENDED,
) -> int | dict:
    """Drive a workflow using the deployed runner's host operations."""
    dispatch_request = WorkflowRunRequest(
        runs_root=runs_root,
        project_root=project_root,
        run_id=run_id,
        launch_request=request,
        scan_cli=scan_cli,
        scan_run_dir=scan_run_dir,
        spool_dir=spool_dir,
        grace_seconds=grace_seconds,
        poll_seconds=poll_seconds,
        popen=popen,
        engine_run=run,
        session_capacity=session_capacity,
        mode=mode,
    )
    services = WorkflowRunServices(
        bind_run=observability.bind_run,
        configured_session_capacity=_configured_session_capacity,
        record_execution_policy=_record_execution_policy,
        stop_requested=_stop_requested,
        run_has_footprint=_run_has_footprint,
        terminal_outcome_status=_terminal_outcome_status,
        settle_workflow_run=_settle_workflow_run,
        engine_json=runner_engine_mod.engine_json,
        record_terminal_issue=runner_engine_mod.record_terminal_issue,
        hand_back=runner_engine_mod.hand_back,
        session_pool=SessionPool,
        fail_recovered_job=runner_jobs_mod.fail_recovered_job,
        install_requested_host_packages=runner_packages_mod.install_requested_host_packages,
        finalize_settled_repair=runner_engine_mod.finalize_settled_repair,
        run_job_session=runner_jobs_mod.run_claimed_job,
        replay_agent_result=lambda project, scan_dir, run_id, job_id: agent_result_mod.replay_agent_result(
            layout=runner_jobs_mod.job_layout(project, scan_dir), run_id=run_id, job_id=job_id,
        ),
    )
    return drive_workflow_run(dispatch_request, services)


def _take_latest_checks(project_root: str) -> None:
    """Move the shared checks to their latest version; a run goes on with the version here when they do not move."""
    layout = layout_mod.resolve_project_layout({**os.environ, "DAST_PROJ": project_root})
    try:
        if any(_live_sessions_for_run(project_root, run_id, runs_dir=layout.runs_dir)
               or _driver_is_active(project_root, run_id) for run_id in run_folder.run_ids(layout.runs_dir)):
            logger.info("another run is live, so the shared checks stay at the version here")
            return
        status, answer = runner_engine_mod.engine_json(project_root, [EngineSubcommand.CHECK_LIBRARY, "--adopt"])
    except (OSError, ValueError) as error:
        status, answer = 1, None
        logger.warning("the engine could not be asked for the latest checks: %s", error)
    if status or not isinstance(answer, dict):
        logger.warning("the shared checks could not be updated, so the next run uses the version here")
    elif answer.get("held"):
        logger.warning("the shared checks stay at %s: %s", answer["commit"][:12], answer["held"])


def _end_run(
    runs_root: str, project_root: str, run_id: str, status: int, *, stopped: bool = False, run=subprocess.run
) -> int:
    """Tell the gateway the engine finalizer handed the run back. Returns the transport status."""
    del project_root, stopped, run
    spool.write_exit_status(runs_root, run_id, status)
    return status


def _settle_workflow_run(
    runs_root: str,
    project_root: str,
    run_id: str,
    scan_run_dir: str,
    spool_dir: str,
    *,
    stopped: bool | None = None,
    run=subprocess.run,
) -> int:
    """Record where the run ended, then hand it back to the gateway, judged by what it produced.

    A run is judged by what it produced — an audited result in the spool — never by how any of its sessions
    exited: a run performs many sessions, and each of them exits for its own reason.

    The record goes first. The exit status is what tells the gateway the run ended, so once it is
    written the next run may be admitted, and that run's Phase-1 restore reads this one's state.
    """
    _report_refused_tools(spool.log_path(runs_root, run_id), run_id)
    _bridge_result_into_spool(scan_run_dir, spool_dir)
    status = _terminal_outcome_status(spool_dir)
    _end_run(runs_root, project_root, run_id, status, stopped=bool(stopped), run=run)
    logger.info("Run %s ended: result %s", run_id, "complete" if status == 0 else "incomplete")
    observability.bind_run("")
    # The run is handed back, so its scratch goes. The caller releases the sole driver lease.
    shutil.rmtree(_session_scratch_root(run_id), ignore_errors=True)
    return status


def execute_run(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    scan_cli: str,
    driver_lease,
    grace_seconds: int = DEFAULT_STOP_GRACE_SECONDS,
    poll_seconds: int = DEFAULT_POLL_SECONDS,
    popen=subprocess.Popen,
    engine_run=subprocess.run,
) -> int:
    """Run one admitted scan to completion and record its exit status for the gateway.

    The engine's dispatcher decides what happens next and this process does only what its answer
    names, so a run's mechanical phases cost no model at all.
    """
    try:
        directory = spool.run_dir(runs_root, run_id)
        request = spool.read_launch_request(os.path.join(directory, spool.LAUNCH_REQUEST_FILENAME))
        if request["run_id"] != run_id:
            msg = "launch request run id does not match its own directory"
            raise spool.HostRunSpoolError(msg)
        scan_run_dir = _bridge_context_into_scan_tree(directory, project_root, run_id)
        mirror_stop = threading.Event()
        mirror = threading.Thread(
            target=_mirror_workflow_live_state,
            args=(scan_run_dir, directory, mirror_stop),
            daemon=True,
            name=f"dast-workflow-mirror-{run_id}",
        )
        mirror.start()
        try:
            return _execute_workflow_run(
                runs_root=runs_root,
                project_root=project_root,
                run_id=run_id,
                request=request,
                scan_cli=scan_cli,
                scan_run_dir=scan_run_dir,
                spool_dir=directory,
                grace_seconds=grace_seconds,
                poll_seconds=poll_seconds,
                popen=popen,
                run=engine_run,
                driver_lease=driver_lease,
            )
        finally:
            mirror_stop.set()
            mirror.join(timeout=5)
    finally:
        driver_lease.close()


def drive_attended(
    *,
    runs_dir: str,
    project_root: str,
    run_id: str,
    scan_cli: str,
    database_path: str,
    grace_seconds: int = DEFAULT_STOP_GRACE_SECONDS,
    poll_seconds: int = DEFAULT_POLL_SECONDS,
    popen=subprocess.Popen,
    engine_run=subprocess.run,
) -> int:
    """Attach the shared driver to one existing attended run until its next operator gate or end."""
    run_id = snapshot_runtime_mod.validate_run_id(run_id)
    launch = launch_authority_mod.validate(runs_dir, run_id, database_path=database_path)
    if launch.mode != workflow_models_mod.LaunchMode.ATTENDED:
        raise ValueError(f"run {run_id!r} is not an attended workflow")
    target = launch.target
    if not target:
        raise ValueError(f"run {run_id!r} has no immutable launch target")
    scan_run_dir = run_folder.run_dir(runs_dir, run_id)
    lease = driver_authority_mod.acquire(project_root, run_id)
    if lease is None:
        raise RuntimeError(f"run {run_id!r} already has an active workflow driver")
    try:
        live = _live_sessions_for_run(project_root, run_id, runs_dir=runs_dir)
        if live:
            _supervise_adopted_sessions(
                runs_root=runs_dir,
                project_root=project_root,
                run_id=run_id,
                sessions=live,
                spool_dir=scan_run_dir,
                scan_run_dir=scan_run_dir,
                grace_seconds=grace_seconds,
                poll_seconds=poll_seconds,
                run=engine_run,
            )
        result = _execute_workflow_run(
            runs_root=runs_dir,
            project_root=project_root,
            run_id=run_id,
            request={"run_id": run_id, "target": target},
            scan_cli=scan_cli,
            scan_run_dir=scan_run_dir,
            spool_dir=scan_run_dir,
            grace_seconds=grace_seconds,
            poll_seconds=poll_seconds,
            popen=popen,
            driver_lease=lease,
            run=engine_run,
            mode=workflow_models_mod.LaunchMode.ATTENDED,
        )
    finally:
        lease.close()
    if isinstance(result, dict):
        print(json.dumps(result, sort_keys=True))
        return 0
    state, terminal = plan_state_mod.read_terminal_outcome(runs_dir, run_id)
    print(
        json.dumps(
            {
                "run_id": run_id,
                "lifecycle": state.value,
                "terminal_outcome": terminal.model_dump(by_alias=True, exclude_unset=True),
            },
            sort_keys=True,
        )
    )
    return int(result)


def serve(
    *,
    runs_root: str,
    project_root: str,
    scan_cli: str,
    poll_seconds: int = DEFAULT_POLL_SECONDS,
    grace_seconds: int = DEFAULT_STOP_GRACE_SECONDS,
    iterations: int | None = None,
) -> int:
    """Poll the spool and execute admitted runs. `iterations` bounds the loop for tests."""
    completed = 0
    passes = 0
    # One instance for the whole loop: it remembers which live runs it has already re-attached, so
    # sweeping every pass adopts each once rather than starting a thread per poll.
    recovery = OrphanRecovery(
        runs_root,
        project_root,
        grace_seconds=grace_seconds,
        poll_seconds=poll_seconds,
        scan_cli=scan_cli,
    )
    while iterations is None or passes < iterations:
        passes += 1
        # Runs this service claimed but never finished are settled first, so a crash mid-run
        # cannot leave the provider's single run slot occupied forever.
        recovery.sweep()
        pending = _pending_run_ids(runs_root)
        if pending:
            _take_latest_checks(project_root)
        for run_id in pending:
            directory = spool.run_dir(runs_root, run_id)
            lease = driver_authority_mod.acquire(project_root, run_id)
            if lease is None:
                continue
            if not _claim(directory):
                lease.close()
                continue
            try:
                execute_run(
                    runs_root=runs_root,
                    project_root=project_root,
                    run_id=run_id,
                    scan_cli=scan_cli,
                    driver_lease=lease,
                    grace_seconds=grace_seconds,
                    poll_seconds=poll_seconds,
                )
                completed += 1
            except spool.HostRunSpoolError:
                # Refusal predates the engine run, so only the spool can carry its terminal status.
                logger.exception("Refusing malformed launch request for run %s", run_id)
                spool.write_exit_status(runs_root, run_id, 78)
            except Exception:
                logger.exception("Run %s failed to start", run_id)
                scan_run_dir = _scan_run_dir(project_root, run_id)
                if _run_has_footprint(scan_run_dir):
                    with contextlib.suppress(Exception):
                        recovery_lease = driver_authority_mod.acquire(project_root, run_id)
                        if recovery_lease is not None:
                            try:
                                with runner_engine_mod.held_driver_authority(run_id, recovery_lease):
                                    runner_engine_mod.engine_json(
                                        project_root, [EngineSubcommand.WORKFLOW_FINALIZE, run_id, "--json"])
                            finally:
                                recovery_lease.close()
                    _bridge_result_into_spool(scan_run_dir, directory)
                _end_run(runs_root, project_root, run_id, 1)
        if iterations is None:
            time.sleep(poll_seconds)
    return completed


def runs_in_flight(runs_root: str, project_root: str) -> list[str]:
    """Return unfinished claims with either a live session or the sole driver lease."""
    return [
        entry
        for entry, directory in _claimed_unfinished_runs(runs_root)
        # Mechanical phases have no session, so the driver lease also proves the run is live.
        if _live_sessions_for_run(project_root, entry) or _driver_is_active(project_root, entry)
    ]


def main(argv: list[str] | None = None) -> int:
    services = runner_cli_mod.RunnerCliServices(
        runs_in_flight=runs_in_flight,
        resolve_settings=settings_mod.resolve_settings,
        configure_observability=observability.configure,
        resolve_scan_cli=resolve_scan_cli,
        drive_attended=drive_attended,
        serve=serve,
        scan_cli_unavailable=ScanCliUnavailable,
        drive_refusals=(
            OSError,
            RuntimeError,
            ValueError,
            launch_authority_mod.LaunchAuthorityDrift,
        ),
    )
    return runner_cli_mod.main(
        argv,
        services=services,
        description=__doc__,
        default_poll_seconds=DEFAULT_POLL_SECONDS,
        default_stop_grace_seconds=DEFAULT_STOP_GRACE_SECONDS,
    )


if __name__ == "__main__":
    raise SystemExit(main())
