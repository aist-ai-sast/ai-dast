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
from dataclasses import dataclass
from pathlib import Path

# Resolve the engine from this deployed script's repository-relative location.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dast" / "engine"))

from dastlib import (  # noqa: E402  (import follows sys.path setup)
    host_run_spool as spool,
    kernel as kernel_mod,
    layout as layout_mod,
    observability,
    run_folder,
    secret_scrub as secret_scrub_mod,
    settings as settings_mod,
)
from dastlib.domain import workflow_models as workflow_models_mod  # noqa: E402
from dastlib.domain.agent_execution_models import AgentOutcome  # noqa: E402
from dastlib.reporting.command_display import EngineSubcommand  # noqa: E402
from dastlib.run import (  # noqa: E402
    driver_authority as driver_authority_mod,
    gateway_spool as gateway_spool_mod,
    host_toolchain as host_toolchain_mod,
    plan_state as plan_state_mod,
    repair as repair_mod,
    result_correction as result_correction_mod,
    runner_cli as runner_cli_mod,
    runner_host as runner_host_mod,
    session_registry as session_registry_mod,
    session_sandbox as session_sandbox_mod,
    snapshot_runtime as snapshot_runtime_mod,
)
from dastlib.run.runner_dispatch import (  # noqa: E402
    WorkflowRunRequest,
    WorkflowRunServices,
    drive_workflow_run,
)
from dastlib.run.runner_models import (  # noqa: E402
    PreparedJobDecision,
    RecoveredJobClaim,
    RepairFinalizationDecision,
    SessionOutcome,
)
from dastlib.run.runner_one_shot import (  # noqa: E402
    OneShotRequest,
    OneShotServices,
    launch_one_shot_job,
    recovered_response,
)
from dastlib.run.runner_recovery import (  # noqa: E402
    OrphanRecovery as _OrphanRecovery,
    OrphanRecoveryServices,
)
from dastlib.run.runner_session import (  # noqa: E402
    JobSessionRequest,
    JobSessionServices,
    run_job_session,
)
from dastlib.scan_launch import (  # noqa: E402
    AGENT_EXECUTION_PROMPT,
    ScanCliUnavailable,
    build_continuation_input,
    build_job_input,
    build_job_launch_command,
    job_session_id,
    resolve_scan_cli,
    resume_job_launch_command,
)
from dastlib.session_pool import SessionPool  # noqa: E402
from dastlib.workflow import (
    agent_result as agent_result_mod,  # noqa: E402
    launch_authority as launch_authority_mod,  # noqa: E402
    store as workflow_store_mod,  # noqa: E402
)

STOP_SENTINEL_FILENAME = ".stop-requested"
#: The only slash command a run invokes. Run preparation is mechanical and belongs to
#: `dast workflow-bootstrap`; a model session exists only for a job that needs judgement.
DEFAULT_POLL_SECONDS = 5
DEFAULT_STOP_GRACE_SECONDS = 1800
logger = logging.getLogger("dast-runner")

_HOST_ENGINE_OPERATIONS = frozenset(
    (
        EngineSubcommand.WORKFLOW_NEXT,
        EngineSubcommand.WORKFLOW_OPERATION,
        EngineSubcommand.WORKFLOW_FINALIZE,
        EngineSubcommand.WORKFLOW_TERMINAL_ISSUE,
        EngineSubcommand.WORKFLOW_REPAIR_COMMIT,
        EngineSubcommand.WORKFLOW_REPAIR_DIAGNOSE,
    )
)
_DRIVER_AUTHORITIES: dict[str, object] = {}
_DRIVER_AUTHORITIES_LOCK = threading.Lock()


@contextlib.contextmanager
def _held_driver_authority(run_id: str, lease):
    """Make one already-held kernel lease available only to this runner's engine subprocesses."""
    with _DRIVER_AUTHORITIES_LOCK:
        if run_id in _DRIVER_AUTHORITIES:
            raise RuntimeError(f"run {run_id!r} already registered driver authority")
        _DRIVER_AUTHORITIES[run_id] = lease
    try:
        yield
    finally:
        with _DRIVER_AUTHORITIES_LOCK:
            if _DRIVER_AUTHORITIES.get(run_id) is lease:
                del _DRIVER_AUTHORITIES[run_id]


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


def _process_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by another user on this host
    return True


def _process_is_the_session_for(pid: int, session_id: str) -> bool:
    """Verify a pid before any watchdog may signal its process group.

    Identity is an exact argv element derived from the durable job attempt. A resumed session must also
    carry the runner's system prompt. Unreadable process metadata fails closed as "not this session".
    """
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            argv = handle.read().split(b"\0")
    except OSError:
        return False
    # The flag AND its value, adjacent. The value alone is a bare UUID, and the same CLI takes one as the
    # argument of `--resume` — which is what an operator inspecting a stuck run types, and whose process
    # group this answer would then arm a signal at.
    expected = session_id.encode()
    if any(argv[index] == b"--session-id" and value == expected for index, value in enumerate(argv[1:])):
        return True
    resumed = any(argv[index] == b"--resume" and value == expected for index, value in enumerate(argv[1:]))
    return resumed and AGENT_EXECUTION_PROMPT.encode() in argv


class _AdoptedSession:
    """Expose identity-checked liveness for a session this supervisor did not fork.

    `poll()` returns only running/gone because an adopted process has no waitable child exit status.
    """

    def __init__(self, pid: int, session_id: str) -> None:
        self.pid = pid
        self._session_id = session_id

    def poll(self) -> int | None:
        if not _process_is_alive(self.pid):
            return 0
        return None if _process_is_the_session_for(self.pid, self._session_id) else 0


@dataclass(frozen=True)
class _LiveSession:
    pid: int
    session_id: str = ""
    job_id: str = ""
    attempt: int = 0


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


def _live_sessions_for_run(project_root: str, run_id: str, *, runs_dir: str = ""):
    """Every process the canonical per-run session registry proves is live."""
    scan_run_dir = run_folder.run_dir(runs_dir, run_id) if runs_dir else _scan_run_dir(project_root, run_id)
    rows = session_registry_mod.records(os.path.dirname(scan_run_dir), run_id)
    found = []
    seen = set()
    for row in rows:
        pid = int(row.process_id or 0)
        job_id = str(row.job_id or "")
        attempt = int(row.attempt or 0)
        # Session identity follows the opening attempt; legacy rows fall back to the serving attempt.
        session_attempt = int(row.session_attempt or 0) or attempt
        expected_session_id = job_session_id(run_id, job_id, session_attempt) if job_id else ""
        if pid < 1 or pid in seen:
            continue
        if str(row.session_id or "") != expected_session_id:
            continue
        if _process_is_alive(pid) and _process_is_the_session_for(pid, expected_session_id):
            found.append(
                _LiveSession(
                    pid=pid,
                    session_id=expected_session_id,
                    job_id=job_id,
                    attempt=attempt,
                )
            )
            seen.add(pid)
    return tuple(found)


def _supervise_adopted_sessions(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    sessions: tuple[_LiveSession, ...],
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
    for claim in _running_agent_claims(project_root, scan_run_dir, run_id):
        if (claim.job_id, claim.attempt) not in stopped:
            continue
        _fail_recovered_job(
            project_root,
            scan_run_dir,
            claim,
            "one-shot result channel was lost with its workflow driver",
        )


def _stop_sessions(sessions, *, grace_seconds: int, poll_seconds: int) -> None:
    """Stop every named session, then report the ones that would not exit.

    Each session is independent, so one that survives SIGKILL must not leave the others running;
    the sweep still fails afterwards, because an unconfirmed exit may not be reported as stopped.
    """
    survivors = []
    for live in sessions:
        session = _AdoptedSession(live.pid, live.session_id)
        try:
            runner_host_mod.stop_owned_process(session, grace_seconds=grace_seconds, poll_seconds=poll_seconds)
        except RuntimeError as error:
            logger.error("session %s could not be stopped: %s", live.session_id, error)
            survivors.append(live.session_id)
    if survivors:
        raise RuntimeError("sessions did not exit; their claims must remain held: " + ", ".join(survivors))


def _fail_claims_no_worker_holds(project_root, scan_run_dir, run_id, *, detail):
    """Fail every still-running agent claim of this run, so the dispatcher may retry the attempt.

    For a caller that has just stopped every worker it can see and knows no other kind holds one. An
    attended run's work is performed in the operator's own conversation and registers no process, so
    this must never be reached for one.
    """
    for claim in _running_agent_claims(project_root, scan_run_dir, run_id):
        _fail_recovered_job(project_root, scan_run_dir, claim, detail)


def _queue_needs_driver(project_root, run_id):
    directory = _scan_run_dir(project_root, run_id)
    if not os.path.isdir(directory):
        return False
    ledger = workflow_store_mod.WorkflowStore(os.path.dirname(directory)).ledger(run_id)
    return any(not hold.released_at for hold in ledger.holds) or any(
        job.status == workflow_models_mod.JobStatus.PUBLICATION_PENDING for job in ledger.jobs
    )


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
            running_agent_claims=lambda *args, **kwargs: _running_agent_claims(*args, **kwargs),
            scan_run_dir=lambda project, run_id: _scan_run_dir(project, run_id),
            held_driver_authority=lambda run_id, lease: _held_driver_authority(run_id, lease),
            engine_json=lambda *args, **kwargs: _engine_json(*args, **kwargs),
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
WORKFLOW_LIVE_FILES = gateway_spool_mod.WORKFLOW_LIVE_FILES
SESSION_STREAM_DIRNAME = runner_host_mod.SESSION_STREAM_DIRNAME
_scan_run_dir = gateway_spool_mod.scan_run_dir
_already_in_place = gateway_spool_mod._already_in_place
_bridge_context_into_scan_tree = gateway_spool_mod.bridge_context_into_scan_tree
_bridge_result_into_spool = gateway_spool_mod.bridge_result_into_spool
_mirror_workflow_live_file = gateway_spool_mod._mirror_workflow_live_file
_mirror_workflow_live_state = gateway_spool_mod.mirror_workflow_live_state
_report_refused_tools = gateway_spool_mod.report_refused_tools


_terminal_outcome_status = runner_host_mod.terminal_outcome_status
_session_scratch_root = runner_host_mod.session_scratch_root
_session_log_path = runner_host_mod.session_log_path
_open_session_log = runner_host_mod.open_session_log
_watch_for_stop = runner_host_mod.watch_for_stop


def _engine_command(project_root: str, arguments: list[str]) -> list[str]:
    """The engine invocation, built here so no caller assembles an interpreter path of its own."""
    return [sys.executable, os.path.join(project_root, "dast", "engine", "dast_engine.py"), *arguments]


def _engine_json(project_root: str, arguments: list[str], *, run=subprocess.run, timeout=None):
    """Run one engine query and return `(exit status, parsed JSON or None)`.

    The status is answered on rather than the output: the engine's refusal codes are the contract (3 is a
    query refusal, 4 a blocker), and a caller that read only stdout would treat a refusal as an empty
    answer.

    `timeout` is for a caller that holds something the run needs afterwards; the queries that only read
    leave it unset and wait as long as the engine takes.
    """
    protocol_arguments = list(arguments)
    pass_fds = ()
    if protocol_arguments and protocol_arguments[0] in _HOST_ENGINE_OPERATIONS:
        run_id = str(protocol_arguments[1] if len(protocol_arguments) > 1 else "")
        with _DRIVER_AUTHORITIES_LOCK:
            authority = _DRIVER_AUTHORITIES.get(run_id)
        if authority is not None:
            descriptor = authority.fileno()
            protocol_arguments.extend(["--authority-fd", str(descriptor)])
            pass_fds = (descriptor,)
    kwargs = {
        "capture_output": True,
        "text": True,
        "check": False,
        "timeout": timeout,
    }
    if pass_fds:
        kwargs["pass_fds"] = pass_fds
    result = run(_engine_command(project_root, protocol_arguments), **kwargs)
    if result.stderr:
        logger.info("engine %s: %s", arguments[0], result.stderr.strip())
    return result.returncode, _protocol_json_object(result.stdout)


def _protocol_json_object(text):
    """The one JSON object allowed on an engine protocol command's stdout, or ``None``.

    Mechanical progress belongs to the durable workflow journal and reaches AIST from there. Accepting a
    trailing object after arbitrary prose would hide a regression that leaked operator logs back into the
    machine protocol; the gateway therefore rejects the entire response unless stdout is exactly one JSON
    object (surrounding whitespace is harmless).
    """
    candidate = (text or "").strip()
    if not candidate:
        return None
    try:
        parsed = json.loads(candidate)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _arm_activity(
    project_root: str, run_id: str, session_identity: str, *, disarm: bool = False, run=subprocess.run
) -> bool:
    """Arm (or disarm) one session's command log against this run, through the engine that owns the pointer.

    Returns whether it worked. A session that starts UNARMED writes nothing to `activity.jsonl`, so every
    verdict it records is downgraded to UNVERIFIED at the audit — after the run's whole spend. The caller
    refuses to start such a session; a failed disarm is only a stale pointer for a session id nothing
    reuses, so it is logged and left.
    """
    arguments = ["arm-activity", run_id, "--session", session_identity]
    status, _ = _engine_json(project_root, [*arguments, *(["--disarm"] if disarm else [])], run=run)
    if status != 0:
        logger.error(
            "run %s: could not %s the command log for session %s (exit %s)",
            run_id,
            "disarm" if disarm else "arm",
            session_identity,
            status,
        )
    return status == 0


def _stop_requested(spool_dir: str) -> bool:
    return os.path.exists(os.path.join(spool_dir, STOP_SENTINEL_FILENAME))


def _driver_is_active(project_root: str, run_id: str) -> bool:
    lease = driver_authority_mod.acquire(project_root, run_id)
    if lease is None:
        return True
    lease.close()
    return False


_process_argv = runner_host_mod.process_argv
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
    with _held_driver_authority(run_id, driver_lease):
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
        engine_json=_engine_json,
        record_terminal_issue=_record_terminal_issue,
        close_run_down=_close_run_down,
        session_pool=SessionPool,
        fail_recovered_job=_fail_recovered_job,
        install_requested_host_packages=_install_requested_host_packages,
        finalize_settled_repair=_finalize_settled_repair,
        run_job_session=_run_job_session,
        replay_agent_result=lambda project, scan_dir, run_id, job_id: agent_result_mod.replay_agent_result(
            layout=_job_layout(project, scan_dir), run_id=run_id, job_id=job_id,
        ),
    )
    return drive_workflow_run(dispatch_request, services)


def _close_run_down(
    *,
    runs_root,
    project_root,
    run_id,
    request,
    scan_cli,
    scan_run_dir,
    spool_dir,
    grace_seconds,
    poll_seconds,
    popen,
    run,
    stopped=False,
) -> None:
    """Thin adapter to the engine-owned terminal finalization service."""
    del runs_root, request, scan_cli, scan_run_dir, spool_dir
    del grace_seconds, poll_seconds, popen
    _hand_back_what_the_run_has(project_root, run_id, stopped=stopped, run=run)


def _hand_back_what_the_run_has(
    project_root: str,
    run_id: str,
    *,
    stopped=False,
    run=subprocess.run,
) -> None:
    """Invoke the one ledger-backed terminal hand-back service on every terminal path."""
    status, outcome = _engine_json(
        project_root,
        [EngineSubcommand.WORKFLOW_FINALIZE, run_id, *(["--stopped"] if stopped else []), "--json"],
        run=run,
    )
    if status != 0 or not isinstance(outcome, dict) or not outcome.get("complete"):
        # Reported and carried on: teardown after a failed hand-back is still what releases the host's
        # connection. The operator's own durable events name exactly which sub-operation failed.
        logger.error("run %s: its closing result hand-back is incomplete (exit %s)", run_id, status)


def _record_terminal_issue(
    project_root: str,
    run_id: str,
    *,
    classification: workflow_models_mod.OperatorClassification,
    impact: workflow_models_mod.OperatorImpact,
    action: str,
    error: str,
    phase: str = "",
    stage: str = "",
    job: str = "",
    session: str = "",
    run=subprocess.run,
) -> None:
    """Use the engine-owned operator-action accessor from the host runner."""
    status, _payload = _engine_json(
        project_root,
        [
            EngineSubcommand.WORKFLOW_TERMINAL_ISSUE,
            run_id,
            "--classification",
            classification,
            "--impact",
            impact,
            "--action",
            action,
            "--error",
            error,
            "--phase",
            phase,
            "--stage",
            stage,
            "--job",
            job,
            "--session",
            session,
        ],
        run=run,
    )
    if status != 0:
        logger.error("run %s: could not persist terminal operator issue (exit %s)", run_id, status)


def _run_job_session(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    decision,
    scan_cli: str,
    scan_run_dir: str,
    spool_dir: str,
    grace_seconds: int,
    poll_seconds: int,
    popen,
    run=subprocess.run,
    mirror_stop: bool = True,
    pending_installs=None,
) -> SessionOutcome:
    """Run one workflow job with the deployed host session operations."""
    request = JobSessionRequest(
        runs_root=runs_root,
        project_root=project_root,
        run_id=run_id,
        scan_cli=scan_cli,
        scan_run_dir=scan_run_dir,
        spool_dir=spool_dir,
        grace_seconds=grace_seconds,
        poll_seconds=poll_seconds,
        popen=popen,
        engine_run=run,
        mirror_stop=mirror_stop,
        pending_installs=pending_installs,
    )
    services = JobSessionServices(
        session_identity=job_session_id,
        register_session=session_registry_mod.register,
        build_launch_command=build_job_launch_command,
        build_job_input=build_job_input,
        build_continuation_input=build_continuation_input,
        resume_launch_command=resume_job_launch_command,
        prepare_repair_sandbox=repair_mod.prepare,
        build_session_sandbox=session_sandbox_mod.build,
        record_terminal_issue=_record_terminal_issue,
        fail_prepared_job=_fail_prepared_job,
        launch_one_shot_job=_launch_one_shot_job,
        apply_agent_result=agent_result_mod.apply_agent_result,
        job_layout=_job_layout,
        correct_in_session=_corrected_in_session,
        finalize_settled_repair=_finalize_settled_repair,
        repair_sandbox_errors=(
            OSError,
            ValueError,
            repair_mod.RepairSandboxUnavailable,
        ),
        session_sandbox_errors=(OSError, session_sandbox_mod.SandboxUnavailable),
        invalid_agent_result=agent_result_mod.AgentResultInvalid,
        result_apply_errors=(OSError, ValueError, workflow_store_mod.JobConflict),
    )
    return run_job_session(request, decision, services)


def _corrected_in_session(
    *,
    runs_root,
    project_root,
    run_id,
    command,
    refusal,
    session_identity,
    job_id,
    attempt,
    prepared,
    scan_run_dir,
    spool_dir,
    grace_seconds,
    poll_seconds,
    popen,
    engine_run,
    mirror_stop,
    connection=None,
):
    """Give the same session one correction turn for a refused structured result.

    Returns `(applied, refusal)` and keeps both turns' usage on the same durable attempt.
    """
    logger.info("run %s: asking %s to repair its refused result in the same session", run_id, job_id)

    def launch(resumed, instruction):
        return _launch_one_shot_job(
            runs_root=runs_root,
            project_root=project_root,
            run_id=run_id,
            command=resumed,
            instruction=instruction,
            session_identity=session_identity,
            job_id=job_id,
            attempt=attempt,
            phase=prepared.phase,
            scan_run_dir=scan_run_dir,
            spool_dir=spool_dir,
            grace_seconds=grace_seconds,
            poll_seconds=poll_seconds,
            popen=popen,
            engine_run=engine_run,
            mirror_stop=mirror_stop,
            watch_stop=prepared.watches_stop,
            connection=connection,
        )

    def accept(raw_result):
        return agent_result_mod.apply_agent_result(
            layout=_job_layout(project_root, scan_run_dir),
            decision=prepared.result_decision(),
            raw_result=raw_result,
        )

    corrected = result_correction_mod.correct_in_session(
        command=command, refusal=refusal, launch=launch, accept=accept,
        invalid_result=(OSError, ValueError, workflow_store_mod.JobConflict),
    )
    if not corrected.accepted:
        logger.error("run %s: corrected result for %s was refused too: %s", run_id, job_id, corrected.refusal)
    return corrected.accepted, corrected.refusal


def _job_layout(project_root, scan_run_dir):
    runs_dir = os.path.abspath(os.path.dirname(scan_run_dir))
    history_dir = os.path.dirname(runs_dir)
    return layout_mod.resolve_project_layout(
        {
            **os.environ,
            "DAST_PROJ": os.path.abspath(project_root),
            "DAST_HIST": history_dir,
            "DAST_REPORTS": os.path.join(history_dir, "reports"),
        },
        module_file=__file__,
    )


def _fail_claim(
    project_root,
    scan_run_dir,
    decision,
    detail,
    *,
    repeat_is_futile=False,
    execution_started=True,
    log_message,
):
    layout = _job_layout(project_root, scan_run_dir)
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    store = workflow_store_mod.WorkflowStore(
        layout.runs_dir,
        reports_dir=layout.reports_dir,
        project_root=layout.project_root,
        redactor=redactor,
    )
    if execution_started and workflow_models_mod.may_have_external_side_effects(
        decision.agent_contract,
        decision.work_order.env_rules,
        decision.work_order.required_outputs,
    ):
        detail = f"side_effect_outcome_unknown: {detail}"
    cause = workflow_models_mod.FailureCause(
        futile=repeat_is_futile,
        execution=workflow_models_mod.ExecutionFailure(started=execution_started),
    )
    try:
        if store.accepted_agent_result(decision.run_id, decision.job_id) is not None:
            # The publication owner retains the claim and retries mechanical publication; never
            # turn an accepted answer into a new paid investigation after a local write failure.
            return
        if store.acknowledge_stopped(decision.run_id, decision.job_id, decision.claim_token):
            return
        store.fail(
            decision.run_id,
            decision.job_id,
            decision.claim_token,
            workflow_models_mod.JobFailure(outcome=AgentOutcome.FAILED, detail=redactor(detail)),
            cause=cause,
        )
    except (
        workflow_store_mod.JobConflict,
        workflow_store_mod.JobInvalid,
        workflow_store_mod.JobNotFound,
        workflow_store_mod.WorkflowRunNotFound,
    ):
        logger.exception(log_message, decision.job_id)


def _fail_prepared_job(
    scan_run_dir,
    project_root,
    decision: PreparedJobDecision,
    detail,
    *,
    repeat_is_futile=False,
    execution_started=True,
):
    """Fail the still-held claim without asking a model or parsing prose.

    `repeat_is_futile` is judged by the caller against the rule `domain.workflow_models.RetryPolicy`
    states, and is not restated here. The result stored is the host's own sentence either way, which is
    what `execution_failure` marks.
    """
    _fail_claim(
        project_root,
        scan_run_dir,
        decision,
        detail,
        repeat_is_futile=repeat_is_futile,
        execution_started=execution_started,
        log_message="could not fail refused agent result for %s",
    )


def _fail_recovered_job(project_root, scan_run_dir, decision: RecoveredJobClaim, detail):
    """Replay a cleanly exited attempt's retained answer before considering new research."""
    try:
        response = recovered_response(
            os.path.dirname(scan_run_dir), decision.run_id,
            session_id=job_session_id(decision.run_id, decision.job_id,
                                     decision.work_order.session_attempt or decision.attempt),
            attempt=decision.attempt,
        )
        if response is not None and not decision.work_order.disposition:
            held = agent_result_mod.held_decision_for(
                decision.work_order, runs_dir=os.path.dirname(scan_run_dir),
                run_id=decision.run_id, claim_token=decision.claim_token,
            )
            agent_result_mod.apply_agent_result(
                layout=_job_layout(project_root, scan_run_dir), decision=held, raw_result=response,
            )
            return
    except (OSError, ValueError, workflow_store_mod.JobConflict, workflow_store_mod.JobInvalid) as error:
        logger.warning("run %s: retained answer for %s could not be replayed: %s",
                       decision.run_id, decision.job_id, error)
    _fail_claim(
        project_root,
        scan_run_dir,
        decision,
        detail,
        log_message="could not fail recovered one-shot job %s",
    )


def _running_agent_claims(project_root: str, scan_run_dir: str, run_id: str):
    """Return typed durable running claims; the registry is only process evidence."""
    try:
        layout = _job_layout(project_root, scan_run_dir)
        store = workflow_store_mod.WorkflowStore(
            layout.runs_dir,
            reports_dir=layout.reports_dir,
            project_root=layout.project_root,
        )
        ledger = store.ledger(run_id)
    except (
        OSError,
        ValueError,
        workflow_store_mod.WorkflowRunNotFound,
        workflow_store_mod.WorkflowRunInvalid,
    ) as error:
        logger.warning("run %s: cannot enumerate durable agent claims: %s", run_id, error)
        return ()
    claims = []
    for job in ledger.jobs:
        if (job.status != workflow_models_mod.JobStatus.RUNNING
                or job.executor != workflow_models_mod.JobExecutor.AGENT):
            continue
        try:
            claims.append(RecoveredJobClaim.from_job(run_id, job))
        except ValueError as error:
            logger.error("run %s: cannot recover job %s: %s", run_id, job.job_id, error)
    return tuple(claims)


def _launch_one_shot_job(
    *,
    runs_root,
    project_root,
    run_id,
    command,
    instruction,
    session_identity,
    job_id,
    attempt,
    phase,
    scan_run_dir,
    spool_dir,
    grace_seconds,
    poll_seconds,
    popen,
    engine_run,
    mirror_stop=True,
    watch_stop=True,
    connection=None,
):
    """Launch one job through the one-packet session protocol."""
    request = OneShotRequest(
        runs_root=runs_root,
        project_root=project_root,
        run_id=run_id,
        command=command,
        instruction=instruction,
        session_identity=session_identity,
        job_id=job_id,
        attempt=attempt,
        phase=phase,
        scan_run_dir=scan_run_dir,
        spool_dir=spool_dir,
        grace_seconds=grace_seconds,
        poll_seconds=poll_seconds,
        popen=popen,
        engine_run=engine_run,
        mirror_stop=mirror_stop,
        watch_stop=watch_stop,
        connection=connection,
    )
    services = OneShotServices(
        arm_activity=_arm_activity,
        job_layout=_job_layout,
        project_redactor=secret_scrub_mod.project_redactor,
        register_session=session_registry_mod.register,
        session_usage_from_response=(session_registry_mod.SessionUsage.from_platform_response),
        watch_for_stop=_watch_for_stop,
        thread=threading.Thread,
        open_session_log=_open_session_log,
        stream_appender=spool.stream_appender,
        stop_sentinel_filename=STOP_SENTINEL_FILENAME,
    )
    return launch_one_shot_job(request, services)


def _requested_host_packages(scan_run_dir: str, job_id: str) -> tuple[str, ...]:
    """The packages a job's own failure result asks for, read from the result file the session wrote.

    From the deterministic result path rather than the ledger row: `requeue` clears the row's `error_ref`, and
    on a run with several sessions in flight the row can be back to `pending` before this is read — which
    would skip the install and let the retry meet the same missing binary.
    """
    runs_dir, run_id = os.path.dirname(scan_run_dir), os.path.basename(scan_run_dir)
    result_path = run_folder.workflow_result_file(runs_dir, run_id, job_id)
    try:
        with open(result_path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return ()
    return host_toolchain_mod.requested_packages(payload)


def _install_requested_host_packages(
    project_root: str,
    run_id: str,
    scan_run_dir: str,
    pending,
    attempted,
    *,
    run=subprocess.run,
) -> None:
    """Install each requested package set once before affected jobs can be handed out again."""
    while pending:
        job_id = pending.pop(0)
        try:
            packages = _requested_host_packages(scan_run_dir, job_id)
        except ValueError as error:
            _record_terminal_issue(
                project_root,
                run_id,
                classification=workflow_models_mod.OperatorClassification.CONTRACT_DEFECT,
                impact=workflow_models_mod.OperatorImpact.AUDIT,
                action="Correct the job's host_packages request to a short list of distro package names",
                error=f"host package request from job {job_id} was refused: {error}",
                job=job_id,
                run=run,
            )
            continue
        if not packages:
            continue
        requested = frozenset(packages)
        if requested in attempted:
            logger.info("run %s: install of %s was already attempted for this run", run_id, ", ".join(packages))
            continue
        attempted.add(requested)
        command = host_toolchain_mod.normalized_apt_command(packages)
        logger.info("run %s: installing %s for job %s", run_id, ", ".join(packages), job_id)
        try:
            completed = run(
                command, capture_output=True, text=True, check=False, timeout=kernel_mod.HANG_BACKSTOP_SECONDS
            )
        except subprocess.TimeoutExpired:
            logger.error("run %s: install of %s did not finish", run_id, ", ".join(packages))
            continue
        except OSError as error:
            # A failed install of one package does not end the run: that invariant is the concurrency
            # spec's, and this call sits on the thread that drives every remaining phase.
            logger.error("run %s: install of %s could not run: %s", run_id, ", ".join(packages), error)
            continue
        if completed.returncode != 0:
            logger.error(
                "run %s: install of %s failed: %s", run_id, ", ".join(packages), (completed.stderr or "").strip()[:400]
            )


def _finalize_settled_repair(
    project_root: str,
    run_id: str,
    job_id: str,
    attempt: int,
    *,
    decision: PreparedJobDecision | RepairFinalizationDecision,
    run=subprocess.run,
) -> None:
    """Publish a successful repair or persist a failed repair's typed terminal diagnosis."""
    status, job = _engine_json(
        project_root, [EngineSubcommand.WORKFLOW_JOB, run_id, "--job", job_id, "--json"], run=run
    )
    if status != 0 or not isinstance(job, dict):
        return
    job_status = job.get("status")
    pending = workflow_models_mod.JobStatus.PUBLICATION_PENDING
    if job_status not in {pending, workflow_models_mod.JobStatus.FAILED}:
        return
    operation = (
        EngineSubcommand.WORKFLOW_REPAIR_COMMIT if job_status == pending else EngineSubcommand.WORKFLOW_REPAIR_DIAGNOSE
    )
    status, _outcome = _engine_json(
        project_root,
        [operation, run_id, "--job", job_id, "--attempt", str(attempt), "--json"],
        run=run,
    )
    if status == 0:
        return
    logger.error("run %s: engine refused finalization for repair %s", run_id, job_id)
    _record_terminal_issue(
        project_root,
        run_id,
        classification=workflow_models_mod.OperatorClassification.CONTRACT_DEFECT,
        impact=workflow_models_mod.OperatorImpact.AUDIT,
        action="Inspect the repair manifest and authoritative artifact; do not publish the candidate manually",
        error=f"{operation} exited {status}",
        phase=decision.phase,
        stage=decision.stage,
        job=job_id,
        run=run,
    )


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
        for run_id in _pending_run_ids(runs_root):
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
                                with _held_driver_authority(run_id, recovery_lease):
                                    _engine_json(project_root, [EngineSubcommand.WORKFLOW_FINALIZE, run_id, "--json"])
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
