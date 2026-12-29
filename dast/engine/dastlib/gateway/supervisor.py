"""Supervise gateway-triggered scan runs.

The run's process: which target may run, the thread that reads a live session's stream, what a run
that outlived a gateway restart is rebuilt from, and how a stop is asked for. How any of it is
WORDED for the operator is `dastlib.gateway.stream_log`, which this module calls and never restates.
"""

from __future__ import annotations

import fcntl
import functools
import json
import os
import re
import threading
import time

from dastlib import (
    host_run_spool as spool,
    kernel as kernel_mod,
    observability,
    run_folder,
)
from dastlib.gateway import (
    stream_log as stream_log_mod,
    supervisor_recovery as recovery_mod,
    supervisor_settlement as settlement_mod,
    supervisor_stream as stream_mod,
)
from dastlib.integration_contract import IN_FLIGHT_STATES, DastRunState

# One lock per target: two runs of the same target race on its stand state and pinned checkout.
# Targets sharing a source mirror are held apart by `reserve_v2_run`, not by this file.
LOCK_FILENAME_TEMPLATE = ".integration-run-{target}.lock"
# Same allowed charset as `_IDENTITY_RE` (dastlib.integration_contract) — a target name is
# already restricted to that set before it ever reaches here, but matching it exactly (rather
# than a narrower one) means sanitization can never map two distinct valid target ids onto the
# same lock filename by dropping a character neither regex actually forbids.
_UNSAFE_LOCK_CHARS = re.compile(r"[^A-Za-z0-9_.:-]")

# Last-resort escalation: if the headless session has not exited this long
# after a cooperative stop was requested (e.g. stuck mid-step, never reaching a wave boundary),
# SIGTERM the process group. Generous on purpose — a real check can legitimately run a while
# between wave boundaries. Overridable (DAST_STOP_GRACE_SECONDS) for an org whose checks run
# unusually long/short — these are operational tuning knobs, not security controls, so unlike
# the scan launch allowlist (dastlib/scan_launch.py) they're safe to expose via env.
STOP_GRACE_SECONDS_DEFAULT = 1800
STOP_POLL_INTERVAL_SECONDS_DEFAULT = 5


class RunLockHeld(Exception):
    """Raised when a run is already in flight; the gateway maps this to HTTP 409."""


class _RunHandle:
    def __init__(
        self,
        run_id,
        integrator_public_id,
        lock_fd,
        proc,
        initial_log_lines=(),
        *,
        target=None,
        status: DastRunState = DastRunState.RUNNING,
        event_callback=None,
        terminal_callback=None,
        source_mirrors=frozenset(),
    ):
        self.run_id = run_id
        self.integrator_public_id = integrator_public_id
        self.lock_fd = lock_fd
        self.proc = proc
        self.log_lines = list(initial_log_lines)
        self.target = target
        #: Working trees this run claims; shared between targets, so they gate the reservation.
        self.source_mirrors = frozenset(source_mirrors)
        self.status: DastRunState = status
        self.stop_requested = False
        self.event_callback = event_callback
        self.terminal_callback = terminal_callback
        self.lock = threading.Lock()


_ACTIVE = {}  # run_id -> _RunHandle
_ACTIVE_LOCK = threading.Lock()


def _lock_path(hist_dir, target):
    safe_target = _UNSAFE_LOCK_CHARS.sub("_", target)
    return os.path.join(hist_dir, LOCK_FILENAME_TEMPLATE.format(target=safe_target))


def _acquire_lock(hist_dir, target):
    fd = os.open(_lock_path(hist_dir, target), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise RunLockHeld from None
    return fd


def _release_lock(fd):
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def active_run_count():
    """How many runs are still in flight. A settled handle stays in `_ACTIVE` so `/results` keeps
    resolving it, and is not counted."""
    with _ACTIVE_LOCK:
        return sum(1 for handle in _ACTIVE.values() if handle.status in IN_FLIGHT_STATES)


def has_active_run():
    """True iff some run is still in flight."""
    return active_run_count() > 0


def _run_log_path(runs_dir, run_id):
    """The session's stdout — the spool's own filename, not a second one.

    The reader thread tails this file to turn the scan's stream-json into run log events. Naming it
    `gateway-stdout.log` here while the runner wrote the session to `session.log` meant the reader
    tailed a file nobody ever wrote: the run's log carried only the gateway's own lifecycle events,
    and an integrator polling `/logs` saw a run start and a run end with nothing in between.
    """
    return spool.log_path(runs_dir, run_id)


class _HostRunRef:
    """
    Stand-in for a `subprocess.Popen` handle for a session this process did not start.

    Every integration run is executed by the host runner now, and after a gateway restart even a
    reconciled run was started by a process that no longer exists. Liveness cannot come from a
    process probe across the container boundary. The runner records the terminal exit code in the
    run directory instead, so its
    presence — not a signal probe — is what says the session ended.

    Exposes just enough of Popen's shape (`.poll()`, `.wait()`) for `_reader_thread` and
    `_final_status` to keep working unchanged.
    """

    def __init__(self, runs_root, run_id):
        self._runs_root = runs_root
        self._run_id = run_id
        self.returncode = None

    def poll(self):
        status = spool.read_exit_status(self._runs_root, self._run_id)
        if status is None:
            return None
        self.returncode = status
        return status

    def wait(self):
        while self.poll() is None:
            time.sleep(_stop_poll_interval_seconds())
        return self.returncode


def write_stop_sentinel(runs_dir, run_id):
    """Write the cooperative-stop sentinel observed by the host session."""
    path = run_folder.stop_sentinel_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").close()


def _stop_grace_seconds():
    return int(os.environ.get("DAST_STOP_GRACE_SECONDS", STOP_GRACE_SECONDS_DEFAULT))


def _stop_poll_interval_seconds():
    return int(os.environ.get("DAST_STOP_POLL_INTERVAL_SECONDS", STOP_POLL_INTERVAL_SECONDS_DEFAULT))


def _reader_thread(handle, *, runs_dir, history_db, now, reports_dir=""):
    observability.bind_run(handle.run_id)
    logger = observability.get_logger()
    log_path = _run_log_path(runs_dir, handle.run_id)
    logger.info("run.supervision.started", target=handle.target or "")
    if not reports_dir or not os.path.isdir(reports_dir):
        # Not fatal — the run's own lines still publish — but the finding announcements silently fall back
        # to a bare phrase and `dast_run_findings` reports zeros, which reads like a run that found nothing.
        logger.warning("run.reports_tree.unreadable", reports_dir=reports_dir or "")
    try:
        call_counter = stream_mod.pump_live_stream(handle, runs_dir=runs_dir, log_path=log_path, logger=logger)
        settlement_mod.settle(
            handle,
            runs_dir=runs_dir,
            history_db=history_db,
            now=now,
            call_counter=call_counter,
            logger=logger,
        )
    finally:
        with handle.lock:
            if handle.status in IN_FLIGHT_STATES:
                handle.status = DastRunState.FAILED
        with _ACTIVE_LOCK:
            if handle.lock_fd is not None:
                _release_lock(handle.lock_fd)
                handle.lock_fd = None
            # Keep the handle in _ACTIVE in its terminal state so `/results` and `/logs` still
            # resolve it after completion — only `has_active_run()`'s status filter excludes it
            # from the concurrency check, letting the NEXT run start.


def reserve_v2_run(run_id, *, integrator_public_id, target, history_dir, source_mirrors=()):
    """
    Reserve this target's capacity before asynchronous stand selection begins.

    Refused while another run holds this target OR any of `source_mirrors`, the working trees this run
    claims: Phase 1 moves a mirror to its own ref, so two runs sharing one cannot overlap.
    """
    claimed = frozenset(str(mirror) for mirror in source_mirrors or ())
    with _ACTIVE_LOCK:
        for handle in _ACTIVE.values():
            if handle.status not in IN_FLIGHT_STATES:
                continue
            if handle.target == target or (claimed & handle.source_mirrors):
                raise RunLockHeld
        lock_fd = _acquire_lock(history_dir, target)
        handle = _RunHandle(
            run_id,
            integrator_public_id,
            lock_fd,
            proc=None,
            target=target,
            status=DastRunState.ACCEPTED,
            source_mirrors=claimed,
        )
        _ACTIVE[run_id] = handle
        return handle


def start_reserved_v2_run(
    run_id,
    *,
    target,
    trigger,
    trigger_resolution,
    parameters,
    retest=None,
    selection,
    integrator_name,
    autonomous_policy,
    autonomous_policy_assumed=(),
    created_at,
    runs_dir,
    history_db,
    now,
    event_callback,
    terminal_callback,
    reports_dir="",
):
    """Publish one already-admitted run using the persisted selected stand."""
    handle = get_handle(run_id)
    if handle is None or handle.lock_fd is None or handle.proc is not None:
        raise RunLockHeld
    # The gateway is credential-less by design (read-only container, no ~/.aws — see the deployment
    # README), so it cannot evaluate the operator's AWS SSO session at all. The AWS gate lives on the
    # host side, where the creds are: the scan session (scenario-autonomous) runs each published AWS
    # gate against the profile that gate names, and the aws-sso-keepalive@ timer maintains the session.
    # "deferred" is what tells
    # the scan session to gate it.
    aws_session_state = "deferred"

    run_folder.create_run_directory(run_folder.run_dir(runs_dir, run_id))
    context = {
        "contract_version": "2.0",
        "run_id": run_id,
        "target": target,
        "selected_stand": selection,
        "trigger": trigger,
        "trigger_resolution": trigger_resolution,
        "parameters": parameters,
        **({"retest": retest} if retest else {}),
        "integrator_name": integrator_name,
        "autonomous_policy": autonomous_policy,
        # Which of those answers the integrator never registered, so the run's authority stays readable.
        "autonomous_policy_assumed": list(autonomous_policy_assumed),
        "aws_session_state": aws_session_state,
        "created_at": created_at,
    }
    kernel_mod.atomic_write(
        run_folder.integration_context_file(runs_dir, run_id),
        json.dumps(context, indent=2, sort_keys=True),
    )
    # Publish the run for the host runner instead of executing it here. This process is the
    # network-facing one and runs without the credentials, tooling or capabilities a scan needs;
    # `host_run_spool` carries a run identity and a target name only, never a command line.
    open(_run_log_path(runs_dir, run_id), "a", encoding="utf-8").close()
    spool.write_launch_request(runs_dir, run_id, target=target, created_at=created_at)
    with handle.lock:
        handle.proc = _HostRunRef(runs_dir, run_id)
        handle.status = DastRunState.RUNNING
        handle.event_callback = event_callback
        handle.terminal_callback = terminal_callback
    # No stop watchdog here: escalating a cooperative stop to SIGTERM belongs to the process that
    # actually owns the session. The gateway still writes the sentinel; the runner acts on it.
    threading.Thread(
        target=_reader_thread,
        args=(handle,),
        kwargs={
            "runs_dir": runs_dir,
            "history_db": history_db,
            "now": now,
            "reports_dir": reports_dir,
        },
        daemon=True,
    ).start()
    return handle


def fail_reserved_v2_run(run_id, *, status=DastRunState.FAILED):
    handle = get_handle(run_id)
    if handle is None:
        return
    with handle.lock:
        handle.status = status
    with _ACTIVE_LOCK:
        if handle.lock_fd is not None:
            _release_lock(handle.lock_fd)
            handle.lock_fd = None


def _reconcile_orphan(
    run_id,
    integrator_public_id,
    target,
    *,
    runs_dir,
    history_dir,
    history_db,
    now,
    reports_dir="",
    status=DastRunState.RUNNING,
    terminal_callback=None,
):
    """Rebuild one `_ACTIVE` entry for a published run still in flight in `integration_runs` when
    this worker started — i.e. a previous worker published it and this process died before it
    finished. `terminal_callback` settles it as the one its start installed would have. If the runner
    has not recorded an exit status yet, `_reader_thread` resumes tailing
    the log file from the start (the SAME file it would read for a freshly-started run) — nothing
    is pre-read here, so there's exactly one reader of that file, never a duplicate-seed race. If
    the run already ended, there's no reader thread to do that read, so this replays the log
    directly and settles the final status right away.

    Liveness comes from the runner's exit file, which stays meaningful across a restart and across
    the container boundary. Per-session process identity remains in the engine's session registry.
    """
    handle = _RunHandle(
        run_id,
        integrator_public_id,
        lock_fd=None,
        proc=_HostRunRef(runs_dir, run_id),
        target=target,
        status=status,
        terminal_callback=terminal_callback,
    )
    handle.stop_requested = os.path.exists(run_folder.stop_sentinel_file(runs_dir, run_id))

    if handle.proc.poll() is None:
        try:
            handle.lock_fd = _acquire_lock(history_dir, target)
        except RunLockHeld:
            pass  # extremely unlikely (would mean two live handles for the same run); leave unset
        _ACTIVE[run_id] = handle
        threading.Thread(
            target=_reader_thread,
            args=(handle,),
            kwargs={
                "runs_dir": runs_dir,
                "history_db": history_db,
                "now": now,
                "reports_dir": reports_dir,
            },
            daemon=True,
        ).start()
        return

    log_path = _run_log_path(runs_dir, run_id)
    if os.path.exists(log_path):
        call_counter = stream_log_mod.StreamCounters()
        with open(log_path, encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                # No token reader on the replay path. A deferred phrase is resolved against the
                # artifact as it stands NOW, and `last_closed_phase` holds only the run's final
                # transition — so replaying a finished run would attach that one step's figure to
                # whichever `state-set` came first and report no other step at all. Coverage and the
                # stored findings are replayed because a run writes each once and their final value is
                # the right one; the findings arrive on the first `set-finding` the replay reaches.
                # The job reader IS replayed, unlike the token reader above: the registry rows are on
                # disk and final by the time a replay reads them, so each session's closing line names
                # the job it served here as it does live.
                handle.log_lines.extend(
                    stream_log_mod.map_stream_line(
                        raw_line,
                        call_counter,
                        functools.partial(stream_log_mod.recorded_coverage, runs_dir, run_id),
                        None,
                        functools.partial(stream_log_mod.session_job, runs_dir, run_id),
                    )
                )
    handle.status = settlement_mod.settled_state(handle, runs_dir=runs_dir, logger=observability.get_logger())
    _ACTIVE[run_id] = handle
    settlement_mod.persist(handle, history_db=history_db, now=now)


def reconcile_on_startup(
    *, runs_dir, history_dir, history_db, now, reports_dir="", terminal_callback_for=None, fail_unreconcilable=None,
):
    """Call once at gateway startup to rebuild `_ACTIVE` from every run `integration_runs` still
    holds in flight. A run the host runner was handed is reconciled, settled by
    `terminal_callback_for(run_id)` when given. One it was never handed cannot finish, and one whose
    stored row cannot be reconciled cannot be carried on; each is passed to
    `fail_unreconcilable(run_id, reason)` rather than left holding capacity, and the next row is
    reconciled regardless. A no-op when no run is in flight."""
    logger = observability.get_logger()
    with _ACTIVE_LOCK:
        for run_id, integrator_public_id, target, status in recovery_mod.in_flight_rows(history_db):
            if run_id in _ACTIVE:
                continue
            if not os.path.exists(spool.launch_request_path(runs_dir, run_id)):
                reason = "the gateway restarted before this run reached the host runner"
            else:
                try:
                    _reconcile_orphan(
                        run_id,
                        integrator_public_id,
                        target,
                        runs_dir=runs_dir,
                        history_dir=history_dir,
                        history_db=history_db,
                        now=now,
                        reports_dir=reports_dir,
                        status=DastRunState(status),
                        terminal_callback=terminal_callback_for(run_id) if terminal_callback_for else None,
                    )
                    continue
                except Exception as error:  # noqa: BLE001 - one unreadable row must not stop the gateway
                    reason = f"the gateway could not reconcile this run after a restart: {type(error).__name__}"
                    logger.error("run.reconcile.failed", run_id=run_id, error=f"{type(error).__name__}: {error}")
            if fail_unreconcilable is not None:
                fail_unreconcilable(run_id, reason)


def _reset_for_tests():
    """Test-only. `_ACTIVE` is a real process-lifetime singleton in production (one gateway
    process, one registry — see the module docstring); `dastlib.gateway.supervisor` is imported
    once per pytest session regardless of how many times `dast_engine.py` itself is re-loaded,
    so tests must clear it explicitly to avoid leaking a hung/finished run into the next test."""
    with _ACTIVE_LOCK:
        for handle in _ACTIVE.values():
            if handle.lock_fd is not None:
                try:
                    _release_lock(handle.lock_fd)
                except OSError:
                    pass
                handle.lock_fd = None
        _ACTIVE.clear()


def get_handle(run_id):
    with _ACTIVE_LOCK:
        return _ACTIVE.get(run_id)


def get_status(run_id):
    handle = get_handle(run_id)
    if not handle:
        return None
    with handle.lock:
        return handle.status


def get_logs(run_id, since=0):
    handle = get_handle(run_id)
    if not handle:
        return None
    with handle.lock:
        return list(handle.log_lines[since:]), len(handle.log_lines)


def request_stop(run_id, *, runs_dir):
    """Request cooperative stop through memory and the host sentinel."""
    handle = get_handle(run_id)
    if not handle:
        return False
    with handle.lock:
        handle.stop_requested = True
    write_stop_sentinel(runs_dir, run_id)
    return True


def cmd_request_stop(args, *, runs_dir):
    """`dast request-stop <run_id>` — operator-facing cooperative stop. Runs in a fresh process
    with no access to the gateway's in-memory run registry, so it only writes the sentinel file.
    The host runner polls that same file regardless of who wrote it, so the grace-period SIGTERM
    escalation still applies. Idempotent — safe to call more than once."""
    run_dir = run_folder.run_dir(runs_dir, args.run_id)
    if not os.path.isdir(run_dir):
        print(f"unknown run {args.run_id!r} — no run directory at {run_dir}")
        raise SystemExit(2)
    write_stop_sentinel(runs_dir, args.run_id)
    print(f"stop requested for {args.run_id} (the running session checks this at its next wave boundary)")
