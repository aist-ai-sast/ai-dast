"""The processes of a run's sessions: which of them live, whose they are, and how one is ended."""

from __future__ import annotations

import logging
import os
import shlex
import signal
import subprocess
import time
from typing import Protocol

from dastlib.run import session_registry, session_sandbox
from dastlib.run.activity_writer import ActivitySource
from dastlib.scan_launch import AGENT_EXECUTION_PROMPT, RESUME_FLAG, SESSION_FLAG, job_session_id

logger = logging.getLogger("dast-runner")

#: How long an ended host operation is given to leave by itself, and how often it is looked at.
OPERATION_GRACE_SECONDS = 2
OPERATION_POLL_SECONDS = 0.1


class SessionProcess(Protocol):
    """Process operations required by the cooperative-stop watcher."""

    pid: int

    def poll(self) -> int | None: ...


def watch_for_stop(
    *,
    process: SessionProcess,
    sentinel_path: str,
    grace_seconds: int,
    poll_seconds: int,
    mirror_path: str = "",
    requested=None,
    on_stopped=None,
    owed_grace=None,
) -> None:
    """One watcher for run stop, queue cancellation and post-terminal drain deadlines.

    `owed_grace(run_stop)` answers, at each poll, how long the session is owed for the reason it is being
    stopped; without it every stop is owed `grace_seconds`.
    """
    stop_seen_at = None
    while process.poll() is None:
        run_stop = os.path.exists(sentinel_path)
        if stop_seen_at is None and (run_stop or (requested and requested())):
            if mirror_path and run_stop:
                try:
                    with open(mirror_path, "w", encoding="utf-8") as handle:
                        handle.write("stop requested\n")
                except OSError:
                    logger.exception("Could not mirror the stop sentinel to %s", mirror_path)
            owed = grace_seconds if owed_grace is None else owed_grace(run_stop)
            logger.info("Stop requested; allowing %ss for a cooperative exit", owed)
            stop_seen_at = time.monotonic()
        if stop_seen_at is not None and (
            time.monotonic() - stop_seen_at >= (grace_seconds if owed_grace is None else owed_grace(run_stop))
        ):
            sent = stop_owned_process(process, grace_seconds=grace_seconds, poll_seconds=poll_seconds)
            if sent is not None and on_stopped is not None:
                on_stopped(sent)
            return
        time.sleep(max(poll_seconds, 0.01))


def stop_owned_process(process: SessionProcess, *, grace_seconds: float, poll_seconds: float) -> signal.Signals | None:
    """Stop a session through its launcher and return the signal sent, once the launcher has exited; raise if it stays.

    Callers supply a just-launched process or a registry/argv-verified adopted process. After SIGTERM the launcher's
    exit means its whole namespace is gone, detached descendants included. After SIGKILL the kernel ends the
    namespace just behind it.
    """
    sent = None
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if process.poll() is not None:
            return sent
        try:
            os.killpg(os.getpgid(process.pid), sig)
            sent = sig
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + max(float(grace_seconds), 1.0)
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(max(float(poll_seconds), 0.01))
    if process.poll() is None:
        raise RuntimeError(f"owned session {process.pid} did not exit; its claim must remain held")
    return sent


def process_argv(pid: int) -> tuple[str, ...]:
    """Read a process argv on Linux and macOS with whole-argument identity."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            return tuple(word.decode("utf-8", "replace") for word in handle.read().split(b"\0") if word)
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "command="],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        return tuple(shlex.split(result.stdout.strip())) if result.returncode == 0 else ()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return ()


def process_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by another user on this host
    return True


def process_is_the_session_for(pid: int, session_id: str, prompt_file: str = AGENT_EXECUTION_PROMPT) -> bool:
    """Verify a pid before any watchdog may signal its process group.

    Identity is an exact argv element: the launcher's name for the session, or the client's own session flag. A
    resumed session must also carry the runner's system prompt. Unreadable process metadata fails closed as "not
    this session".
    """
    argv = process_argv(pid)
    if session_sandbox.name_argument(session_id) in argv:
        return True
    # The flag AND its value, adjacent. The value alone is a bare UUID, and the same CLI takes one as the
    # argument of `--resume` — which is what an operator inspecting a stuck run types, and whose process
    # group this answer would then arm a signal at.
    if any(argv[index] == SESSION_FLAG and value == session_id for index, value in enumerate(argv[1:])):
        return True
    resumed = any(argv[index] == RESUME_FLAG and value == session_id for index, value in enumerate(argv[1:]))
    return resumed and prompt_file in argv


class AdoptedSession:
    """Expose identity-checked liveness for a session this supervisor did not fork.

    `poll()` returns only running/gone because an adopted process has no waitable child exit status.
    """

    def __init__(self, pid: int, session_id: str, prompt_file: str = AGENT_EXECUTION_PROMPT) -> None:
        self.pid = pid
        self._session_id = session_id
        self._prompt_file = prompt_file

    def poll(self) -> int | None:
        if not process_is_alive(self.pid):
            return 0
        return None if process_is_the_session_for(self.pid, self._session_id, self._prompt_file) else 0


def _identity(run_id: str, row: session_registry.SessionRecord) -> str:
    """The id this row's process has to carry on its command line."""
    if row.agent_type == ActivitySource.HOST_OPERATION.value:
        # An operation is known by an id of its own, which its launcher carries.
        return str(row.session_id or "")
    # A job's session follows the opening attempt; legacy rows fall back to the serving attempt.
    attempt = int(row.session_attempt or 0) or int(row.attempt or 0)
    return job_session_id(run_id, row.job_id, attempt) if row.job_id else ""


def live_sessions_for_run(runs_dir: str, run_id: str, *, prompt_file: str = AGENT_EXECUTION_PROMPT):
    """Every process the canonical per-run session registry proves is live."""
    rows = session_registry.strict_records(runs_dir, run_id)
    found = []
    seen = set()
    for row in rows:
        pid = int(row.process_id or 0)
        expected_session_id = _identity(run_id, row)
        if pid < 1 or pid in seen:
            continue
        if str(row.session_id or "") != expected_session_id:
            continue
        if process_is_alive(pid) and process_is_the_session_for(pid, expected_session_id, prompt_file):
            found.append(row)
            seen.add(pid)
    return tuple(found)


def stop_sessions(
    sessions, *, grace_seconds: float, poll_seconds: float, prompt_file: str = AGENT_EXECUTION_PROMPT,
) -> None:
    """Stop every named session, then report the ones that would not exit.

    Each session is independent, so one that survives SIGKILL must not leave the others running;
    the sweep still fails afterwards, because an unconfirmed exit may not be reported as stopped.
    """
    survivors = []
    for live in sessions:
        session = AdoptedSession(live.process_id, live.session_id, prompt_file)
        try:
            stop_owned_process(session, grace_seconds=grace_seconds, poll_seconds=poll_seconds)
        except RuntimeError as error:
            logger.error("session %s could not be stopped: %s", live.session_id, error)
            survivors.append(live.session_id)
    if survivors:
        raise RuntimeError("sessions did not exit; their claims must remain held: " + ", ".join(survivors))


def end_operation(runs_dir: str, run_id: str, operation_id: str) -> None:
    """End the command of a host operation whose executor is gone; raise when it stays."""
    stop_sessions([row for row in live_sessions_for_run(runs_dir, run_id) if row.session_id == operation_id],
                  grace_seconds=OPERATION_GRACE_SECONDS, poll_seconds=OPERATION_POLL_SECONDS)
