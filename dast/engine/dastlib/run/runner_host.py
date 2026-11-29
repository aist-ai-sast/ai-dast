"""Host process, stream, stop, and execution-policy operations for the deployed runner."""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
import signal
import subprocess
import tempfile
import time
from typing import Protocol

from dastlib import run_folder
from dastlib.run import plan_state as plan_state_mod

SESSION_STREAM_DIRNAME = "streams"
logger = logging.getLogger("dast-runner")


class SessionProcess(Protocol):
    """Process operations required by the cooperative-stop watcher."""

    pid: int

    def poll(self) -> int | None: ...


def terminal_outcome_status(run_dir: str) -> int:
    """Return success only when the persisted lifecycle is terminal and valid."""
    normalized = os.path.abspath(run_dir)
    runs_dir, run_id = os.path.dirname(normalized), os.path.basename(normalized)
    try:
        plan_state_mod.read_terminal_outcome(runs_dir, run_id)
    except (OSError, ValueError):
        return 1
    return 0


def session_scratch_root(run_id: str) -> str:
    """Return runner-private scratch for raw one-shot session streams."""
    return os.path.join(tempfile.gettempdir(), "dast-session-streams", run_id)


def session_log_path(run_id: str, session_id: str) -> str:
    """Derive a raw stream below runner-private scratch, never the gateway spool."""
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", str(session_id or "")):
        raise ValueError("session id is not safe for a stream filename")
    directory = os.path.join(session_scratch_root(run_id), SESSION_STREAM_DIRNAME)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    return os.path.join(directory, f"{session_id}.jsonl")


def open_session_log(run_id: str, session_id: str):
    path = session_log_path(run_id, session_id)

    def no_follow(name, flags):
        return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)

    return open(path, "a", encoding="utf-8", opener=no_follow)


def watch_for_stop(
    *,
    process: SessionProcess,
    sentinel_path: str,
    grace_seconds: int,
    poll_seconds: int,
    mirror_path: str = "",
    requested=None,
) -> None:
    """One watcher for run stop, queue cancellation and post-terminal drain deadlines."""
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
            logger.info("Stop requested; allowing %ss for a cooperative exit", grace_seconds)
            stop_seen_at = time.monotonic()
        if stop_seen_at is not None and time.monotonic() - stop_seen_at >= grace_seconds:
            stop_owned_process(process, grace_seconds=grace_seconds, poll_seconds=poll_seconds)
            return
        time.sleep(max(poll_seconds, 0.01))


def stop_owned_process(process: SessionProcess, *, grace_seconds: float, poll_seconds: float) -> None:
    """Stop a proven owned namespace supervisor; never acknowledge an unconfirmed exit.

    Callers supply a just-launched process or a registry/argv-verified adopted process.
    The namespace kills detached descendants as well; process-group signalling alone cannot.
    """
    for sig in (signal.SIGTERM, signal.SIGKILL):
        if process.poll() is not None:
            return
        try:
            os.killpg(os.getpgid(process.pid), sig)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + max(float(grace_seconds), 1.0)
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(max(float(poll_seconds), 0.01))
    if process.poll() is None:
        raise RuntimeError(f"owned session {process.pid} did not exit; its claim must remain held")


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


def run_has_footprint(scan_run_dir: str) -> bool:
    """Return whether Phase 0 may have raised a resource that closing must release."""
    runs_dir, run_id = os.path.dirname(scan_run_dir), os.path.basename(scan_run_dir)
    launch = run_folder.workflow_launch_file(runs_dir, run_id)
    try:
        with open(launch, encoding="utf-8") as handle:
            prepared = json.load(handle)
    except (OSError, ValueError):
        prepared = {}
    return bool(isinstance(prepared, dict) and prepared.get("phase_0_prepared"))


#: What a run gets when nothing configured it — not a policy, the absence of one. A deployment states
#: the ceiling it wants through the role; a run reached any other way, or whose execution policy
#: cannot be read, falls back to one session, which is the only bound that is safe without knowing
#: the host. One constant, because two answers to "nobody said" drift apart in opposite directions.
SERIAL_CAPACITY = 1


def configured_session_capacity(value=None, *, default: int = SERIAL_CAPACITY) -> int:
    """Resolve the operator-owned capacity without consulting launch input."""
    if value is not None:
        return max(int(value), 1)
    try:
        return max(int(os.environ.get("DAST_SESSION_CAPACITY", default)), 1)
    except ValueError:
        return default


def record_execution_policy(scan_run_dir: str, capacity: int, *, context_filename: str) -> None:
    """Persist the pool limit before the engine makes concurrency decisions."""
    path = os.path.join(scan_run_dir, context_filename)
    try:
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                context = json.load(handle)
        else:
            context = {}
        if not isinstance(context, dict):
            raise ValueError("integration context is not an object")
        context["execution_policy"] = {"session_capacity": int(capacity)}
        run_folder.create_run_directory(scan_run_dir)
        temporary = path + ".tmp-runner"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(context, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except (OSError, ValueError):
        logger.exception("could not persist operator execution policy for %s", scan_run_dir)
        raise
