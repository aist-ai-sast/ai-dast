"""Host-side state of one run the deployed runner keeps: its streams, stop request and execution policy."""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile

from dastlib import run_folder
from dastlib.domain.integration_context import ExecutionPolicy, IntegrationContext
from dastlib.run import plan_state as plan_state_mod

SESSION_STREAM_DIRNAME = "streams"
logger = logging.getLogger("dast-runner")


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


def stop_requested(spool_dir: str) -> bool:
    return os.path.exists(os.path.join(spool_dir, run_folder.STOP_SENTINEL_FILENAME))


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
                document = json.load(handle)
        else:
            document = {}
        context = IntegrationContext.read(document)
        if context is None:
            raise ValueError("integration context is not an object")
        context = context.model_copy(update={"execution_policy": ExecutionPolicy(session_capacity=int(capacity))})
        run_folder.create_run_directory(scan_run_dir)
        temporary = path + ".tmp-runner"
        with open(temporary, "w", encoding="utf-8") as handle:
            handle.write(context.to_json())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except (OSError, ValueError):
        logger.exception("could not persist operator execution policy for %s", scan_run_dir)
        raise
