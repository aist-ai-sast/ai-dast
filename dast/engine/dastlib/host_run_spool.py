"""Exchange run requests and results with the host runner."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import uuid

from dastlib import kernel, run_folder as run_folder_mod
from dastlib.names import is_plain_name

LAUNCH_REQUEST_FILENAME = "launch-request.json"
EXIT_STATUS_FILENAME = "exit.status"
RUN_LOG_FILENAME = "session.log"

LAUNCH_REQUEST_VERSION = 1



class HostRunSpoolError(ValueError):
    """A spool file is missing, malformed, or names something outside the run directory."""


def validate_run_id(run_id: str) -> str:
    """`run_id` when it is 128 bits in the one spelling the provider writes, so it can name nothing but a run."""
    try:
        if uuid.UUID(run_id).hex == run_id:
            return run_id
    except (AttributeError, TypeError, ValueError):
        pass
    msg = "run id must be 32 lowercase hex characters"
    raise HostRunSpoolError(msg)


def validate_target(target: str) -> str:
    """`target` when it can name a spec directory and the files and lock named after it."""
    if not is_plain_name(target, marks="-", longest=64) or target != target.lower():
        msg = f"target name {target!r} is not a valid spec directory name"
        raise HostRunSpoolError(msg)
    return target


def run_dir(runs_root: str, run_id: str) -> str:
    """Resolve one run directory, refusing anything that escapes the runs root."""
    root = os.path.realpath(runs_root)
    candidate = os.path.realpath(os.path.join(root, validate_run_id(run_id)))
    if candidate != os.path.join(root, run_id) and not candidate.startswith(root + os.sep):
        msg = "resolved run directory escapes the runs root"
        raise HostRunSpoolError(msg)
    return candidate


def launch_request_path(runs_root: str, run_id: str) -> str:
    return os.path.join(run_dir(runs_root, run_id), LAUNCH_REQUEST_FILENAME)


def exit_status_path(runs_root: str, run_id: str) -> str:
    return os.path.join(run_dir(runs_root, run_id), EXIT_STATUS_FILENAME)


def log_path(runs_root: str, run_id: str) -> str:
    return os.path.join(run_dir(runs_root, run_id), RUN_LOG_FILENAME)


@contextlib.contextmanager
def stream_appender(runs_root: str, run_id: str):
    """Append one live session stream to a run's aggregate log, or nothing where there is no spool.

    One handle per session rather than one per event. A session's stream is thousands of events, and a
    run works several jobs at once — up to its session capacity, each its own process writing
    here — so an open, a lock and an `fsync` per event would fsync on a lock the other jobs wait behind,
    and a reader blocked on that lock stops draining the process it is reading. This holds the handle
    for the session and takes the lock only around each write, which keeps two jobs from interleaving a
    partial line. Durability is the run folder's own copy, not this mirror.

    Yields `None` for a run the spool does not own — a run started at a keyboard has no spool entry, and
    its id is not of the shape the spool admits. That is not a failure of the session; its stream is
    recorded in the run's own log either way.
    """
    try:
        directory = run_dir(runs_root, run_id)
    except HostRunSpoolError:
        yield None
        return
    lock_path = os.path.join(directory, ".session-log.lock")
    with open(lock_path, "a", encoding="utf-8") as lock, \
            open(log_path(runs_root, run_id), "a", encoding="utf-8") as aggregate:
        def append(line: str) -> None:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                aggregate.write(line.rstrip("\n") + "\n")
                aggregate.flush()
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

        yield append


def write_launch_request(runs_root: str, run_id: str, *, target: str, created_at: str) -> str:
    """Publish one run for the host runner to pick up. Written last-file-wins and atomically."""
    payload = {
        "version": LAUNCH_REQUEST_VERSION,
        "run_id": validate_run_id(run_id),
        "target": validate_target(target),
        "created_at": created_at,
    }
    path = launch_request_path(runs_root, run_id)
    run_directory = os.path.dirname(path)
    # This protocol validated the id shape above; making the folder and giving it the mode the host
    # runner also writes through belongs to `run_folder`, for both launch modes.
    run_folder_mod.create_run_directory(run_directory)
    kernel.atomic_write(path, json.dumps(payload, sort_keys=True))
    return path


def read_launch_request(path: str) -> dict:
    """Read and fully validate a request. Anything unexpected is refused, not defaulted."""
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        msg = f"launch request is unreadable: {error}"
        raise HostRunSpoolError(msg) from error
    if not isinstance(payload, dict):
        msg = "launch request must be an object"
        raise HostRunSpoolError(msg)
    if set(payload) != {"version", "run_id", "target", "created_at"}:
        msg = "launch request has unexpected fields"
        raise HostRunSpoolError(msg)
    if payload["version"] != LAUNCH_REQUEST_VERSION:
        msg = f"unsupported launch request version: {payload['version']!r}"
        raise HostRunSpoolError(msg)
    return {
        "version": LAUNCH_REQUEST_VERSION,
        "run_id": validate_run_id(payload["run_id"]),
        "target": validate_target(payload["target"]),
        "created_at": str(payload["created_at"]),
    }


def write_exit_status(runs_root: str, run_id: str, status: int) -> None:
    """Record the terminal exit code. Its presence is what tells the gateway the run ended."""
    kernel.atomic_write(exit_status_path(runs_root, run_id), str(int(status)), durable=True)


def read_exit_status(runs_root: str, run_id: str) -> int | None:
    """The exit code, or None while the run is still in flight."""
    try:
        with open(exit_status_path(runs_root, run_id), encoding="utf-8") as handle:
            return int(handle.read().strip())
    except (OSError, ValueError):
        return None


def live_run_id(runs_root: str) -> str | None:
    """The published run that has not ended, or None.

    A run is live from the moment it is published here, not from the moment it reaches any particular
    step of its own work — so this answers "is a scan executing" for a caller that must not act during
    one. The two files it reads are the pair the runner already writes: the launch request starts a
    run, and the exit status is what the gateway treats as the end of one.

    One answer rather than a set, because the provider admits one run at a time (`max_concurrent_runs`
    in the admission service). No caller has a use for a second id, and returning a collection would be
    machinery for a state this deployment does not reach.

    An absent runs root answers None — no spool, so no published run. A root that exists but cannot be
    listed raises instead: the caller asked whether a scan is executing, and "cannot see" is not "no".
    A caller that acts on None while a run is in flight interrupts it.
    """
    try:
        entries = sorted(os.listdir(runs_root))
    except FileNotFoundError:
        return None
    except OSError as exc:
        msg = f"the runs root {runs_root!r} exists but cannot be listed: {exc.strerror}"
        raise HostRunSpoolError(msg) from exc
    for entry in entries:
        try:
            directory = run_dir(runs_root, entry)
        except HostRunSpoolError:
            continue                      # not a run id; the runs root holds lock files too
        if os.path.isfile(os.path.join(directory, LAUNCH_REQUEST_FILENAME)) and read_exit_status(
            runs_root, entry
        ) is None:
            return entry
    return None
