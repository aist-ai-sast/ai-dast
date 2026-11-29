"""Track and temporarily override the current run."""

from __future__ import annotations

import contextlib
import os
import re

POINTER_FILENAME = ".current_run"
SESSION_ENV_VARS = ("CLAUDE_CODE_SESSION_ID", "CLAUDE_SESSION_ID")
_SESSION_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def session_id(explicit: str = "") -> str:
    """The calling session's id, or "" when this is not running inside a session.

    Sanitized because it becomes part of a filename; an id that is not a plain token is treated as no
    session at all rather than silently reaching the filesystem.
    """
    candidate = (explicit or "").strip()
    if not candidate:
        for variable in SESSION_ENV_VARS:
            candidate = (os.environ.get(variable) or "").strip()
            if candidate:
                break
    return candidate if _SESSION_PATTERN.match(candidate or "") else ""


def _global_path(history_dir: str) -> str:
    return os.path.join(history_dir, POINTER_FILENAME)


def _session_path(history_dir: str, session: str) -> str:
    return os.path.join(history_dir, f"{POINTER_FILENAME}.{session}")


def write(history_dir: str, run_id: str, *, session: str = "") -> None:
    """Record `run_id` as armed — for the arming session, and globally for session-less callers."""
    session = session_id(session)
    paths = [_global_path(history_dir)]
    if session:
        paths.append(_session_path(history_dir, session))
    for path in paths:
        with open(path, "w", encoding="utf-8") as pointer_file:
            pointer_file.write(run_id)


def write_session(history_dir: str, run_id: str, *, session: str) -> None:
    """Arm ONE named session, leaving the global pointer alone.

    `write` arms the calling session and the global pointer together, which is right for `snapshot`: the
    session that armed the run is the one running it. A launcher arming a session it started is a different
    fact — it is not that session — so it must not move the global pointer, which answers for a hand-run
    engine command.
    """
    resolved = session_id(session)
    if not resolved:
        return
    with open(_session_path(history_dir, resolved), "w", encoding="utf-8") as pointer_file:
        pointer_file.write(run_id)


def clear_session(history_dir: str, *, session: str) -> None:
    """Disarm ONE named session: its commands stop being logged against the run it was armed for."""
    resolved = session_id(session)
    if not resolved:
        return
    try:
        os.remove(_session_path(history_dir, resolved))
    except OSError:
        pass


def _read_path(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as pointer_file:
            return pointer_file.read().strip() or None
    except OSError:
        return None


def read(history_dir: str) -> str | None:
    """The run in progress, whichever session armed it — for engine commands invoked by hand."""
    return _read_path(_global_path(history_dir))


def read_for_session(history_dir: str, session: str = "") -> str | None:
    """The run THIS session armed, or None — for the activity hooks.

    Deliberately without a global fallback: a hook that fires in a session which armed no run must
    log nothing, or that session's commands land in someone else's run as if they were its probes.
    A caller with no session id at all is not inside a session, so the global pointer applies.
    """
    resolved = session_id(session)
    return _read_path(_session_path(history_dir, resolved) if resolved else _global_path(history_dir))


def clear(history_dir: str, *, session: str = "") -> None:
    """Disarm: a finished run must stop collecting another session's commands."""
    session = session_id(session)
    paths = [_global_path(history_dir)]
    if session:
        paths.append(_session_path(history_dir, session))
    for path in paths:
        try:
            os.remove(path)
        except OSError:
            continue

@contextlib.contextmanager
def temporarily_armed(history_dir: str, run_id: str, *, session: str = ""):
    """Arm a run for the call and restore both current-run pointers afterwards."""
    resolved = session_id(session)
    previous_global = read(history_dir)
    previous_session = _read_path(_session_path(history_dir, resolved)) if resolved else None
    write(history_dir, run_id, session=resolved)
    try:
        yield
    finally:
        _restore(_global_path(history_dir), previous_global)
        if resolved:
            _restore(_session_path(history_dir, resolved), previous_session)


def _restore(path: str, value: str | None) -> None:
    if value is None:
        try:
            os.remove(path)
        except OSError:
            pass
        return
    with open(path, "w", encoding="utf-8") as pointer_file:
        pointer_file.write(value)
