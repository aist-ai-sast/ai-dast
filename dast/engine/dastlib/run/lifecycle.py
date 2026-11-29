"""Short, per-run transactions over the workflow ledger and lifecycle JSON artifacts.

The run folder remains authoritative.  This module only extends the existing ledger lock so a dispatcher
can observe and mutate one consistent lifecycle revision without introducing another state store or lock
hierarchy.  Activity logging intentionally uses its own append lock and must not call this module while that
lock is held.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import threading
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from dastlib import kernel as kernel_mod, run_folder

_THREAD_LOCKS: dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()
_LOCAL = threading.local()


class LifecycleArtifactInvalid(ValueError):
    """A lifecycle artifact is present but is not complete JSON of the required shape."""


@dataclass(frozen=True)
class LifecycleSnapshot:
    """A consistent set of lifecycle documents read under one transaction."""

    documents: dict[str, Any]
    ledger_revision: int

    def get(self, name: str, default: Any = None) -> Any:
        return self.documents.get(name, default)


@contextlib.contextmanager
def transaction(runs_dir: str, run_id: str) -> Iterator[None]:
    """Hold the existing per-run ledger lock for one short, re-entrant transaction."""
    runs_root = os.path.abspath(runs_dir)
    run_directory = os.path.abspath(run_folder.run_dir(runs_root, run_id))
    try:
        contained = os.path.commonpath((runs_root, run_directory)) == runs_root
    except ValueError:
        contained = False
    if not run_id or not contained or run_directory == runs_root or not os.path.isdir(run_directory):
        raise FileNotFoundError(run_directory)
    lock_path = run_folder.lifecycle_lock_file(runs_root, run_id)
    os.makedirs(os.path.dirname(lock_path), exist_ok=True)
    with _THREAD_LOCKS_GUARD:
        thread_lock = _THREAD_LOCKS.setdefault(lock_path, threading.RLock())
    with thread_lock:
        active = getattr(_LOCAL, "active", None)
        if active is None:
            active = {}
            _LOCAL.active = active
        held = active.get(lock_path)
        if held is not None:
            active[lock_path] = (held[0] + 1, held[1])
            try:
                yield
            finally:
                depth, descriptor = active[lock_path]
                active[lock_path] = (depth - 1, descriptor)
            return
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o660)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            active[lock_path] = (1, descriptor)
            yield
        finally:
            active.pop(lock_path, None)
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            os.close(descriptor)


def load_json(path: str, default: Any) -> Any:
    """Load complete JSON, distinguishing a missing document from a torn one."""
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise LifecycleArtifactInvalid(f"cannot read complete JSON from {path}: {error}") from error


def atomic_store(path: str, payload: Any) -> None:
    """Store a validated lifecycle document without a truncate-before-write crash window."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    kernel_mod.atomic_jdump(path, payload)


def mutate_json(
    runs_dir: str,
    run_id: str,
    path: str,
    default: Any,
    mutation: Callable[[Any], Any],
    *,
    validate: Callable[[Any], Any] | None = None,
) -> Any:
    """Load, apply, validate and atomically store one document under the lifecycle lock."""
    with transaction(runs_dir, run_id):
        current = load_json(path, default)
        updated = mutation(current)
        if validate is not None:
            validated = validate(updated)
            if validated is False:
                raise LifecycleArtifactInvalid(f"validation refused lifecycle artifact {path}")
        atomic_store(path, updated)
        return updated


def snapshot(runs_dir: str, run_id: str, documents: Mapping[str, tuple[str, Any]]) -> LifecycleSnapshot:
    """Read named lifecycle documents and the ledger revision from one consistent transaction."""
    with transaction(runs_dir, run_id):
        loaded = {name: load_json(path, default) for name, (path, default) in documents.items()}
        ledger = loaded.get("ledger")
        if ledger is None:
            ledger = load_json(run_folder.workflow_jobs_file(runs_dir, run_id), {})
        revision = int(ledger.get("revision") or 0) if isinstance(ledger, dict) else 0
        return LifecycleSnapshot(loaded, revision)
