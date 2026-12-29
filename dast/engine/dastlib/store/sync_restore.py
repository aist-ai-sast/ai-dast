"""Restore orchestration over injected durability operations."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class RestoreStatus(StrEnum):
    """What a canonical history restore came to, as its result's `status` reports it."""

    RESTORED = "restored"
    EMPTY = "empty"
    PARTIAL = "partial"
    SKIPPED = "skipped"


class RestoreResult(BaseModel):
    """What one canonical history restore came to, as Phase 1 checkpoints it. `degraded` marks a
    restore that did not bring the durable snapshot back whole, or left verdicts on disk out of the
    database; `detail` says why."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ok: bool = True
    status: RestoreStatus
    degraded: bool
    detail: str = ""


@dataclass(frozen=True, slots=True)
class RestoreOperations:
    push_required: Callable
    backup_ready: Callable
    current_run_id: Callable
    recorded_verdict_count: Callable
    run_in_progress: Callable
    latest_snapshot: Callable
    backup_before_restore: Callable
    restore_single_run: Callable
    restore_full: Callable
    materialize_db: Callable
    classify_failure: Callable
    gate_fail: Callable


def cmd_restore(args=None, *, settings, history_db, operations: RestoreOperations) -> RestoreResult:
    require = operations.push_required()
    ready, message = operations.backup_ready(settings)
    if not ready:
        print(message.replace("durable backup", "restore"))
        if require:
            operations.gate_fail(
                message.split("SKIPPED", 1)[-1].strip(" ()") or "restore could not reach the repository"
            )
        return RestoreResult(status=RestoreStatus.SKIPPED, degraded=True, detail=message)

    live_run = operations.current_run_id(settings, args)
    live_verdicts = operations.recorded_verdict_count(settings, live_run)
    if live_verdicts and operations.run_in_progress(settings, live_run) and not getattr(args, "force", False):
        print(
            f"restore REFUSED: run '{live_run}' records no terminal state and has already "
            f"recorded {live_verdicts} verdict(s).\n"
            f"  Restoring now would roll history.db back to the durable snapshot, which predates "
            f"this run.\n"
            f"  Restore belongs in Phase 1, before any verdict is recorded.\n"
            f"  If that run in fact ended, run its idempotent terminal hand-back: "
            f"dast workflow-finalize {live_run} --json\n"
            f"  If you must restore anyway, re-run with --force: the run's verdicts are re-folded "
            f"from its run directory afterwards."
        )
        sys.exit(5)

    os.makedirs(settings.layout.history_dir, exist_ok=True)
    os.makedirs(settings.layout.reports_dir, exist_ok=True)
    snapshot, error, tree_is_new = operations.latest_snapshot(settings)
    if tree_is_new:
        print("restore: nothing to restore —", error)
        return RestoreResult(status=RestoreStatus.EMPTY, degraded=False, detail=error)
    if snapshot is None:
        print("restore FAILED:", error)
        if require:
            operations.gate_fail(operations.classify_failure(settings, error))
        return RestoreResult(status=RestoreStatus.SKIPPED, degraded=True, detail=error)
    print(f"durable snapshot: {snapshot.get('short_id', '?')} taken {snapshot.get('time', '?')}")

    backup_path = operations.backup_before_restore(settings)
    print("local history.db backed up ->", backup_path or "(no existing history.db to back up)")
    hydrate_run = (getattr(args, "hydrate_run", "") or "").strip()
    failures = (
        operations.restore_single_run(settings, snapshot, hydrate_run)
        if hydrate_run
        else operations.restore_full(settings, snapshot)
    )
    if failures:
        print("restore FAILED for:", ", ".join(failures))
        if require:
            operations.gate_fail("restore failed for " + ", ".join(failures))
        return RestoreResult(
            status=RestoreStatus.PARTIAL, degraded=True, detail="restore failed for " + ", ".join(failures),
        )
    if not hydrate_run and not operations.materialize_db(settings, history_db, live_run, live_verdicts):
        return RestoreResult(status=RestoreStatus.PARTIAL, degraded=True,
                             detail=f"the verdicts of {live_run!r} on disk are not all in the restored database")
    return RestoreResult(status=RestoreStatus.RESTORED, degraded=False)
