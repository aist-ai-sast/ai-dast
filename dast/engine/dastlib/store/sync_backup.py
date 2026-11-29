"""Backup and verification orchestration over injected durability operations."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class BackupOperations:
    push_required: Callable
    backup_ready: Callable
    make_db_snapshot: Callable
    backup_paths: Callable
    exclude_file: Callable
    sync_arguments: Callable
    restic: Callable
    result_label: Callable
    classify_failure: Callable
    gate_fail: Callable
    confirm_backup: Callable


def cmd_sync(args, *, settings, operations: BackupOperations):
    require = operations.push_required()
    ready, message = operations.backup_ready(settings)
    if not ready:
        print(message)
        if require:
            operations.gate_fail(message.split("SKIPPED", 1)[-1].strip(" ()") or "durable push did not run")
        return

    snapshot = operations.make_db_snapshot(settings)
    print("db snapshot:", snapshot or "(no history.db to snapshot)")
    paths = operations.backup_paths(settings)
    if not paths:
        print("durable backup: SKIPPED (no runtime directory to back up)")
        if require:
            operations.gate_fail("no runtime directory to back up")
        return

    exclude_file = operations.exclude_file(settings)
    if not exclude_file or not os.path.isfile(exclude_file):
        print(f"durable backup: SKIPPED (exclude list missing: {exclude_file or '(unset)'})")
        if require:
            operations.gate_fail(
                f"exclude list missing ({exclude_file or 'unset'}) — it is what keeps the live WAL "
                "database and secrets out of the backup, so the push does not run without it"
            )
        return

    result = operations.restic(settings, *operations.sync_arguments(settings, args, paths, exclude_file))
    if result.returncode != 0:
        print("durable backup:", operations.result_label(result))
        if require:
            operations.gate_fail(
                operations.classify_failure(
                    settings,
                    "restic backup failed: " + operations.result_label(result),
                )
            )
        return
    operations.confirm_backup(settings, result, require=require)


def cmd_verify_backup(_args=None, *, settings, operations: BackupOperations, read_subset: str):
    require = operations.push_required()
    ready, message = operations.backup_ready(settings)
    if not ready:
        print(message.replace("durable backup", "verify"))
        if require:
            operations.gate_fail(
                message.split("SKIPPED", 1)[-1].strip(" ()") or "verify could not reach the repository"
            )
        return

    verification = operations.restic(settings, "check", "--read-data-subset=" + read_subset)
    print("durable verify:", operations.result_label(verification, ok="ok (no errors found)"))
    if verification.returncode != 0 and require:
        operations.gate_fail(
            operations.classify_failure(
                settings,
                "restic check reported repository errors: " + operations.result_label(verification),
            )
        )
