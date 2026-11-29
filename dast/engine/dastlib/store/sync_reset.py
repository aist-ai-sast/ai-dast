"""Explicit local runtime reset; durable storage is never modified."""

from __future__ import annotations

import glob
import os
import shutil

from dastlib import current_run as current_run_mod


def _remove_runtime_path(path):
    if os.path.isdir(path):
        return shutil.rmtree(path, ignore_errors=True)
    return os.remove(path)


def _wipe_runtime_runs(settings):
    for path in glob.glob(os.path.join(settings.layout.runs_dir, "*")):
        _remove_runtime_path(path)


def _wipe_runtime_reports(settings):
    reports_dir = settings.layout.reports_dir
    if not os.path.isdir(reports_dir):
        return
    for path in glob.glob(os.path.join(reports_dir, "*")):
        _remove_runtime_path(path)


def _remove_runtime_files(settings):
    # Every armed-run pointer, not just the global one: a reset that left a session pointer behind
    # would have that session's next commands logged into a run this reset just removed.
    pointers = sorted(glob.glob(os.path.join(settings.layout.history_dir, current_run_mod.POINTER_FILENAME + "*")))
    for path in [*pointers, settings.layout.database_path]:
        if os.path.exists(path):
            os.remove(path)


def _reset_local_runtime(settings, history_db, dashboard, wipe_reports=False):
    _wipe_runtime_runs(settings)
    _remove_runtime_files(settings)
    if wipe_reports:
        _wipe_runtime_reports(settings)
    history_db.connect().close()
    dashboard()
    reports_note = "reports/ rebuilt, " if wipe_reports else "reports/ kept, "
    print(f"local reset done: runs/ emptied, {reports_note}history.db re-initialised, index.html rebuilt.")


def cmd_reset(args, *, settings, history_db, dashboard):
    """Wipe local runtime state. The durable repository is never touched.

    A versioned backup whose history a local command can destroy is not a backup, so `reset` has no
    remote side at all. Retiring old snapshots is a separate, explicit maintenance operation
    (`restic forget --keep-daily … --prune`) run by the operator.
    """
    keep_reports = bool(getattr(args, "keep_reports", False))
    if not args.yes:
        try:
            answer = input(
                "This DELETES all LOCAL run history (the durable repository is kept). Type RESET to confirm: "
            ).strip()
        except EOFError:
            answer = ""
        if answer != "RESET":
            print("aborted — nothing deleted.")
            return

    _reset_local_runtime(settings, history_db, dashboard, wipe_reports=not keep_reports)
    print("durable repository UNTOUCHED — every snapshot is kept; a future `restore` repopulates from the newest one.")
    print("RESET complete. Next `snapshot` -> fresh DEEP initial baseline.")


for _public in (
    _remove_runtime_path,
    _wipe_runtime_runs,
    _wipe_runtime_reports,
    _remove_runtime_files,
    _reset_local_runtime,
    cmd_reset,
):
    _public.__module__ = "dastlib.store.sync_runtime"
