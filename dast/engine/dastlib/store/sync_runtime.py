"""Synchronize runtime data with durable storage."""

from __future__ import annotations

import contextlib
import fnmatch
import glob
import grp
import json
import os
import pwd
import shutil
import sqlite3
import subprocess  # noqa: F401 -- public monkeypatch seam shared with sync_transport
import sys

from dastlib import (
    current_run as current_run_mod,
    kernel as kernel_mod,
    report_tree,
    run_folder,
    shared_files as shared_files_mod,
)
from dastlib.domain import plan_models as plan_models_mod
from dastlib.integration_contract import DastRunState
from dastlib.store import (
    sync_backup as sync_backup_mod,
    sync_reset as sync_reset_mod,
    sync_restore as sync_restore_mod,
    sync_transport as sync_transport_mod,
)

backup_repository = sync_transport_mod.backup_repository
backup_password_file = sync_transport_mod.backup_password_file
backup_exclude_file = sync_transport_mod.backup_exclude_file
_transport_args = sync_transport_mod._transport_args
_restic_env = sync_transport_mod._restic_env
_restic = sync_transport_mod._restic
backup_ready = sync_transport_mod.backup_ready
classify_repository_failure = sync_transport_mod.classify_repository_failure
restic_result_label = sync_transport_mod.restic_result_label

_remove_runtime_path = sync_reset_mod._remove_runtime_path
_wipe_runtime_runs = sync_reset_mod._wipe_runtime_runs
_wipe_runtime_reports = sync_reset_mod._wipe_runtime_reports
_remove_runtime_files = sync_reset_mod._remove_runtime_files
_reset_local_runtime = sync_reset_mod._reset_local_runtime
cmd_reset = sync_reset_mod.cmd_reset

# Larger packs mean fewer remote objects per sync, which is what this workload is bound by (the
# transport is transaction-limited, not bandwidth-limited).
_PACK_SIZE_MIB = "64"

# How much of the pack contents `verify-backup` actually reads back. Structure alone proves the index
# is coherent; a sampled read is what proves the stored bytes are still there and still hash right.
_VERIFY_READ_SUBSET = "5%"


def _mib(value):
    try:
        return f"{int(value) / (1024 * 1024):.1f}MiB"
    except (TypeError, ValueError):
        return "?"


def _db_snapshot_path(settings):
    return settings.layout.database_path + ".snapshot"


def _consistent_db_copy(source_path, destination):
    """Copy a live SQLite database atomically through its backup API."""
    tmp = destination + ".tmp"
    source_conn = sqlite3.connect(source_path)
    try:
        dest_conn = sqlite3.connect(tmp)
        try:
            with dest_conn:
                source_conn.backup(dest_conn)
        finally:
            dest_conn.close()
    finally:
        source_conn.close()
    os.replace(tmp, destination)
    return destination


def _make_db_snapshot(settings):
    """Write the consistent single-file copy of the live DB that the backup carries.

    The live `history.db` and its WAL/SHM sidecars are excluded from the backup (see the exclude
    file); this snapshot is what rides along instead.
    """
    if not os.path.isfile(settings.layout.database_path):
        return None
    return _consistent_db_copy(settings.layout.database_path, _db_snapshot_path(settings))


def _current_run_id(settings, args):
    run_id = (getattr(args, "run", "") or "").strip()
    if run_id:
        return run_id
    return current_run_mod.read(settings.layout.history_dir) or ""


# ── repository access ─────────────────────────────────────────────────────────────────────────


def durable_push_required():
    """Require durable publication unless explicitly disabled with a false-like value."""
    value = (os.environ.get("DAST_REQUIRE_DURABLE") or "").strip().lower() or "1"
    return value not in ("0", "false", "no", "off")


#: How many offending paths a readiness row names. The reader needs the class and one example to fix it,
#: and a tree whose ownership went wrong holds as many as it holds.
_READINESS_SAMPLE = 5


def exclude_patterns(settings):
    """Return exclude patterns and a separate read/configuration problem."""
    path = backup_exclude_file(settings)
    if not path:
        return [], "exclude list is not configured"
    if not os.path.isfile(path):
        return [], f"exclude list is missing: {path}"
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as error:
        return [], f"exclude list cannot be read: {path} ({error.strerror})"
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")], ""


def _excluded(path, root, patterns):
    """Apply restic-compatible basename or trailing-component exclude matching."""
    components = os.path.relpath(path, root).split(os.sep)
    for pattern in patterns:
        if "/" not in pattern:
            if fnmatch.fnmatch(components[-1], pattern):
                return True
            continue
        globs = pattern.strip("/").split("/")
        tail = components[-len(globs) :]
        if len(globs) <= len(components) and all(
            fnmatch.fnmatch(part, glob) for part, glob in zip(tail, globs, strict=True)
        ):
            return True
    return False


def _private_backup_paths(settings):
    # Intake, dialogue and recipe scratch may carry secrets before their publication/redaction seam.
    # Approved target bundles live separately and remain part of the ordinary history backup.
    return tuple(map(os.path.abspath, (
        settings.layout.onboarding_dir, settings.layout.onboarding_host_dir, settings.layout.preparation_dir,
    )))


def unreadable_backup_paths(settings):
    """Return non-symlink paths the backup would include but this process cannot read."""
    patterns, _problem = exclude_patterns(settings)
    private = _private_backup_paths(settings)
    refused = []
    for root in _backup_paths(settings):
        for current, directories, files in os.walk(root, onerror=lambda error: refused.append(error.filename)):
            directories[:] = [
                name for name in directories
                if os.path.abspath(os.path.join(current, name)) not in private
                and not _excluded(os.path.join(current, name), root, patterns)
            ]
            for name in files:
                path = os.path.join(current, name)
                if os.path.islink(path) or _excluded(path, root, patterns):
                    continue
                if not readable(path):
                    refused.append(path)
    return sorted({str(path) for path in refused if path})


def readable(path):
    """Whether this process can read `path`.

    Its own function, like `held_groups`, so the row it decides can be exercised wherever the suite runs:
    root reads a mode-000 file, so a case that stages the fault by mode alone does not execute on a root
    runner — which is what CI is.
    """
    return os.access(path, os.R_OK)


def _tree_groups(settings, unreadable):
    """The groups the runtime tree grants access through: its roots', and each unreadable directory's.

    A directory that cannot be OPENED can still be stat-ed through its readable parent, which is what
    makes the group behind a refusal knowable at all.
    """
    groups = set()
    for path in (*_backup_paths(settings), *unreadable):
        try:
            groups.add(os.stat(path).st_gid)
        except OSError:
            continue
    return groups


def held_groups():
    """The groups THIS PROCESS holds, including its own primary one.

    Its own function, like `account_groups`, so the group rows below can be exercised: substituting
    `os.getgroups` would replace it for every other reader in the process, pytest's own included.
    """
    return set(os.getgroups()) | {os.getgid()}


def account_groups():
    """The groups this account is in ON PAPER, and its name, or `(set(), "")` when neither resolves."""
    try:
        account = pwd.getpwuid(os.geteuid())
        return set(os.getgrouplist(account.pw_name, account.pw_gid)), account.pw_name
    except (KeyError, OSError):
        return set(), ""


def _stale_group_set(settings, unreadable):
    """Explain runtime-tree groups granted to the account but absent from this process."""
    on_paper, account = account_groups()
    if not account:
        return ""
    missing = sorted(_tree_groups(settings, unreadable) & on_paper - held_groups())
    if not missing:
        return ""
    names = ", ".join(_group_name(gid) for gid in missing)
    return (
        f"{account} is in {names}, which the runtime tree grants access through and this process does "
        "not hold — open a new session, because a live one keeps the group set it started with"
    )


def _group_name(gid):
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)


def durable_push_readiness(settings):
    """Whether this account could complete a durable push, as ordered `(label, passed, detail)` rows.

    Asked before the run does any work: every failure here fails every push the run would make, and
    finding that out at the first push costs the phases after it. Each row passes when the push is not
    required, which is the policy `cmd_sync` applies to the same conditions.
    """
    required = durable_push_required()
    ready, message = backup_ready(settings)
    _patterns, exclude_problem = exclude_patterns(settings)
    history_dir = settings.layout.history_dir
    unreadable = unreadable_backup_paths(settings)
    gap = _stale_group_set(settings, unreadable)
    named = kernel_mod.named_with_remainder(unreadable, _READINESS_SAMPLE)
    if unreadable:
        tree = f"{len(unreadable)} path(s) this process cannot read: {named}"
    elif not os.path.isdir(history_dir):
        # The same state `cmd_sync` refuses on, answered here instead of at the first push: a process
        # resolving a runtime tree that does not exist has nothing to back up, and a row that passed for
        # it would report the host ready by walking nothing.
        tree = (
            f"no runtime directory to back up — {history_dir} does not exist, so this process is not "
            "addressing the tree the run writes to"
        )
    else:
        tree = ""
    return [
        # The exclude list is its own row rather than part of the repository's: `cmd_sync` refuses the push
        # outright without it, and its absence also empties the pattern set the row below prunes by, which
        # would report the deliberately-unreadable paths it covers as faults.
        ("durable exclude list readable", not exclude_problem or not required, exclude_problem),
        ("durable repository configured", ready or not required, message),
        ("durable tree readable by this process", not tree or not required, tree),
        ("runtime tree's own groups held by this process", not gap or not required, gap),
    ]


def _durability_gate_fail(detail):
    """Stop the caller on a durability failure, stating the consequence and the one escape.

    The remedy belongs to `detail`, whose site knows which condition failed; a fixed list here would
    read as the diagnosis.
    """
    print(
        "DURABILITY GATE FAILED: " + detail + " — run evidence/reports are NOT persisted off-box. "
        "Resolve the condition above, or set DAST_REQUIRE_DURABLE=0 to allow a soft skip."
    )
    raise SystemExit(4)


# ── sync ──────────────────────────────────────────────────────────────────────────────────────


def _backup_paths(settings):
    """The history tree, plus the reports tree when the resolved layout puts it OUTSIDE history.

    Both trees were separately mirrored before; keeping both here preserves that coverage on any
    layout, while the common layout (reports nested under history) yields a single path.
    """
    paths = [settings.layout.history_dir]
    reports = settings.layout.reports_dir
    if reports:
        history_prefix = os.path.abspath(settings.layout.history_dir) + os.sep
        if not os.path.abspath(reports).startswith(history_prefix):
            paths.append(reports)
    return [path for path in paths if os.path.isdir(path)]


def _backup_summary(stdout):
    """Extract restic's own machine-readable summary. Deterministic by design: the gate below
    asserts on the recorded snapshot id, so it must not depend on parsing human text."""
    for line in reversed((stdout or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except ValueError:
            continue
        if payload.get("message_type") == sync_transport_mod.ResticMessage.SUMMARY:
            return payload
    return {}


def _snapshot_recorded(settings, snapshot_id):
    """Whether the repository itself now lists the snapshot we just wrote.

    This is the post-condition of a push: not "the command exited 0" but "the durable store
    reports the new state". One round-trip, and it is what the gate keys off.
    """
    listing = _restic(settings, "snapshots", snapshot_id, "--json")
    if listing.returncode != 0:
        return False, restic_result_label(listing)
    try:
        entries = json.loads(listing.stdout or "[]")
    except ValueError:
        return False, "repository returned an unreadable snapshot listing"
    if not entries:
        return False, "repository does not list the snapshot just written"
    return True, ""


def publication_recorded(settings, publication_id):
    """Whether the durable repository contains the exact existing publish-job attempt."""
    paths = _backup_paths(settings) or [settings.layout.history_dir]
    listing = _restic(
        settings,
        "snapshots",
        "--tag",
        "publication:" + str(publication_id),
        *(part for path in paths for part in ("--path", path)),
        "--json",
    )
    if listing.returncode != 0:
        return None, restic_result_label(listing)
    try:
        entries = json.loads(listing.stdout or "[]")
    except ValueError:
        return None, "repository returned an unreadable publication listing"
    return bool(entries), "" if entries else "publication tag is absent"


def _sync_arguments(settings, args, paths, exclude_file):
    arguments = ["backup", *paths, "--json", "--pack-size", _PACK_SIZE_MIB, "--exclude-file", exclude_file]
    for private in _private_backup_paths(settings):
        arguments += ["--exclude", private]
    run_id = _current_run_id(settings, args)
    if run_id:
        arguments += ["--tag", "run:" + run_id]
    publication_id = str(getattr(args, "publication_id", "") or "")
    if publication_id:
        arguments += ["--tag", "publication:" + publication_id]
    return arguments


def _confirm_backup(settings, result, *, require):
    summary = _backup_summary(result.stdout)
    snapshot_id = summary.get("snapshot_id") or ""
    print(
        "durable backup: ok  "
        f"snapshot={snapshot_id[:8] or '(unreported)'} "
        f"files={summary.get('total_files_processed', '?')} "
        f"new={summary.get('files_new', '?')} changed={summary.get('files_changed', '?')} "
        f"added={_mib(summary.get('data_added'))} stored={_mib(summary.get('data_added_packed'))}"
    )
    if not snapshot_id:
        print("durable backup: snapshot id not reported by restic — cannot confirm it landed")
        if require:
            _durability_gate_fail("restic did not report a snapshot id")
        return
    recorded, detail = _snapshot_recorded(settings, snapshot_id)
    print("durable snapshot recorded:", "ok" if recorded else detail)
    if not recorded and require:
        _durability_gate_fail("the repository does not list the snapshot just written")


def cmd_sync(args, *, settings):
    return sync_backup_mod.cmd_sync(args, settings=settings, operations=_backup_operations())


def cmd_verify_backup(_args=None, *, settings):
    return sync_backup_mod.cmd_verify_backup(
        _args,
        settings=settings,
        operations=_backup_operations(),
        read_subset=_VERIFY_READ_SUBSET,
    )


def _backup_operations():
    return sync_backup_mod.BackupOperations(
        durable_push_required,
        backup_ready,
        _make_db_snapshot,
        _backup_paths,
        backup_exclude_file,
        _sync_arguments,
        _restic,
        restic_result_label,
        classify_repository_failure,
        _durability_gate_fail,
        _confirm_backup,
    )


# ── restore ───────────────────────────────────────────────────────────────────────────────────


def _backup_before_restore(settings):
    """Create a local database snapshot before restoring remote data."""
    db_path = settings.layout.database_path
    if not os.path.isfile(db_path):
        return None
    stamp = kernel_mod.now_iso().replace(":", "").replace("-", "")
    backup_path = _consistent_db_copy(db_path, db_path + f".pre-restore-{stamp}")
    _prune_pre_restore_copies(settings)
    return backup_path


# How many pre-restore copies to keep. They are near-duplicates of the database, so an unbounded
# series is just disk; the newest two cover "undo the last restore" and "undo the one before it".
_PRE_RESTORE_KEEP = 2


def _prune_pre_restore_copies(settings):
    """Keep only the newest few pre-restore copies, and drop sidecars whose database is gone.

    Pruning lives here, where the copies are created, rather than in an operator's shell command: the
    obvious hand-written form (`ls -t <prefix>* | tail -n +N`) also matches the `-wal`/`-shm` sidecars
    that appear whenever a copy is opened, and then deletes the databases while keeping the sidecars.
    """
    prefix = settings.layout.database_path + ".pre-restore-"
    candidates = [path for path in glob.glob(prefix + "*") if not path.endswith(("-wal", "-shm"))]
    for stale in sorted(candidates, key=os.path.getmtime, reverse=True)[_PRE_RESTORE_KEEP:]:
        for path in (stale, stale + "-wal", stale + "-shm"):
            try:
                os.remove(path)
            except OSError:
                pass
    for sidecar in glob.glob(prefix + "*-wal") + glob.glob(prefix + "*-shm"):
        if not os.path.isfile(sidecar.rsplit("-", 1)[0]):
            try:
                os.remove(sidecar)
            except OSError:
                pass


def _recorded_verdict_count(settings, run_id):
    """Verdicts the given run has already written to its run directory."""
    if not run_id:
        return 0
    path = run_folder.check_results_file(settings.layout.runs_dir, run_id)
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except Exception:
        return 0
    if isinstance(payload, dict):
        return len(payload)
    return len(payload) if isinstance(payload, list) else 0


def _run_in_progress(settings, run_id):
    """Read the recorded lifecycle; the current-run pointer may name a finished run."""
    state = plan_models_mod.RunState.model_validate(
        kernel_mod.json_file_or_default(run_folder.run_state_file(settings.layout.runs_dir, run_id), {})
    )
    return not DastRunState(state.lifecycle).terminal


def _db_verdict_count(history_db, run_id):
    """Verdicts the CURRENT history.db holds for the run (0 if the DB has no such run).

    Through the store handle rather than a second `connect` on the path it carries: a reader that opens the
    path itself can be pointed at one database while the writer holds another, which is the disagreement
    `HistoryDatabase` exists to make unexpressible.
    """
    try:
        connection = history_db.connect()
        try:
            return connection.execute("SELECT COUNT(*) FROM check_results WHERE run_id=?", (run_id,)).fetchone()[0]
        finally:
            connection.close()
    except Exception:
        return 0


def _latest_snapshot(settings):
    """Return the newest snapshot filtered to this runtime tree, with error/empty state."""
    arguments = ["snapshots", "latest", "--json"]
    for path in _backup_paths(settings) or [settings.layout.history_dir]:
        arguments += ["--path", path]
    listing = _restic(settings, *arguments)
    if listing.returncode != 0:
        return None, restic_result_label(listing), False
    try:
        entries = json.loads(listing.stdout or "[]")
    except ValueError:
        return None, "repository returned an unreadable snapshot listing", False
    if not entries:
        return None, "this runtime tree has no snapshot in the repository yet", True
    return entries[-1], "", False


def _restore_plan(snapshot, local_dirs):
    """Map stored paths to local roots unambiguously; return unmatched roots separately."""
    paths = [path.rstrip("/") for path in (snapshot.get("paths") or [])]
    if len(paths) == 1 and len(local_dirs) == 1:
        return [(paths[0], local_dirs[0])], []

    pairs, unmatched = [], []
    for local_dir in local_dirs:
        wanted = os.path.basename(os.path.abspath(local_dir))
        match = next((path for path in paths if os.path.basename(path) == wanted), "")
        if match:
            pairs.append((match, local_dir))
        else:
            unmatched.append(local_dir)
    return pairs, unmatched


def _restic_restore(settings, source, target):
    # Preserve local files newer than the durable snapshot.
    os.makedirs(target, exist_ok=True)
    return _restic(settings, "restore", source, "--target", target, "--overwrite", "if-newer")


def cmd_restore(args=None, *, settings, history_db):
    return sync_restore_mod.cmd_restore(
        args,
        settings=settings,
        history_db=history_db,
        operations=_restore_operations(),
    )


def _restore_operations():
    return sync_restore_mod.RestoreOperations(
        durable_push_required,
        backup_ready,
        _current_run_id,
        _recorded_verdict_count,
        _run_in_progress,
        _latest_snapshot,
        _backup_before_restore,
        _restore_single_run,
        _restore_full,
        _materialize_db_from_snapshot,
        classify_repository_failure,
        _durability_gate_fail,
    )


def _snapshot_ref(snapshot):
    """Build a restore prefix from the path-filtered snapshot id, never ``latest``."""
    return (snapshot.get("id") or snapshot.get("short_id") or "") + ":"


def _restore_full(settings, snapshot):
    pairs, unmatched = _restore_plan(snapshot, _backup_paths(settings) or [settings.layout.history_dir])
    failures = list(unmatched)
    for local_dir in unmatched:
        print(f"restore: no snapshot path maps to {local_dir} — refusing to guess")
    for stored, local_dir in pairs:
        result = _restic_restore(settings, _snapshot_ref(snapshot) + stored, local_dir)
        print(f"restored {local_dir}:", restic_result_label(result))
        if result.returncode != 0:
            failures.append(local_dir)
    return failures


def _restore_single_run(settings, snapshot, run_id):
    """Hydrate one run's trees only — the fresh-box / one-run-handoff path."""
    history_dir = settings.layout.history_dir
    pairs, _unmatched = _restore_plan(snapshot, [history_dir])
    if not pairs:
        print(f"restore: no snapshot path maps to {history_dir} — refusing to guess")
        return [history_dir]
    stored = pairs[0][0]
    # The run directory is the primary tree — it holds the verdicts, evidence and decision traces, and
    # is what the engine reads. The report bundle is rendered FROM it (`dast report <run>`), so a run
    # whose report was never published has no bundle at all: its absence is expected, and only the
    # primary tree failing is a failure.
    primary = (stored.rstrip("/") + "/runs/" + run_id, run_folder.run_dir(settings.layout.runs_dir, run_id))
    bundle = (
        stored.rstrip("/") + "/reports/" + report_tree.RUN_BUNDLES + "/" + run_id,
        report_tree.run_bundle_dir(settings.layout.reports_dir, run_id),
    )

    primary_result = _restic_restore(settings, _snapshot_ref(snapshot) + primary[0], primary[1])
    print(f"restored run {run_id} -> {primary[1]}:", restic_result_label(primary_result))
    if primary_result.returncode != 0:
        return [primary[1]]

    bundle_result = _restic_restore(settings, _snapshot_ref(snapshot) + bundle[0], bundle[1])
    print(
        f"restored run bundle {run_id} -> {bundle[1]}:",
        restic_result_label(bundle_result, ok="ok")
        if bundle_result.returncode == 0
        else "absent in this snapshot (rebuild with `dast report " + run_id + "`)",
    )
    return []


def _materialize_db_from_snapshot(settings, history_db, live_run, live_verdicts):
    """Materialize the restored database and re-fold newer on-disk verdicts; whether it now holds them all."""
    database_path = settings.layout.database_path
    snapshot_path = _db_snapshot_path(settings)
    if os.path.isfile(snapshot_path) and (
        not os.path.isfile(database_path) or os.path.getmtime(snapshot_path) >= os.path.getmtime(database_path)
    ):
        shutil.copyfile(snapshot_path, database_path)
        # The database may belong to the gateway's account, and only its owner sets its times.
        with contextlib.suppress(PermissionError):
            taken = os.stat(snapshot_path)
            os.utime(database_path, ns=(taken.st_atime_ns, taken.st_mtime_ns))
        shared_files_mod.share_file(database_path)
        print("history.db materialized from consistent snapshot ->", database_path)
    # Re-fold verdicts written after the durable snapshot.
    if live_verdicts > _db_verdict_count(history_db, live_run):
        from dastlib.store import indexing as _indexing

        print(
            f"restored DB is missing verdicts for '{live_run}' "
            f"({live_verdicts} on disk) — re-folding from the run directory"
        )
        refused = _indexing.cmd_reindex(None, runs_dir=settings.layout.runs_dir, history_db=history_db)
        # Counted again: a re-fold passes over a run whose baseline it cannot read, and reports success.
        if refused or live_verdicts > _db_verdict_count(history_db, live_run):
            print(
                f"restore: '{live_run}' verdicts are still missing from the DB after the re-fold",
                file=sys.stderr,
            )
            return False
    return True
