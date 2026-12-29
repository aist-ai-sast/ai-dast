import dataclasses
import json
import os
import shutil
import sqlite3
import time
from argparse import Namespace
from pathlib import Path

import pytest
from dastlib.integration_contract import DastRunState
from dastlib.store import sync_runtime as sync_runtime_mod

from tests.conftest import unpin_engine_env

SUMMARY_LINE = json.dumps(
    {
        "message_type": "summary",
        "snapshot_id": "abc123def456",
        "total_files_processed": 51179,
        "files_new": 51179,
        "files_changed": 0,
        "data_added": 2 * 1024 * 1024,
        "data_added_packed": 1024 * 1024,
    }
)

SPEC = """\
name: acme-web
description: Synthetic web target for the restore and reset cases.
component_type: spa-frontend
product_family: acme
environments:
  default_tier: qa
  qa: {rules: full, addresses: {app: "https://qa.acme.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: acme-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
      - {id: AUTHZ, skill: idor, scope: "object access across users"}
"""


def _run_with_two_verdicts(isolated_dast):
    """A run armed against the stated spec, with one `dast check` verdict per floor row."""
    run_id = "2026-08-20_qa_deep_acme-web"
    isolated_dast.run("init")
    isolated_dast.add_target("acme-web", SPEC)
    isolated_dast.arm(run_id, "acme-web", tier="qa", env_rules="full")
    for check_id, status in (("AUTHN", "safe"), ("AUTHZ", "vuln")):
        isolated_dast.run(
            "check", "--run-id", run_id, "--target", "https://qa.acme.example.test",
            "--item", f"{check_id} probe", "--status", status, "--check-id", check_id)
    return run_id


def _configure_backup(monkeypatch, runtime, workspace, transport="serve restic --stdio"):
    """A runtime bound to a fake repository, so a test never depends on the operator's own config.

    Returned rather than mutated: the resolved settings are a frozen value, so the substitution is a
    replacement a caller passes on — which is also what stops one test's repository leaking into the
    next through a module attribute.
    """
    password_file = workspace.root / "restic-password"
    password_file.write_text("test-only-password\n", encoding="utf-8")
    monkeypatch.setattr(sync_runtime_mod.shutil, "which",
                        lambda name: "/usr/bin/restic" if name == "restic" else None)
    settings = dataclasses.replace(
        runtime.settings,
        backup_repo="rclone:remote:dast-backup",
        backup_password_file=str(password_file),
        backup_transport_args=transport,
        backup_transport_timeout="5m",
    )
    return dataclasses.replace(runtime, settings=settings), password_file


def _restic_stub(calls, snapshot_paths=("/original/dast/runtime",), backup_returncode=0,
                 snapshots_payload=None):
    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        subcommand = cmd[1] if len(cmd) > 1 else ""
        if subcommand == "cat":
            return Namespace(returncode=0, stdout="{}", stderr="")
        if subcommand == "backup":
            return Namespace(
                returncode=backup_returncode,
                stdout="" if backup_returncode else SUMMARY_LINE + "\n",
                stderr="restic backup exploded" if backup_returncode else "",
            )
        if subcommand == "snapshots":
            payload = snapshots_payload if snapshots_payload is not None else [
                {
                    "short_id": "abc123de",
                    "id": "abc123def456",
                    "time": "2026-07-30T04:37:05Z",
                    "paths": list(snapshot_paths),
                }
            ]
            return Namespace(returncode=0, stdout=json.dumps(payload), stderr="")
        return Namespace(returncode=0, stdout="", stderr="")

    return fake_run


def _commands(calls, subcommand):
    return [cmd for cmd in calls if len(cmd) > 1 and cmd[1] == subcommand]


@pytest.mark.integration
def test_sync_snapshots_the_tree_tags_the_run_and_confirms_it_landed(monkeypatch, isolated_dast, capsys):
    run_id = "2026-07-10_test_run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "evidence.txt").write_text("x", encoding="utf-8")
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")

    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_sync(Namespace(run=""), settings=runtime.settings)
    stdout = capsys.readouterr().out

    assert "durable backup: ok" in stdout
    assert "snapshot=abc123de" in stdout
    assert "files=51179" in stdout
    # The push's post-condition is the repository listing the new snapshot, not the exit code.
    assert "durable snapshot recorded: ok" in stdout

    backup_cmd = _commands(calls, "backup")[0]
    assert runtime.layout.history_dir in backup_cmd
    assert backup_cmd[backup_cmd.index("--exclude-file") + 1] == runtime.settings.backup_exclude_file
    assert backup_cmd[backup_cmd.index("--tag") + 1] == f"run:{run_id}"
    assert "--json" in backup_cmd, "the snapshot id the gate asserts on must come from machine output"
    # Transport tuning comes from config, never from this code — including the timeout, which is
    # raised above restic's 1-minute default so a backend latency spike cannot fail the gate.
    assert "rclone.args=serve restic --stdio" in backup_cmd
    assert "rclone.timeout=5m" in backup_cmd
    # A routine sync never re-reads the repository — that cost grows with history.
    assert not _commands(calls, "check")

    # The consistent DB snapshot is what becomes durable; the live WAL database is excluded.
    excludes = Path(runtime.settings.backup_exclude_file).read_text(encoding="utf-8")
    for pattern in (
            "history.db", "history.db-wal", "creds.json", ".triage_secret", ".runner-state"):
        assert pattern in excludes


@pytest.mark.integration
def test_terminal_sync_and_recovery_use_the_same_publication_tag(
        monkeypatch, isolated_dast):
    run_id = "2026-07-10_test_run"
    (isolated_dast.history_dir / "runs" / run_id).mkdir(parents=True)
    runtime = isolated_dast.load_runtime()
    runtime, _password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))
    publication_id = f"{run_id}:phase-8-publish:1"

    sync_runtime_mod.cmd_sync(
        Namespace(run=run_id, publication_id=publication_id), settings=runtime.settings)
    recorded, detail = sync_runtime_mod.publication_recorded(
        runtime.settings, publication_id)

    assert recorded is True and detail == ""
    backup = _commands(calls, "backup")[0]
    assert "publication:" + publication_id in backup
    listing = _commands(calls, "snapshots")[-1]
    assert listing[listing.index("--tag") + 1] == "publication:" + publication_id
    assert listing[listing.index("--path") + 1] == runtime.layout.history_dir


@pytest.mark.integration
def test_verify_backup_reads_contents_and_never_writes_a_snapshot(monkeypatch, isolated_dast, capsys):
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_verify_backup(Namespace(), settings=runtime.settings)
    stdout = capsys.readouterr().out

    assert "durable verify: ok (no errors found)" in stdout
    check_cmd = _commands(calls, "check")[0]
    assert any(argument.startswith("--read-data-subset") for argument in check_cmd)
    # Reading must not have the side effect of adding a snapshot.
    assert not _commands(calls, "backup")


@pytest.mark.integration
def test_sync_refuses_to_push_without_the_exclude_list(monkeypatch, isolated_dast, capsys):
    runtime = isolated_dast.load_runtime()
    runtime, _password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    # The exclude list is what keeps the live WAL database and the credentials store out of the
    # backup, so a missing one must stop the push rather than silently widen it.
    runtime = dataclasses.replace(
        runtime,
        settings=dataclasses.replace(
            runtime.settings, backup_exclude_file=str(isolated_dast.root / "absent-excludes.txt")))
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))
    unpin_engine_env(monkeypatch, "REQUIRE_DURABLE")

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_sync(Namespace(run=""), settings=runtime.settings)

    assert raised.value.code == 4
    assert "exclude list missing" in capsys.readouterr().out
    assert not _commands(calls, "backup")


@pytest.mark.integration
def test_sync_failure_fails_the_durability_gate(monkeypatch, isolated_dast, capsys):
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub([], backup_returncode=1))
    unpin_engine_env(monkeypatch, "REQUIRE_DURABLE")

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_sync(Namespace(run=""), settings=runtime.settings)

    assert raised.value.code == 4
    stdout = capsys.readouterr().out
    assert "DURABILITY GATE FAILED" in stdout
    assert "restic backup exploded" in stdout


@pytest.mark.integration
def test_the_gate_names_the_cause_when_the_repository_itself_is_healthy(monkeypatch, isolated_dast, capsys):
    """A push that fails on an unreadable path, with the repository opening fine.

    The classifying probe succeeds here and hands its fallback back unchanged, so the gate line carries
    whatever that fallback says — which is the one line an operator acts on.
    """
    runtime = isolated_dast.load_runtime()
    runtime, _password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    denied = "Lstat: lstat /runtime/runs/0316b2f0/artifacts: permission denied"

    def healthy_repository_unreadable_tree(cmd, **kwargs):
        if len(cmd) > 1 and cmd[1] == "backup":
            return Namespace(returncode=3, stdout="", stderr=denied)
        return Namespace(returncode=0, stdout="{}", stderr="")

    monkeypatch.setattr(
        sync_runtime_mod.subprocess, "run", healthy_repository_unreadable_tree)
    unpin_engine_env(monkeypatch, "REQUIRE_DURABLE")

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_sync(Namespace(run=""), settings=runtime.settings)

    assert raised.value.code == 4
    gate_line = next(line for line in capsys.readouterr().out.splitlines()
                     if line.startswith("DURABILITY GATE FAILED"))
    assert denied in gate_line, (
        f"the gate states no cause for a failure the repository is healthy for: {gate_line}")


@pytest.mark.integration
def test_sync_gate_names_an_unreachable_repository_without_probing_first(monkeypatch, isolated_dast, capsys):
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []

    def unreachable(cmd, **kwargs):
        calls.append(cmd)
        return Namespace(returncode=1, stdout="", stderr="Fatal: unable to open config file")

    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", unreachable)
    unpin_engine_env(monkeypatch, "REQUIRE_DURABLE")

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_sync(Namespace(run=""), settings=runtime.settings)

    assert raised.value.code == 4
    assert "repository unreachable" in capsys.readouterr().out
    # The classifying probe runs only AFTER the failure — a healthy sync must not pay for it.
    assert [cmd[1] for cmd in calls] == ["backup", "cat"]


@pytest.mark.integration
def test_restore_uses_stored_path_and_never_clobbers_newer_local(monkeypatch, isolated_dast):
    # A durable DB snapshot exists but no live DB — the fresh-box recovery case.
    (isolated_dast.history_dir / "history.db.snapshot").write_bytes(b"snapshot-bytes")

    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_restore(
        Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())

    restore_cmd = _commands(calls, "restore")[0]
    # Restoring by `snapshotID:subfolder` keeps recovery independent of the absolute path the
    # backup was taken from, so another machine/user can restore the same snapshot.
    assert restore_cmd[2] == "abc123def456:/original/dast/runtime"
    assert restore_cmd[restore_cmd.index("--target") + 1] == runtime.layout.history_dir
    assert restore_cmd[restore_cmd.index("--overwrite") + 1] == "if-newer"
    # The live DB is materialized from the consistent snapshot.
    assert (isolated_dast.history_dir / "history.db").read_bytes() == b"snapshot-bytes"
    # The gateway's account writes the same database.
    assert (isolated_dast.history_dir / "history.db").stat().st_mode & 0o060 == 0o060


@pytest.mark.integration
@pytest.mark.parametrize(("snapshot", "refused"), [(True, True), (False, False)])
def test_a_restore_that_leaves_verdicts_out_of_the_database_says_so_every_time(
        monkeypatch, isolated_dast, snapshot, refused):
    """A re-fold may refuse, or pass over the run because its folder holds no baseline."""
    from dastlib.store import indexing

    run_id = "2026-07-18_local-build_deep_camstack"
    if snapshot:
        sqlite3.connect(isolated_dast.history_dir / "history.db.snapshot").execute("VACUUM").connection.close()
    runtime = isolated_dast.load_runtime()
    runtime, _password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub([]))
    recorded = Path(runtime.layout.runs_dir) / run_id / "check_results.json"
    recorded.parent.mkdir(parents=True)
    recorded.write_text(json.dumps([{"item": "one"}]), encoding="utf-8")
    if refused:
        monkeypatch.setattr(indexing, "cmd_reindex", lambda *_args, **_kwargs: 1)

    for _attempt in range(2):
        restored = sync_runtime_mod.cmd_restore(Namespace(force=True, run=run_id, hydrate_run=""),
                                                settings=runtime.settings, history_db=runtime.history_db())
        assert restored.degraded


@pytest.mark.integration
def test_restore_hydrate_run_restores_only_that_run_and_leaves_the_db_alone(
        monkeypatch, isolated_dast, capsys):
    run_id = "2026-07-18_local-build_deep_camstack"
    # A durable DB snapshot is present: a full restore would materialize it, a partial one must not.
    (isolated_dast.history_dir / "history.db.snapshot").write_bytes(b"snapshot-bytes")
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_restore(
        Namespace(force=False, run="", hydrate_run=run_id), settings=runtime.settings, history_db=runtime.history_db())
    capsys.readouterr()

    sources = [cmd[2] for cmd in _commands(calls, "restore")]
    targets = [cmd[cmd.index("--target") + 1] for cmd in _commands(calls, "restore")]
    assert sources == [
        f"abc123def456:/original/dast/runtime/runs/{run_id}",
        f"abc123def456:/original/dast/runtime/reports/_runs/{run_id}",
    ]
    assert targets == [
        str(isolated_dast.history_dir / "runs" / run_id),
        str(isolated_dast.reports_dir / "_runs" / run_id),
    ]
    # Hydrating evidence says nothing about which DB state belongs with it, so history.db is untouched.
    assert not (isolated_dast.history_dir / "history.db").exists()


@pytest.mark.integration
def test_restore_selects_a_snapshot_of_this_tree_only(monkeypatch, isolated_dast, capsys):
    """One repository legitimately holds several installations' trees (a workstation and a gateway
    host). Without a path filter, "latest" could be another installation's tree and the restore would
    overwrite this one with it."""
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_restore(
        Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())
    capsys.readouterr()

    snapshots_cmd = _commands(calls, "snapshots")[0]
    assert snapshots_cmd[snapshots_cmd.index("--path") + 1] == runtime.layout.history_dir
    # And the restore is built on the id that filter resolved. Asking restic for `latest:` again
    # would re-resolve it against the WHOLE repository, discarding the filter at the only place it
    # decides anything: with another installation's tree as the repository-wide latest, the restore
    # either fails outright or — when the paths collide — overwrites this tree with that one.
    restore_source = _commands(calls, "restore")[0][2]
    assert restore_source.split(":", 1)[0] == "abc123def456"


@pytest.mark.integration
def test_restore_on_a_fresh_installation_is_not_a_durability_failure(monkeypatch, isolated_dast, capsys):
    """A first run on a new host has no snapshot of its own tree yet. Treating that as a gate failure
    would block every new installation's Phase 1."""
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls, snapshots_payload=[]))
    unpin_engine_env(monkeypatch, "REQUIRE_DURABLE")

    sync_runtime_mod.cmd_restore(
        Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())
    stdout = capsys.readouterr().out

    assert "nothing to restore" in stdout
    assert "DURABILITY GATE FAILED" not in stdout
    assert not _commands(calls, "restore"), "there is nothing to pull, so nothing must be written"


@pytest.mark.integration
def test_pre_restore_copies_are_pruned_with_their_sidecars(isolated_dast):
    """The obvious shell form of this prune (`ls -t <prefix>* | tail -n +N`) also matches the
    `-wal`/`-shm` sidecars a copy grows when opened, and then deletes the databases while keeping the
    sidecars. The engine does it by database, not by glob order."""
    runtime = isolated_dast.load_runtime()
    sync = sync_runtime_mod
    history = isolated_dast.history_dir
    stamps = ["20260101T000000", "20260102T000000", "20260103T000000", "20260104T000000"]
    for age, stamp in enumerate(stamps, start=1):
        database = history / f"history.db.pre-restore-{stamp}"
        database.write_bytes(b"copy")
        os.utime(database, (age, age))
        (history / f"history.db.pre-restore-{stamp}-wal").write_bytes(b"wal")
        (history / f"history.db.pre-restore-{stamp}-shm").write_bytes(b"shm")
    (history / "history.db.pre-restore-orphan-wal").write_bytes(b"orphan sidecar")

    sync._prune_pre_restore_copies(runtime.settings)

    kept = sorted(path.name for path in history.glob("history.db.pre-restore-*"))
    assert kept == [
        "history.db.pre-restore-20260103T000000",
        "history.db.pre-restore-20260103T000000-shm",
        "history.db.pre-restore-20260103T000000-wal",
        "history.db.pre-restore-20260104T000000",
        "history.db.pre-restore-20260104T000000-shm",
        "history.db.pre-restore-20260104T000000-wal",
    ], "the two newest DATABASES survive with their sidecars; older ones and orphan sidecars go"


@pytest.mark.integration
def test_restore_refuses_to_guess_which_stored_tree_a_directory_came_from(monkeypatch, isolated_dast):
    """Two local trees must never both be handed the same stored path — that would overwrite one
    with the other's contents."""
    sync = sync_runtime_mod
    snapshot = {"paths": ["/original/dast/runtime"]}

    pairs, unmatched = sync._restore_plan(snapshot, ["/local/runtime", "/local/elsewhere/reports"])

    assert pairs == [("/original/dast/runtime", "/local/runtime")]
    assert unmatched == ["/local/elsewhere/reports"]

    # One stored path and one local directory is unambiguous, so a renamed location still restores.
    pairs, unmatched = sync._restore_plan(snapshot, ["/local/renamed-tree"])
    assert pairs == [("/original/dast/runtime", "/local/renamed-tree")]
    assert unmatched == []


@pytest.mark.integration
def test_restore_refuses_to_roll_back_a_run_in_progress(monkeypatch, isolated_dast, capsys):
    run_id = "2026-07-30_live_run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "check_results.json").write_text(json.dumps([{"item": "a"}, {"item": "b"}]), encoding="utf-8")
    (run_dir / "run-state.json").write_text(json.dumps({"lifecycle": "running"}), encoding="utf-8")
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")

    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_restore(
            Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())

    assert raised.value.code == 5
    assert "restore REFUSED" in capsys.readouterr().out
    assert not _commands(calls, "restore"), "a refused restore must not touch the local tree"


@pytest.mark.integration
def test_a_run_folder_with_no_recorded_state_refuses_rather_than_assuming_it_is_over(
        monkeypatch, isolated_dast, capsys):
    """`kernel.jdump` truncates before it writes, so a reader genuinely can find a run's state absent
    or half-written while that run is live. Reading that as finished is what would let a restore roll
    the database out from under it, so the unreadable case refuses and the message names the repair.
    """
    run_id = "3e22209dddc1ece188b51440b6c4b43d"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "check_results.json").write_text(json.dumps([{"item": "a"}]), encoding="utf-8")
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")

    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    with pytest.raises(SystemExit) as raised:
        sync_runtime_mod.cmd_restore(
            Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())

    assert raised.value.code == 5
    assert "workflow-finalize" in capsys.readouterr().out, "the refusal names the repair"
    assert not _commands(calls, "restore")


#: Stated here rather than derived from `DastRunState.terminal`, which is the predicate
#: `_run_in_progress` asks: deriving the cases from it would make a state dropping out of that set
#: REMOVE a case instead of failing one, and a narrowing is exactly the break this guards. The
#: companion case below holds the two lists equal, so a state the engine gains is still caught.
ENDED_LIFECYCLES = ["succeeded", "completed_with_degradation", "failed_with_partial_results", "failed", "stopped"]


@pytest.mark.integration
def test_every_ended_lifecycle_this_engine_can_report_frees_the_next_run(isolated_dast):
    """The cases below name the ended states by hand so a narrowing of `terminal` reddens rather than
    silently shrinks them. This is what keeps that hand list from going stale instead: a state the
    engine gains, or loses, lands here."""
    assert [state.value for state in DastRunState if state.terminal] == ENDED_LIFECYCLES


@pytest.mark.integration
@pytest.mark.parametrize("lifecycle", ENDED_LIFECYCLES)
def test_a_run_that_ended_does_not_refuse_the_next_run_s_restore(
        monkeypatch, isolated_dast, capsys, lifecycle):
    """`.current_run` still names the previous run when a new one reaches Phase 1, so whether that
    restore happens at all turns on telling an ended run from a live one. A run ends in more ways
    than succeeding — it can fail, be stopped, finish degraded or deliver partial results — and every
    one of them frees the next run's Phase 1.

    Taken from the vocabulary rather than listed, because a hand-written list is silently green about
    the states it omits, and a state the engine gains arrives here with it.
    """
    run_id = "8d9acf6a4b40c7600423734cf9c132d2"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "check_results.json").write_text(json.dumps([{"item": "a"}]), encoding="utf-8")
    (run_dir / "run-state.json").write_text(
        json.dumps({"audit_done": False, "lifecycle": lifecycle}), encoding="utf-8")
    (isolated_dast.history_dir / ".current_run").write_text(run_id, encoding="utf-8")

    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_restore(
        Namespace(force=False, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())

    assert "restore REFUSED" not in capsys.readouterr().out
    assert _commands(calls, "restore"), "Phase 1 must restore once the previous run has ended"


@pytest.mark.integration
def test_a_forced_restore_refolds_the_verdicts_the_snapshot_predates(monkeypatch, isolated_dast):
    """`--force` restore rolls the DB back to a snapshot older than the live run, and the refusal
    message it overrides promises the run's verdicts are re-folded from its run directory
    afterwards. That re-fold is the only thing standing between a forced restore and a DB the
    operator cannot tell is short: the runs are on disk, the verdicts are not in the index.
    """
    run_id = _run_with_two_verdicts(isolated_dast)

    # The snapshot holds the empty database `init` made, so its CONTENT predates the run's verdicts —
    # and it is stamped newer than the live DB, which is what a just-restored snapshot looks like and
    # what the materialise step requires before it will apply one.
    runtime = isolated_dast.load_runtime()
    snapshot = Path(str(isolated_dast.db_path) + ".snapshot")
    shutil.copy2(isolated_dast.db_path, snapshot)
    os.utime(snapshot, (time.time() + 10, time.time() + 10))

    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub([]))

    restored = sync_runtime_mod.cmd_restore(
        Namespace(force=True, run="", hydrate_run=""), settings=runtime.settings, history_db=runtime.history_db())

    assert not restored.degraded
    assert isolated_dast.db_rows(
        "SELECT COUNT(*) FROM check_results WHERE run_id=?", (run_id,)
    ) == [(2,)]


@pytest.mark.integration
def test_reset_never_touches_the_durable_repository(monkeypatch, isolated_dast, capsys):
    _run_with_two_verdicts(isolated_dast)
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)
    calls = []
    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", _restic_stub(calls))

    sync_runtime_mod.cmd_reset(
        Namespace(yes=True, keep_reports=False), settings=runtime.settings, history_db=runtime.history_db(),
                               dashboard=lambda: None)
    stdout = capsys.readouterr().out

    assert "local reset done:" in stdout
    assert "durable repository UNTOUCHED" in stdout
    # A versioned backup a local command can destroy is not a backup: reset has no remote side.
    assert calls == []
    assert not list((isolated_dast.history_dir / "runs").iterdir())


@pytest.mark.integration
def test_reset_keep_reports_preserves_locally_rendered_reports(monkeypatch, isolated_dast, capsys):
    isolated_dast.run("init")
    report = isolated_dast.reports_dir / "camstack" / "finding.html"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("<html>keep me</html>", encoding="utf-8")
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)

    sync_runtime_mod.cmd_reset(
        Namespace(yes=True, keep_reports=True), settings=runtime.settings, history_db=runtime.history_db(),
                               dashboard=lambda: None)
    stdout = capsys.readouterr().out

    assert "reports/ kept" in stdout
    assert report.exists(), "reset --keep-reports must not delete locally-rendered reports"


@pytest.mark.integration
def test_reset_default_rebuilds_local_reports(monkeypatch, isolated_dast, capsys):
    isolated_dast.run("init")
    report = isolated_dast.reports_dir / "camstack" / "finding.html"
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text("<html>stale</html>", encoding="utf-8")
    runtime = isolated_dast.load_runtime()
    runtime, password_file = _configure_backup(monkeypatch, runtime, isolated_dast)

    sync_runtime_mod.cmd_reset(
        Namespace(yes=True, keep_reports=False), settings=runtime.settings, history_db=runtime.history_db(),
                               dashboard=lambda: None)
    stdout = capsys.readouterr().out

    assert "reports/ rebuilt" in stdout
    assert not report.exists()


@pytest.mark.integration
def test_a_failed_restore_fails_the_durability_gate(monkeypatch, isolated_dast, capsys):
    """A restore that could not read the repository may not read as a restore that had nothing to do.

    The two are one line apart in `cmd_restore` and they mean opposite things: `tree_is_new` is a fresh
    installation's Phase 1 and returns quietly, while a repository that answered with an error leaves the
    local tree unpopulated. Without the gate the caller's validate-every-step discipline sees exit 0 and
    the run proceeds against evidence that was never restored.
    """
    runtime, _password_file = _configure_backup(monkeypatch, isolated_dast.load_runtime(), isolated_dast)
    calls = []

    def unreadable(cmd, **kwargs):
        calls.append(cmd)
        return Namespace(returncode=1, stdout="", stderr="repository handshake failed")

    monkeypatch.setattr(sync_runtime_mod.subprocess, "run", unreadable)

    with pytest.raises(SystemExit) as gate:
        sync_runtime_mod.cmd_restore(
            Namespace(force=False, run="", hydrate_run=""),
            settings=runtime.settings, history_db=runtime.history_db())

    assert gate.value.code == 4
    assert "DURABILITY GATE FAILED" in capsys.readouterr().out


@pytest.mark.integration
def test_hydrating_one_run_refuses_when_no_stored_path_maps_to_the_local_tree(monkeypatch, isolated_dast, capsys):
    """Restoring one run into a tree the snapshot does not name would guess which stored path it came
    from, and a wrong guess writes another installation's run into this one."""
    runtime, _password_file = _configure_backup(monkeypatch, isolated_dast.load_runtime(), isolated_dast)
    calls = []
    monkeypatch.setattr(
        sync_runtime_mod.subprocess, "run",
        # TWO stored paths, neither named after the local tree: one stored path and one local directory
        # is the unambiguous case `_restore_plan` pairs deliberately, so a single path would restore
        # rather than refuse. With two, mapping falls to the trailing directory name and finds none.
        _restic_stub(calls, snapshot_paths=("/another/installation/elsewhere", "/another/installation/reports")))

    with pytest.raises(SystemExit) as gate:
        sync_runtime_mod.cmd_restore(
            Namespace(force=False, run="", hydrate_run="2026-06-22_qa_light"),
            settings=runtime.settings, history_db=runtime.history_db())

    stdout = capsys.readouterr().out
    assert "refusing to guess" in stdout
    assert not _commands(calls, "restore"), "a refusal to map must not write into the local tree"
    # And it fails the step rather than returning quietly: a hydrate that restored nothing must not
    # read as a hydrate that succeeded.
    assert gate.value.code == 4
