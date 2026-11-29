"""Behavioural tests for the review gate."""

from __future__ import annotations

import grp
import importlib.util
import io
import os
import pwd
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

ROOT = Path(__file__).resolve().parent.parent
GATE = ROOT / ".sdlc" / "gate.py"


def _gate(path=GATE):
    spec = importlib.util.spec_from_file_location("sdlc_gate", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class GateRun(NamedTuple):
    exit_code: int
    stderr: str
    marker_left: bool


def _run_gate(record_body: str, *, marker_present: bool, monkeypatch, capsys, work: Path) -> GateRun:
    """Drive the gate with every location it writes to inside `work`.

    `work` is the case's own temporary directory rather than a fixed path under `.sdlc/work/`: a fixed
    one would let concurrent cases read or remove each other's records.
    """
    gate = _gate()
    records = work / "records"
    records.mkdir(parents=True, exist_ok=True)
    changed = ["dast/engine/dastlib/secret_scrub.py"]
    monkeypatch.setattr(gate, "changed_paths", lambda: changed)
    # Both halves of the executing-run check read from here — the spool under `runs/` and the
    # session-scoped pointer beside it — so pointing it at the temporary tree is what keeps these
    # cases off the developer's real run directory.
    monkeypatch.setattr(gate, "RUNTIME_DIR", work)
    monkeypatch.setattr(gate, "RECORDS", records)
    # A refusal names the record relative to the repository root, so the root a record is addressed
    # against moves with it. `SCOPE` is resolved at import and still names the real routing table.
    monkeypatch.setattr(gate, "ROOT", work)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"session_id": "test"}'))
    signature = gate.signature(changed)
    (records / f"{signature}.md").write_text(
        record_body.replace("<SIGNATURE>", signature), encoding="utf-8"
    )
    key = gate.grace_key(changed)
    if marker_present:
        gate.claim_grace(key)
    try:
        gate.main()
        exit_code = 0
    except SystemExit as exc:
        exit_code = exc.code
    return GateRun(exit_code, capsys.readouterr().err, gate.grace_marker(key).exists())


def test_a_path_routes_to_the_first_rule_that_matches_it():
    """Order is the routing: a specific rule above a directory rule takes the files the directory would."""
    gate = _gate()

    def rule(part, *paths):
        return gate.Rule(part=part, paths=paths, reviewers=(part,), criticality=("support",), note="")

    rules = [
        rule("scrubber", "dast/engine/dastlib/secret_scrub.py"),
        rule("engine", "dast/engine/**"),
        rule("markdown", "docs/*.md"),
    ]

    assert gate.route("dast/engine/dastlib/secret_scrub.py", rules).part == "scrubber"
    assert gate.route("dast/engine/dastlib/kernel.py", rules).part == "engine"
    assert gate.route("docs/index.md", rules).part == "markdown"
    assert gate.route("docs/index.txt", rules) is None


def test_signature_changes_when_file_content_changes(tmp_path, monkeypatch):
    gate = _gate()
    # `signature` resolves each path against the repository root, so the probe is made to live under a
    # root of this case's own rather than being written into the developer's checkout.
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    probe = tmp_path / "probe.txt"

    probe.write_text("one", encoding="utf-8")
    first = gate.signature(["probe.txt"])
    probe.write_text("two", encoding="utf-8")

    assert gate.signature(["probe.txt"]) != first


def test_linked_gate_requires_review_in_the_dependent_repository(tmp_path, monkeypatch, capsys):
    layer = tmp_path / ".sdlc"
    (layer / "architecture").mkdir(parents=True)
    (layer / "gate.py").symlink_to(GATE)
    (layer / "architecture" / "scope.yaml").symlink_to(ROOT / ".sdlc/architecture/scope.yaml")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    target = tmp_path / "dast/targets/example/target.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("name: Example\n")
    gate = _gate(layer / "gate.py")
    monkeypatch.setattr(sys, "stdin", io.StringIO('{}'))

    with pytest.raises(SystemExit) as stopped:
        gate.main()

    assert stopped.value.code == 2
    assert "dast/targets/example/target.yaml" in capsys.readouterr().err
    assert layer / "work/records" == gate.RECORDS


def test_submodule_pin_changes_invalidate_parent_review(tmp_path, monkeypatch):
    def git(root, *args):
        return subprocess.run(
            ["git", "-C", str(root), "-c", "user.name=Review Test",
             "-c", "user.email=review@example.test", *args],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    git(tmp_path, "init", "-q")
    child = tmp_path / "engine"
    child.mkdir()
    git(child, "init", "-q")
    source = child / "source.txt"
    source.write_text("first")
    git(child, "add", "source.txt")
    git(child, "commit", "-qm", "First revision")
    git(tmp_path, "add", "engine")
    gate = _gate()
    monkeypatch.setattr(gate, "ROOT", tmp_path)
    first = gate.signature(["engine"])

    source.write_text("second")
    with pytest.raises(RuntimeError, match="review and commit changes in submodule"):
        gate.signature(["engine"])
    git(child, "commit", "-qam", "Second revision")
    assert gate.signature(["engine"]) != first
    unstaged = gate.signature(["engine"])
    git(tmp_path, "add", "engine")
    assert gate.signature(["engine"]) != unstaged


def test_collapsed_untracked_directory_is_rejected(monkeypatch):
    gate = _gate()
    fake = type("Result", (), {"stdout": "?? .sdlc/\n"})()
    monkeypatch.setattr(gate.subprocess, "run", lambda *args, **kwargs: fake)

    try:
        gate.changed_paths()
    except RuntimeError as exc:
        assert "--untracked-files=all" in str(exc)
    else:
        raise AssertionError("a directory entry was accepted as a reviewable file")


def test_outstanding_review_gets_one_grace_turn_then_blocks(monkeypatch, capsys, tmp_path):
    record = "---\ncovers_signature: <SIGNATURE>\nverdict: in-review\n---\n"

    first = _run_gate(record, marker_present=False, monkeypatch=monkeypatch, capsys=capsys, work=tmp_path)
    second = _run_gate(record, marker_present=True, monkeypatch=monkeypatch, capsys=capsys, work=tmp_path)

    assert first.exit_code == 0
    assert "grace" in first.stderr
    assert second.exit_code == 2
    assert "blocked" in second.stderr


def test_unreadable_review_record_blocks(monkeypatch, capsys, tmp_path):
    run = _run_gate(
        "---\ncovers_signature: <SIGNATURE>\n---\n",
        marker_present=False,
        monkeypatch=monkeypatch,
        capsys=capsys,
        work=tmp_path,
    )

    assert run.exit_code == 2
    assert "verdict" in run.stderr


def test_concluded_review_clears_grace_marker(monkeypatch, capsys, tmp_path):
    record = "---\ncovers_signature: <SIGNATURE>\nverdict: clean\n---\n"

    run = _run_gate(record, marker_present=True, monkeypatch=monkeypatch, capsys=capsys, work=tmp_path)

    assert run.exit_code == 0
    assert not run.marker_left


def _raise_permission_denied(*_args, **_kwargs):
    """`os.listdir` on a directory the account cannot read — the condition, without needing a uid."""
    raise PermissionError(13, "Permission denied")


def test_a_published_run_stands_the_gate_down_before_it_arms_itself(tmp_path, monkeypatch):
    """The window this predicate exists for: a gateway run is live from the moment it is published to
    the spool, before reaching `snapshot`, which writes the pointer. Asked only about
    the pointer, the gate fires in the middle of a scan and sends that scan off to review code."""
    gate = _gate()
    sys.path.insert(0, str(ROOT / "dast" / "engine"))
    from dastlib import host_run_spool as spool

    monkeypatch.setattr(gate, "RUNTIME_DIR", tmp_path)
    run_id = "a" * 32
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    spool.write_launch_request(str(runs_dir), run_id, target="sample-target", created_at="2025-01-01T00:00:00Z")

    assert run_id in gate.executing_run()

    spool.write_exit_status(str(runs_dir), run_id, 0)

    assert gate.executing_run() == ""


def test_only_the_session_that_armed_a_run_is_spared(tmp_path, monkeypatch):
    """An interactive run has no spool entry, so the pointer `snapshot` writes is what identifies it —
    and it is keyed by session, so one left behind by a session that died cannot stand the gate down
    for everyone who comes after."""
    gate = _gate()
    sys.path.insert(0, str(ROOT / "dast" / "engine"))
    from dastlib import current_run

    monkeypatch.setattr(gate, "RUNTIME_DIR", tmp_path)
    (tmp_path / "runs").mkdir()
    current_run.write(str(tmp_path), "b" * 32, session="session-one")

    assert "b" * 32 in gate.executing_run("session-one")
    assert gate.executing_run("session-two") == ""
    assert gate.executing_run("") == ""


def test_a_spool_it_cannot_read_blocks_rather_than_skipping_review(tmp_path, monkeypatch, capsys):
    """`None` for both "no run" and "cannot look" made a session with stale group membership skip
    review silently, for as long as the permission held — and a Stop hook that exits 0 shows no
    stderr, so nothing said so."""
    gate = _gate()
    sys.path.insert(0, str(ROOT / "dast" / "engine"))
    from dastlib import host_run_spool as spool

    monkeypatch.setattr(gate, "RUNTIME_DIR", tmp_path)
    (tmp_path / "runs").mkdir()
    monkeypatch.setattr(gate, "changed_paths", lambda: ["dast/engine/dastlib/secret_scrub.py"])
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"session_id": "no-run-here"}'))
    monkeypatch.setattr(spool.os, "listdir", _raise_permission_denied)

    try:
        gate.main()
    except SystemExit as exc:
        assert exc.code == 2
        assert "cannot be listed" in capsys.readouterr().err
    else:
        raise AssertionError("an unreadable spool let the session end with no review")


def test_the_refusal_names_the_repair_that_applies(tmp_path, monkeypatch, capsys):
    """Three states raise the same `PermissionError` and are repaired differently. A session started
    before its account was granted the owning group is repaired by restarting it; an account never
    granted the group, by granting it. Told to grant access that already exists, an operator changes
    the directory and the session still cannot read it.

    The third state is the one that keeps the advice honest: a session that already holds the group and
    is refused for some other reason — a `2700` directory, an ACL — must not be told to restart.
    """
    gate = _gate()
    runs = tmp_path / "runs"
    runs.mkdir()
    account = pwd.getpwuid(os.getuid()).pw_name
    unheld_gid = max(os.getgroups()) + 1
    held_gid = os.getgroups()[0]

    def refuse(owning_group):
        monkeypatch.setattr(gate.grp, "getgrgid", lambda _gid: owning_group)
        with pytest.raises(SystemExit):
            gate.refuse_for_unreadable_spool(gate.SpoolUnreadable("cannot be listed", runs))
        return capsys.readouterr().err

    granted_after_this_session_started = grp.struct_group(("spool-like", "x", unheld_gid, [account]))
    assert "Restart the session" in refuse(granted_after_this_session_started)

    never_granted = grp.struct_group(("spool-like", "x", unheld_gid, []))
    assert "needs read access" in refuse(never_granted)

    already_held = grp.struct_group(("spool-like", "x", held_gid, [account]))
    assert "needs read access" in refuse(already_held)


def test_the_session_that_armed_a_run_stands_down_even_with_an_unreadable_spool(tmp_path, monkeypatch):
    """The arm that answers for work this session would lose is read first, and without the spool."""
    gate = _gate()
    sys.path.insert(0, str(ROOT / "dast" / "engine"))
    from dastlib import current_run, host_run_spool as spool

    monkeypatch.setattr(gate, "RUNTIME_DIR", tmp_path)
    (tmp_path / "runs").mkdir()
    current_run.write(str(tmp_path), "b" * 32, session="session-1")
    monkeypatch.setattr(spool.os, "listdir", _raise_permission_denied)

    assert "b" * 32 in gate.executing_run("session-1")


def test_a_concluded_review_ends_the_session_even_with_an_unreadable_spool(tmp_path, monkeypatch, capsys):
    """The spool answers one question: may the review demand be waived. A session whose change is
    already reviewed is not asking it — and refusing there is a state the session cannot leave, since
    the record that would release it is the one it already wrote."""
    gate = _gate()
    sys.path.insert(0, str(ROOT / "dast" / "engine"))
    from dastlib import host_run_spool as spool

    records = tmp_path / "records"
    records.mkdir(parents=True)
    changed = ["dast/engine/dastlib/secret_scrub.py"]
    monkeypatch.setattr(gate, "changed_paths", lambda: changed)
    monkeypatch.setattr(gate, "RUNTIME_DIR", tmp_path)
    monkeypatch.setattr(gate, "RECORDS", records)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"session_id": "reviewed"}'))
    (tmp_path / "runs").mkdir()
    monkeypatch.setattr(spool.os, "listdir", _raise_permission_denied)
    signature = gate.signature(changed)
    (records / f"{signature}.md").write_text(
        f"---\ncovers_signature: {signature}\nverdict: findings-addressed\n---\n", encoding="utf-8"
    )

    try:
        gate.main()
        exit_code = 0
    except SystemExit as exc:
        exit_code = exc.code

    assert exit_code == 0
    assert "cannot be listed" not in capsys.readouterr().err
