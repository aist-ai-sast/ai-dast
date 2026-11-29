"""No collection or sync step carries a wall-clock cap that ordinary large work can exceed.

Every step here shells out to work whose duration follows the size of its input — a fetch of a
repository with years of history, a diff between two builds, a VPN handshake. A cap tuned to what
that took on a small input fires on a large one, and each of these call sites answers a fired cap
the same way it answers "nothing found": an empty string, `None`, `ok: False`. So the failure
arrives as a wrong result rather than as an error — a stand ruled unresolvable, a pin that never
lands, a run that reports no source change.

Each case runs the real operation against a real local repository while every cap below an hour is
refused, so a tuned figure reintroduced at any of these call sites fails here.
"""

import subprocess
import types

import pytest
from dastlib import (
    change_intelligence as change_intelligence_mod,
    kernel as kernel_mod,
    source_pin as source_pin_mod,
)
from dastlib.integration_contract import DastTrigger
from dastlib.run import connection as connection_mod, snapshot_runtime as snapshot_mod
from dastlib.stand_selection import LocalGitHistory

#: Above any figure a tuned budget would carry, far below the backstop itself, so the guard
#: separates "bounded only against a hang" from "budgeted for the work".
TUNED_CAP_CEILING = 60 * 60


def _git(*args, cwd):
    result = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True)
    assert result.returncode == 0, f"git {' '.join(args)}: {result.stderr}"
    return result.stdout.strip()


@pytest.fixture
def repository(tmp_path):
    """A bare origin and a clone tracking it, so a fetch and a pull run for real with no network."""
    # The clone sits under the sources root, where the engine resolves a logical repo name to a directory.
    origin, clone = tmp_path / "origin.git", tmp_path / "source-target" / "clone"
    (tmp_path / "source-target").mkdir()
    _git("init", "--bare", "-q", "-b", "main", str(origin), cwd=tmp_path)
    _git("clone", "-q", str(origin), str(clone), cwd=tmp_path)
    _git("config", "user.email", "t@example.invalid", cwd=clone)
    _git("config", "user.name", "t", cwd=clone)
    (clone / "f.txt").write_text("one\n", encoding="utf-8")
    _git("add", "f.txt", cwd=clone)
    _git("commit", "-q", "-m", "one", cwd=clone)
    _git("push", "-q", "origin", "main", cwd=clone)
    return types.SimpleNamespace(
        origin=origin, path=clone, head=_git("rev-parse", "HEAD", cwd=clone))


@pytest.fixture
def refuse_a_tuned_cap(monkeypatch):
    """Every command run under this reaches its subprocess only if its cap is a hang backstop."""
    real_run = subprocess.run

    def guarded(command, **kwargs):
        cap = kwargs.get("timeout")
        if cap is not None and cap < TUNED_CAP_CEILING:
            raise subprocess.TimeoutExpired(command, cap)
        return real_run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded)


def test_a_probe_answers_a_slow_command_with_its_output(repository, refuse_a_tuned_cap):
    """`kernel.sh` is the engine's default way to ask git something, and the call sites that stopped
    naming a cap of their own — the mirror fetch before stand resolution, the pin's `fetch --all`,
    the source-driven branch read — all inherit this one."""
    assert kernel_mod.sh(["git", "-C", str(repository.path), "rev-parse", "HEAD"]) == repository.head


def test_change_analysis_reads_a_slow_repository_instead_of_reporting_no_change(
        repository, refuse_a_tuned_cap):
    """This diff spans two builds of a large repository. Empty here is "nothing changed", which is
    what steers a run's extra checks."""
    assert change_intelligence_mod._git_stdout(
        str(repository.path), ["rev-parse", "HEAD"]) == repository.head


def test_stand_resolution_resolves_a_trigger_against_a_slow_mirror(repository, refuse_a_tuned_cap):
    """`None` from this history is COMMIT_RESOLUTION_FAILED — a valid stand ruled out of the run."""
    resolution = LocalGitHistory({"app": repository.path}).resolve_trigger(
        DastTrigger("app", "GIT_HASH", repository.head), resolved_at="2026-08-24T00:00:00Z")

    assert resolution is not None and resolution.resolved_commit == repository.head


def test_the_source_pin_fetches_a_slow_repository_before_reading_its_branch_tip(
        repository, refuse_a_tuned_cap):
    """A fetch that fails here refuses the pin outright, so the run has no commit to attribute
    findings to."""
    pinned = source_pin_mod._resolve_branch_tip(
        types.SimpleNamespace(name="t"), {}, str(repository.path), "app",
        branch="main", checkout=False)

    assert pinned.commit == repository.head


def test_the_sync_check_pulls_a_slow_repository_instead_of_calling_it_out_of_sync(
        repository, refuse_a_tuned_cap):
    """A failed pull is a blocking sync issue to the orchestrator, which is the wrong verdict when
    the pull was merely long."""
    result = snapshot_mod.assert_synced(
        "app", "main", project_root=str(repository.path.parent.parent), repos={"app": "clone"})

    assert result.ok is True, result.reason


def test_raising_the_run_connection_waits_for_a_slow_handshake(monkeypatch, refuse_a_tuned_cap):
    """`ok: False` is a blocker that stops the run, and a VPN handshake is exactly the operation
    whose duration nobody can predict."""
    monkeypatch.setitem(connection_mod.COMMANDS, "protonvpn",
                        {"up": ("git", "--version"), "down": ()})

    assert connection_mod.raise_connection("protonvpn")["ok"] is True
