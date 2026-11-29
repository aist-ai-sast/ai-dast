"""Whether a run is allowed to start on a host whose durable push would fail.

The push walks the runtime tree in one pass, so one entry it cannot read fails every push the run makes.
A run learned that at its first push and paid for it: the wave barrier ended the run, and the verdicts it
had already recorded were never verified, written up or handed to the integrator. These cases drive the
rows `dast selftest` fails the run on — one per row, because the rows are independently revertible and a
single integration case through the CLI leaves the others unexercised.

The fault direction is staged through the named predicates (`readable`, `held_groups`, `account_groups`)
rather than through file modes alone, because root reads a mode-000 file: a mode-staged case does not
execute on a root runner, which is what CI is.
"""

import os

import pytest
from dastlib.store import sync_runtime as sync_runtime_mod


def _rows(settings):
    return dict((label, (passed, detail))
                for label, passed, detail in sync_runtime_mod.durable_push_readiness(settings))


EXCLUDES = "durable exclude list readable"
READABLE = "durable tree readable by this process"
GROUPS = "runtime tree's own groups held by this process"


@pytest.fixture(autouse=True)
def _strict_gate(monkeypatch):
    """The push required, which is the engine's own default and what makes these rows fail the run.

    Pinned rather than inherited: a box that exports the soft skip would pass every row here and the
    cases would assert nothing.
    """
    monkeypatch.setenv("DAST_REQUIRE_DURABLE", "1")


def _run_tree(isolated_dast, name="2026-08-25_qa_deep_probe-target"):
    run_dir = isolated_dast.history_dir / "runs" / name
    run_dir.mkdir(parents=True)
    return run_dir


def test_a_file_this_process_cannot_read_fails_the_readability_row(isolated_dast, monkeypatch):
    """Unreadable files prevent durable push just as unreadable directories do.

    Preflight must identify the obstruction before the run relies on a successful backup.
    """
    settings = isolated_dast.load_runtime().settings
    opaque = _run_tree(isolated_dast) / "captured-response.txt"
    opaque.write_text("evidence", encoding="utf-8")

    assert _rows(settings)[READABLE][0] is True, "a readable tree was reported as a fault"

    monkeypatch.setattr(sync_runtime_mod, "readable", lambda path: str(path) != str(opaque))
    passed, detail = _rows(settings)[READABLE]

    assert passed is False
    assert str(opaque) in detail


def test_the_readability_row_reads_the_real_filesystem(isolated_dast):
    """The seam above is a lever for the cases, not the behaviour: the row must answer from the actual
    mode. Skipped where the process can read anything, which is the one host that cannot stage it."""
    if os.geteuid() == 0:
        pytest.skip("root reads a 0000 file, so this host cannot stage the fault")
    settings = isolated_dast.load_runtime().settings
    opaque = _run_tree(isolated_dast) / "captured-response.txt"
    opaque.write_text("evidence", encoding="utf-8")
    opaque.chmod(0o000)
    try:
        passed, detail = _rows(settings)[READABLE]
    finally:
        opaque.chmod(0o600)

    assert passed is False
    assert str(opaque) in detail


def test_an_excluded_unreadable_entry_is_not_a_fault(isolated_dast, monkeypatch):
    """The exclusion list is honoured, or the check reports the healthy state as broken: the gateway's own
    `.deployment` is unreadable to this account by design and excluded by design."""
    settings = isolated_dast.load_runtime().settings
    excluded = isolated_dast.history_dir / ".deployment"
    excluded.mkdir()
    hidden = excluded / "state.json"
    hidden.write_text("{}", encoding="utf-8")

    monkeypatch.setattr(sync_runtime_mod, "readable", lambda _path: False)

    assert _rows(settings)[READABLE][0] is True


def test_a_symlink_is_not_read_at_all(isolated_dast):
    """The push archives a link rather than reading through it, so a dangling one is no fault of the
    tree's — and reading through it here would hold every run and every deploy on it."""
    settings = isolated_dast.load_runtime().settings
    dangling = _run_tree(isolated_dast) / "evidence.txt"
    dangling.symlink_to(isolated_dast.history_dir / "nothing-here")

    assert _rows(settings)[READABLE][0] is True


def test_a_missing_exclude_list_fails_its_own_row_rather_than_the_tree_s(isolated_dast, monkeypatch):
    """`cmd_sync` refuses the push outright without the exclusion list, so the preflight owes a row for it.

    Its own row, because the same absent file empties the pattern set: without one, the readability row
    starts reporting the paths that list covers — `.deployment`, unreadable by design — as the fault, and
    the real cause is named nowhere.
    """
    import dataclasses

    runtime = isolated_dast.load_runtime()
    settings = dataclasses.replace(
        runtime.settings, backup_exclude_file=str(isolated_dast.root / "no-such-excludes.txt"))
    excluded = isolated_dast.history_dir / ".deployment"
    excluded.mkdir()
    (excluded / "state.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(sync_runtime_mod, "readable", lambda _path: False)

    rows = _rows(settings)

    passed, detail = rows[EXCLUDES]
    assert passed is False
    assert "no-such-excludes.txt" in detail
    assert _rows(runtime.settings)[EXCLUDES][0] is True, "the configured list was reported as missing"


def test_a_tree_group_this_process_does_not_hold_fails_its_own_row(isolated_dast, monkeypatch):
    """The fault the tree's own permissions cannot show, and the one an operator hits most.

    An account added to the run group keeps the group set its live session started with, so the paths that
    group grants stay unreadable while `id` on paper says otherwise. Asserted in three directions: with the
    real readers on a healthy tree, with the group held, and with it missing — a row that never fails
    refuses nothing, and one that always fails refuses every run on a healthy host.
    """
    settings = isolated_dast.load_runtime().settings
    tree_group = os.stat(settings.layout.history_dir).st_gid

    assert _rows(settings)[GROUPS][0] is True, "a healthy tree was refused by the real group readers"

    monkeypatch.setattr(sync_runtime_mod, "account_groups", lambda: ({tree_group}, "operator"))
    monkeypatch.setattr(sync_runtime_mod, "held_groups", lambda: {tree_group})
    assert _rows(settings)[GROUPS][0] is True, "a process holding the tree's group was refused"

    monkeypatch.setattr(sync_runtime_mod, "held_groups", lambda: {987654})
    passed, detail = _rows(settings)[GROUPS]

    assert passed is False
    assert "open a new session" in detail


def test_a_group_the_account_is_not_in_is_left_to_the_readability_row(isolated_dast, monkeypatch):
    """A group the account was never added to is not answered by re-opening a session, so this row stays
    silent and the readability row names the paths whose group has to change instead."""
    settings = isolated_dast.load_runtime().settings

    monkeypatch.setattr(sync_runtime_mod, "account_groups", lambda: (set(), "operator"))
    monkeypatch.setattr(sync_runtime_mod, "held_groups", lambda: {987654})

    assert _rows(settings)[GROUPS][0] is True


def test_selftest_refuses_a_process_addressing_a_runtime_tree_that_does_not_exist(isolated_dast):
    """`cmd_sync` refuses when there is nothing to back up; the preflight has to agree, and say so.

    Driven through the CLI rather than the function, because the readiness rows are computed by
    `cmd_selftest` and it arms a pointer inside that tree: computed after arming, this row could not print
    at all — the command raised instead.
    """
    workspace = isolated_dast
    workspace.env["DAST_HIST"] = str(workspace.root / "a-tree-that-was-never-created")

    result = workspace.run("selftest", check=False)

    assert result.returncode != 0
    assert "no runtime directory to back up" in result.stdout
