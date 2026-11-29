"""The armed-run pointer: who may log into a run.

A single global pointer let an unrelated concurrent Claude session's Bash calls land in whichever run
was armed, so a run's evidence carried another session's commands and the integrity reconciliation
compared polluted totals. These assert the boundary that fixes it.
"""

from dastlib import current_run


def test_a_session_that_armed_no_run_resolves_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    current_run.write(str(tmp_path), "run-armed-by-a", session="session-a")

    assert current_run.read_for_session(str(tmp_path), "session-a") == "run-armed-by-a"
    assert current_run.read_for_session(str(tmp_path), "session-b") is None, (
        "a session with no run of its own must log nowhere, not into the run another session armed"
    )


def test_engine_commands_still_see_the_run_in_progress(tmp_path, monkeypatch):
    # `dast check`/`sync` are invoked deliberately and mean "the run in progress", whichever session
    # armed it — the session boundary applies to the hooks, not to a hand-run command.
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    current_run.write(str(tmp_path), "run-armed-by-a", session="session-a")

    assert current_run.read(str(tmp_path)) == "run-armed-by-a"


def test_a_session_id_that_is_not_a_plain_token_is_treated_as_no_session(tmp_path, monkeypatch):
    # The id becomes part of a filename, so a traversal segment must never reach the filesystem.
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    current_run.write(str(tmp_path), "run-armed-globally")

    assert current_run.session_id("../../etc/passwd") == ""
    assert current_run.read_for_session(str(tmp_path), "../../etc/passwd") == "run-armed-globally"
    assert not list(tmp_path.glob("**/passwd")), "no pointer file may be written outside the history dir"


def test_clearing_disarms_the_arming_session_too(tmp_path, monkeypatch):
    monkeypatch.delenv("CLAUDE_CODE_SESSION_ID", raising=False)
    current_run.write(str(tmp_path), "finished-run", session="session-a")

    current_run.clear(str(tmp_path), session="session-a")

    assert current_run.read(str(tmp_path)) is None
    assert current_run.read_for_session(str(tmp_path), "session-a") is None


def test_arming_one_session_leaves_the_global_pointer_alone(tmp_path):
    """`write` arms the calling session AND the global pointer, which is right for `snapshot`: the session
    that armed the run is the one running it. A launcher arming a session it started is not that session,
    so moving the global pointer would put a hand-run engine command's commands into this run."""
    history = tmp_path / "history"
    history.mkdir()

    current_run.write_session(str(history), "run-a", session="sess-1")

    assert current_run.read_for_session(str(history), "sess-1") == "run-a"
    assert current_run.read(str(history)) is None
    assert current_run.read_for_session(str(history), "sess-2") is None

    current_run.clear_session(str(history), session="sess-1")

    assert current_run.read_for_session(str(history), "sess-1") is None


def test_a_session_id_that_is_not_a_token_arms_nothing(tmp_path):
    """The id becomes part of a filename, so anything that is not a plain token is treated as no session at
    all rather than reaching the filesystem."""
    history = tmp_path / "history"
    history.mkdir()

    current_run.write_session(str(history), "run-a", session="../../etc/passwd")

    assert list(history.iterdir()) == []
