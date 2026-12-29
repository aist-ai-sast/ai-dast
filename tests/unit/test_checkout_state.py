"""What a release reads from a checkout: a moved check library is reported apart from an edit."""

import subprocess
from pathlib import Path

import pytest

from tests.helpers.git_targets import git, push_all, track

RECIPE = Path(__file__).resolve().parents[2] / "deployment/roles/dast_gateway/files/checkout_state.sh"


@pytest.fixture
def checkout(tmp_path):
    library, engine = tmp_path / "library", tmp_path / "engine"
    for directory in (library, engine):
        directory.mkdir()
        (directory / "file.md").write_text("first\n", encoding="utf-8")
        track(directory, tmp_path / f"{directory.name}.git")
    git(engine, "-c", "protocol.file.allow=always", "submodule", "add", "--quiet",
        str(tmp_path / "library.git"), "checks")
    push_all(engine, "pin the checks")
    return engine


def _state(checkout, question):
    return subprocess.run(["bash", str(RECIPE), question], cwd=checkout, capture_output=True, text=True, check=False)


def _answer(checkout, question):
    answered = _state(checkout, question)
    assert answered.returncode == 0, answered.stderr
    return answered.stdout


def test_a_library_on_another_commit_is_moved_and_leaves_the_release_the_same(checkout):
    fingerprint = _answer(checkout, "fingerprint")
    assert (_answer(checkout, "moved"), _answer(checkout, "edits")) == ("", "")

    pinned = git(checkout / "checks", "rev-parse", "HEAD")
    git(checkout / "checks", "-c", "user.name=t", "-c", "user.email=t@example.test",
        "commit", "--allow-empty", "-m", "on")

    assert pinned in _answer(checkout, "moved")
    assert _answer(checkout, "edits") == ""
    assert _answer(checkout, "fingerprint") == fingerprint


def test_an_edit_of_a_check_is_an_edit_and_not_a_move(checkout):
    (checkout / "checks" / "file.md").write_text("changed\n", encoding="utf-8")
    assert "file.md" in _answer(checkout, "edits")
    assert _answer(checkout, "moved") == ""


def test_a_library_that_cannot_be_read_fails_the_question(checkout):
    (checkout / "checks" / ".git").write_text("gitdir: /nowhere\n", encoding="utf-8")
    assert _state(checkout, "moved").returncode != 0
