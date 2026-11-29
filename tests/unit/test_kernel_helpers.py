"""The foundation helpers whose contract the whole engine leans on.

`kernel.sh` and `kernel.read_text` answer "no answer" as the empty string rather than raising, and dozens of
probes across the engine are written on that promise — a missing tool, a non-zero exit, a timeout and an
absent file are all the same "nothing to report" to a caller deciding what to test next.

Without these cases the promise is unasserted: `subprocess.run` already yields empty stdout for a non-zero
exit, so deleting the `try` would leave the suite green while a missing binary or a slow command turned a
probe into a crash that aborts the run around it.
"""

import datetime
import stat
from pathlib import Path

from dastlib import kernel


def test_atomic_writes_keep_secret_files_private_and_do_not_follow_a_shared_temporary_path(tmp_path):
    destination = tmp_path / "credentials.json"
    unrelated = tmp_path / "unrelated.txt"
    unrelated.write_text("untouched")
    (tmp_path / "credentials.json.tmp").symlink_to(unrelated)
    kernel.atomic_jdump(str(destination), {"password": "test-only-secret"}, mode=0o600, durable=True)
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert kernel.jload(destination) == {"password": "test-only-secret"}
    assert unrelated.read_text() == "untouched"
    ordinary = tmp_path / "report.json"
    kernel.atomic_jdump(str(ordinary), {"report": "readable"})
    assert stat.S_IMODE(ordinary.stat().st_mode) == stat.S_IMODE(unrelated.stat().st_mode)


def test_a_probe_for_a_tool_the_box_does_not_have_answers_nothing_rather_than_raising():
    """A missing tool is a normal finding about the box, not a failure of the run.

    The engine probes for tools it may not have on every run. If this raised, the first absent tool would
    abort whatever command was in progress instead of recording that the probe found nothing.
    """
    assert kernel.sh(["dast-no-such-binary-gjjh"]) == ""


def test_a_command_that_outruns_its_timeout_answers_nothing_rather_than_hanging_the_run():
    """A slow command is bounded, and the bound is reported as no answer.

    A probe against an unreachable host is the common case: without the timeout the engine waits on it, and
    without the empty answer the timeout becomes an exception the caller did not expect.
    """
    assert kernel.sh(["sleep", "3"], timeout=1) == ""


def test_a_failing_command_answers_nothing_rather_than_its_error_stream():
    """Only stdout is an answer, so a diagnostic on stderr is not mistaken for a result."""
    assert kernel.sh(["sh", "-c", "echo trouble >&2; exit 3"]) == ""


def test_a_command_that_succeeds_answers_its_output_with_the_whitespace_stripped():
    """The stripping is what lets a caller compare an answer against a value without normalising it."""
    assert kernel.sh(["sh", "-c", "printf '  found  \\n'"]) == "found"


def test_reading_a_file_that_is_not_there_answers_nothing_rather_than_raising(tmp_path: Path):
    """Every optional artifact the engine reads — a pointer, a marker, a prior report — is read this way.

    An absent one means "this run has none", and the callers branch on the empty string. Raising would make
    an absent optional artifact indistinguishable from a broken run.
    """
    assert kernel.read_text(tmp_path / "never-written.txt") == ""


def test_reading_a_directory_answers_nothing_rather_than_raising(tmp_path: Path):
    """A path that exists but is not a readable file is the same "no answer" as an absent one.

    Worth pinning separately: `os.path.exists` is true here, so a caller that checked existence first would
    still reach the read, and this is the branch that turns an `IsADirectoryError` into an answer.
    """
    assert kernel.read_text(tmp_path) == ""


def test_the_utc_clock_is_the_one_a_stored_timestamp_is_written_with():
    """`now_utc_z` and `now_iso` are not interchangeable, and what separates them is the stored value.

    Triage rows and a resolved stand's `resolved_at` are written with this one and read back by a person and
    by `strptime("%Y-%m-%dT%H:%M:%SZ")` on the admission path. Answering with local time, or without the `Z`,
    leaves both readers comparing two clocks — and `now_iso` would satisfy any assertion that only checked
    that a timestamp was produced.
    """
    stamp = kernel.now_utc_z()

    parsed = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)
    assert stamp.endswith("Z")
    assert abs((parsed - datetime.datetime.now(datetime.UTC)).total_seconds()) < 120
    assert stamp != kernel.now_iso()
