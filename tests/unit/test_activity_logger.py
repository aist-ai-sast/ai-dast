"""The installed PostToolUse entry point reaches the canonical activity writer."""

import dataclasses
import io
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import activity_logger
import pytest
from dastlib.run import hook_activity as hook_activity_mod, session_registry as session_registry_mod
from dastlib.secret_scrub import ProjectRedactor


@pytest.fixture
def hook_run(tmp_path, monkeypatch):
    """The hook pointed at a temporary tree, and a way to feed it one payload.

    Every path this entry point writes through is pinned here: one left on the box's own runtime tree
    makes a test that passes while writing somewhere nobody is looking.
    """
    runs_dir = tmp_path / "runs"

    def drive(run_id, payload):
        (runs_dir / run_id).mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(activity_logger, "_LAYOUT", dataclasses.replace(
            activity_logger._LAYOUT, runs_dir=str(runs_dir), project_root=str(tmp_path),
            database_path=str(tmp_path / "history.db"),
        ))
        monkeypatch.setattr(activity_logger, "current_run", lambda _session_id="": run_id)
        monkeypatch.setattr(
            hook_activity_mod.secret_scrub_mod,
            "project_redactor",
            lambda *_args: ProjectRedactor((), ()),
        )
        monkeypatch.setattr(activity_logger.sys, "stdin", io.StringIO(json.dumps(payload)))
        activity_logger.main()
        return runs_dir / run_id

    return drive


def _provenance(monkeypatch, record):
    """What the hook reads back about the session it is logging for."""
    monkeypatch.setattr(
        session_registry_mod, "lookup", lambda *_args, **_kwargs: record)


def test_main_records_session_job_attempt_and_tool_identity(hook_run, monkeypatch, capsys):
    run_id = "run-activity"
    payload = {
        "tool_name": "Bash",
        "tool_use_id": "tool-17",
        "session_id": "session-4",
        "tool_input": {"command": "printf safe", "description": "probe"},
        "tool_response": {"stdout": "safe", "exit_code": 0},
    }
    _provenance(monkeypatch, session_registry_mod.SessionRecord(
        job_id="job-3", attempt=2, phase="6"))

    run_dir = hook_run(run_id, payload)

    rows = [
        json.loads(line)
        for line in Path(run_dir, "activity.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert len(rows) == 1
    assert rows[0]["session"] == "session-4"
    assert rows[0]["job_id"] == "job-3"
    assert rows[0]["attempt"] == 2
    assert rows[0]["tool_use_id"] == "tool-17"
    hook = json.loads(capsys.readouterr().out)
    assert hook["hookSpecificOutput"] == {
        "hookEventName": "PostToolUse",
        "additionalContext": "DAST evidence: activity seq 1, evidence/auto/0001.txt",
    }


@pytest.mark.parametrize("error", [
    "Exit code 127\n/bin/bash: line 1: aws: command not found",
    "Command timed out after 2m 0s",
])
def test_a_command_that_failed_is_recorded_and_its_sequence_told_to_the_agent(
    hook_run, monkeypatch, capsys, error,
):
    """The platform reports a failed call under its own event, with `error` in place of `tool_response`.

    An agent reporting a missing binary has only that call to cite, so without its row the host refuses the
    result it asked for.
    """
    _provenance(monkeypatch, session_registry_mod.SessionRecord())

    run_dir = hook_run("run-failed-call", {
        "hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_use_id": "tool-19",
        "session_id": "session-6", "tool_input": {"command": "aws s3 ls"}, "error": error,
    })

    row = json.loads(Path(run_dir, "activity.jsonl").read_text(encoding="utf-8"))
    assert row["out_tail"] == error and row["failed"] is True
    assert error in Path(run_dir, row["evidence_file"]).read_text(encoding="utf-8")
    hook = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert hook["hookEventName"] == "PostToolUseFailure"
    assert "activity seq 1" in hook["additionalContext"]


def test_the_hook_registers_the_transcript_and_the_subagent_it_attributes_the_command_to(
    hook_run, tmp_path, capsys,
):
    """The two facts the hook alone can state, through the registry that actually stores them.

    The transcript path is what reconciliation checks a run's commands against, and the agent id is
    what attributes a command to the subagent that ran it rather than to the parent session. Its entry
    point names any exception on stderr and still exits 0, so a fact it fails to state costs the run
    that transcript and the audit downgrades every verdict resting on those commands.

    The registry is the real one here, not a stand-in, because what is in question is whether these
    two writes land at all.
    """
    run_id = "run-provenance"
    transcript_file = tmp_path / "transcripts" / "session-9.jsonl"
    # The platform opens a session's transcript on its first turn, and this hook fires on a tool call
    # made after that, so the file is there by the time the payload names it.
    transcript_file.parent.mkdir(parents=True, exist_ok=True)
    transcript_file.write_text("", encoding="utf-8")
    transcript = str(transcript_file)
    payload = {
        "tool_name": "Bash",
        "tool_use_id": "tool-20",
        "session_id": "session-9",
        "transcript_path": transcript,
        "agent_id": "sub-7",
        "agent_type": "dast-check-runner",
        "tool_input": {"command": "curl -s https://example.com", "description": "probe"},
        "tool_response": {"stdout": "ok", "exit_code": 0},
    }

    run_dir = hook_run(run_id, payload)

    registry = session_registry_mod
    runs_dir = str(run_dir.parent)
    assert registry.lookup(
        runs_dir, run_id, session_id="session-9", agent_id="").transcript == transcript
    subagent = registry.lookup(runs_dir, run_id, session_id="session-9", agent_id="sub-7")
    assert subagent.agent_type == "dast-check-runner"
    row = json.loads(
        Path(run_dir, "activity.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert row["agent"] == "sub-7"
    capsys.readouterr()


def test_a_tool_that_never_ran_is_marked_in_the_row_and_told_to_the_agent(hook_run, monkeypatch, capsys):
    """The amass wrapper's real output: one error line, no scan, and an exit status the harness never gives.

    Without this the row is indistinguishable from a scan that ran and found nothing, which is how a check
    settles `safe` on a tool that was broken.
    """
    run_id = "run-broken-tool"
    payload = {
        "tool_name": "Bash",
        "tool_use_id": "tool-18",
        "session_id": "session-5",
        "tool_input": {"command": "amass enum -passive -d example.com", "description": "subdomains"},
        "tool_response": {"stdout": "sudo: libpostal_data: command not found\n"},
    }
    _provenance(monkeypatch, session_registry_mod.SessionRecord())

    run_dir = hook_run(run_id, payload)

    row = json.loads(
        Path(run_dir, "activity.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert row["exit_code"] is None
    assert row["output_signals"] == ["binary-absent"]
    context = json.loads(capsys.readouterr().out)["hookSpecificOutput"]["additionalContext"]
    assert "binary-absent" in context


def test_a_clean_command_carries_no_failure_signature(hook_run, monkeypatch, capsys):
    """Output that succeeded stays unannotated, so the marker means something when it appears."""
    run_id = "run-clean-tool"
    payload = {
        "tool_name": "Bash",
        "tool_use_id": "tool-19",
        "session_id": "session-6",
        "tool_input": {"command": "httpx -silent -u https://example.com", "description": "probe"},
        "tool_response": {"stdout": "https://example.com [200] [nginx]\n", "exit_code": 0},
    }
    _provenance(monkeypatch, session_registry_mod.SessionRecord())

    run_dir = hook_run(run_id, payload)

    row = json.loads(
        Path(run_dir, "activity.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert row["output_signals"] == []
    context = json.loads(capsys.readouterr().out)["hookSpecificOutput"]["additionalContext"]
    assert "signature" not in context


def test_concurrent_appends_return_unique_evidence_context(tmp_path):
    runs_dir = tmp_path / "runs"
    run_id = "run-concurrent"
    (runs_dir / run_id).mkdir(parents=True)

    def append(index):
        result = hook_activity_mod.activity_writer_mod.append(
            str(runs_dir), run_id,
            hook_activity_mod.activity_writer_mod.ActivityRow(command=f"probe-{index}"),
            evidence_text=f"output-{index}")
        return activity_logger.hook_response(result, "PostToolUse")["hookSpecificOutput"]["additionalContext"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        contexts = list(pool.map(append, range(16)))

    assert len(set(contexts)) == 16
    for sequence in range(1, 17):
        assert any(
            f"activity seq {sequence}, evidence/auto/{sequence:04d}.txt" in value
            for value in contexts
        )


def test_both_writers_of_the_row_record_the_same_failure_signature(tmp_path):
    """The trail has two writers — the live hook and the transcript reconciler. A field one of them
    stamps makes "did this tool run?" depend on which capture path recorded the command, which is the
    question the field exists to answer.
    """
    from dastlib.run import activity_writer as activity_writer_mod

    runs_dir = tmp_path / "runs"
    run_id = "run-two-writers"
    (runs_dir / run_id).mkdir(parents=True)
    broken = "$ amass enum -d example.com\n\nsudo: libpostal_data: command not found\n"

    appended = activity_writer_mod.append(
        str(runs_dir), run_id, activity_writer_mod.ActivityRow(command="amass enum -d example.com"),
        evidence_text=broken)

    row = json.loads(
        Path(runs_dir, run_id, "activity.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert row["output_signals"] == ["binary-absent"]
    assert appended.signals == ("binary-absent",)


def test_the_failed_filter_finds_a_failed_command_and_a_tool_that_never_ran(tmp_path, capsys):
    """A failed call carries no exit status, and a tool that never ran can hide in a call that succeeded."""

    from dastlib.run import activity as activity_mod, activity_writer as activity_writer_mod

    runs_dir = tmp_path / "runs"
    run_id = "run-failed-filter"
    (runs_dir / run_id).mkdir(parents=True)
    activity_writer_mod.append(
        str(runs_dir), run_id, activity_writer_mod.ActivityRow(command="httpx -u https://t"),
        evidence_text="$ httpx -u https://t\n\nError: No such option: -u\n")
    activity_writer_mod.append(
        str(runs_dir), run_id, activity_writer_mod.ActivityRow(command="curl -s https://t"),
        evidence_text="$ curl -s https://t\n\n<html>ok</html>\n")
    activity_writer_mod.append(
        str(runs_dir), run_id, activity_writer_mod.ActivityRow(command="curl -s https://closed", failed=True),
        evidence_text="$ curl -s https://closed\n\nExit code 7\n")

    from types import SimpleNamespace

    status = activity_mod.cmd_activity(
        SimpleNamespace(run_id=run_id, seq="", tool="", failed=True, full=False),
        runs_dir=str(runs_dir))
    printed = capsys.readouterr()

    assert status == 0
    assert [json.loads(line)["command"] for line in printed.out.splitlines()] == [
        "httpx -u https://t", "curl -s https://closed"]
    assert "2 of 3 row(s)" in printed.err
