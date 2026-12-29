"""What a run spent at the model, and what the operator is told about it."""

import argparse
import datetime
import functools
import json
import pathlib

import pytest
from dastlib import aist_export as aist_export_mod, message_blocks, run_folder
from dastlib.gateway import stream_log as stream_log_mod
from dastlib.observability import metrics as metrics_mod, token_usage as token_usage_mod
from dastlib.run import plan_state as plan_state_mod, session_registry as session_registry_mod


def _published_line(published):
    """The one line an event published, or None — the mapper answers with every line the event produced."""
    assert len(published) <= 1, f"expected at most one line, got {published}"
    return published[0] if published else None


def _transcript(path, records):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(record) + "\n" for record in records))


def _register(runs_dir, run_id, transcript, *, session_id="session", agent_id="", agent_type=""):
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id=session_id,
        agent_id=agent_id,
        facts=session_registry_mod.SessionUpdate(agent_type=agent_type, transcript=str(transcript)),
    )


def _assistant(message_id, at, *, output, cache_read=0, attribution=None):
    record = {
        "type": "assistant",
        "timestamp": at,
        "message": {
            "id": message_id,
            "usage": {
                "input_tokens": 1,
                "output_tokens": output,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": 0,
            },
        },
    }
    if attribution:
        record["attributionAgent"] = attribution
    return record


def _armed_run(tmp_path, run_id, *, records, activity):
    runs_dir = tmp_path / "runs"
    transcript = tmp_path / "session.jsonl"
    _transcript(transcript, records)
    (runs_dir / run_id).mkdir(parents=True)
    _register(runs_dir, run_id, transcript)
    activity = [
        {**row, "ts": row["ts"] if row["ts"].endswith("Z") else row["ts"] + "Z"}
        for row in activity
    ]
    (runs_dir / run_id / "activity.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in activity)
    )
    return str(runs_dir)


def test_a_streamed_response_counts_once_at_its_final_output(tmp_path):
    """The three records of one streamed answer are one call whose output is the last figure.

    Counting records would report three calls and sum three partial outputs; keeping the first
    record's usage would report the response as 2 tokens instead of 900.
    """
    runs_dir = _armed_run(
        tmp_path,
        "run-a",
        records=[
            _assistant("msg-1", "2026-08-16T14:00:00.000Z", output=2, cache_read=5_000),
            _assistant("msg-1", "2026-08-16T14:00:01.000Z", output=400, cache_read=5_000),
            _assistant("msg-1", "2026-08-16T14:00:02.000Z", output=900, cache_read=5_000),
            # Out of order on purpose: the records are not guaranteed to arrive monotonically, and
            # "last seen wins" would report this one.
            _assistant("msg-1", "2026-08-16T14:00:03.000Z", output=11, cache_read=5_000),
        ],
        activity=[{"ts": "2026-08-16T14:00:00", "agent": "main", "agent_type": ""}],
    )

    total = token_usage_mod.collect(runs_dir, "run-a").total

    assert total.calls == 1
    assert total.output == 900
    assert total.cache_read == 5_000


def test_an_earlier_runs_calls_stay_out_of_a_later_runs_figures(tmp_path):
    """A session that drove two runs reports each run only what it spent.

    The transcript is the session's, not the run's, so without the run's own activity window the
    second run would publish the first one's spend on top of its own.
    """
    records = [
        _assistant("msg-early", "2026-08-16T09:00:00.000Z", output=100, cache_read=70_000),
        _assistant("msg-late", "2026-08-16T18:00:00.000Z", output=30, cache_read=900),
    ]
    runs_dir = _armed_run(
        tmp_path,
        "run-late",
        records=records,
        activity=[{"ts": "2026-08-16T18:00:00", "agent": "main", "agent_type": ""}],
    )

    total = token_usage_mod.collect(runs_dir, "run-late").total

    assert total.calls == 1
    assert total.output == 30
    assert total.cache_read == 900


def test_each_call_is_attributed_to_the_phase_that_was_current(tmp_path):
    """Phase attribution reads the append-only timeline, which is why the timeline exists.

    `run-state.json` is rewritten in place, so by the end of a run it names only the last phase; a
    report built from it would attribute every call of the run to that one phase.
    """
    runs_dir = _armed_run(
        tmp_path,
        "run-p",
        records=[
            _assistant("m1", "2026-08-16T10:30:00.000Z", output=10),
            _assistant("m2", "2026-08-16T12:30:00.000Z", output=20),
        ],
        activity=[
            {"ts": "2026-08-16T10:00:00", "agent": "main", "agent_type": ""},
            {"ts": "2026-08-16T13:00:00", "agent": "main", "agent_type": ""},
        ],
    )
    token_usage_mod.record_phase(runs_dir, "run-p", "4")
    timeline = run_folder.phase_timeline_file(runs_dir, "run-p")
    with open(timeline, "w") as handle:
        handle.write(json.dumps({"at": "2026-08-16T10:00:00Z", "phase": "4"}) + "\n")
        handle.write(json.dumps({"at": "2026-08-16T12:00:00Z", "phase": "8"}) + "\n")

    by_phase = token_usage_mod.collect(runs_dir, "run-p").by_phase

    assert by_phase["4"].output == 10
    assert by_phase["8"].output == 20


def test_every_job_session_contributes_to_whiteboxing_and_cost(tmp_path):
    """Per-job workflow must retain all sessions, not whichever transcript hook ran last."""
    runs_dir = tmp_path / "runs"
    run_id = "run-multi"
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "activity.jsonl").write_text(
        json.dumps({"ts": "2026-08-16T10:00:00Z", "agent": "main"}) + "\n",
        encoding="utf-8",
    )
    first = tmp_path / "first.jsonl"
    second = tmp_path / "second.jsonl"
    _transcript(first, [_assistant("one", "2026-08-16T10:00:00Z", output=100)])
    _transcript(second, [_assistant("two", "2026-08-16T11:00:00Z", output=200)])
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="s1",
        facts=session_registry_mod.SessionUpdate(
            job_id="floor-authn",
            attempt=1,
            phase="6",
            agent_type="dast-job",
            transcript=str(first),
        ),
    )
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="s2",
        facts=session_registry_mod.SessionUpdate(
            job_id="verify-authn",
            attempt=2,
            phase="7",
            agent_type="dast-job",
            transcript=str(second),
        ),
    )

    usage = token_usage_mod.collect(str(runs_dir), run_id)

    assert usage.total.calls == 2
    assert usage.total.output == 300
    assert usage.by_phase["6"].calls == 1
    assert usage.by_phase["7"].calls == 1
    assert {(row.job_id, row.attempt) for row in usage.agents} == {
        ("floor-authn", 1), ("verify-authn", 2),
    }


def test_one_shot_terminal_usage_is_counted_without_a_transcript(tmp_path):
    runs_dir = tmp_path / "runs"
    run_id = "run-one-shot"
    (runs_dir / run_id).mkdir(parents=True)
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="job-session",
        usage=session_registry_mod.SessionUsage(
            input=120, output=30, cache_read=400, cache_creation=10, thinking=7, calls=2,
        ),
        facts=session_registry_mod.SessionUpdate(
            job_id="report-authn",
            attempt=1,
            phase="8",
            agent_type="dast-report-writer",
        ),
    )

    usage = token_usage_mod.collect(str(runs_dir), run_id)

    assert usage.total.model_dump() == {
        "input": 120, "output": 30, "cache_read": 400, "cache_creation": 10,
        "calls": 2, "thinking": 7,
    }
    assert usage.by_phase["8"].calls == 2
    assert usage.by_agent_type["dast-report-writer"].output == 30
    assert usage.agents[0].job_id == "report-authn"


def test_readable_transcript_wins_over_stored_terminal_usage(tmp_path):
    runs_dir = tmp_path / "runs"
    run_id = "run-transcript-preferred"
    (runs_dir / run_id).mkdir(parents=True)
    transcript = tmp_path / "one-shot.jsonl"
    _transcript(transcript, [_assistant("one", "2026-08-16T10:00:00Z", output=17)])
    session_registry_mod.register(
        str(runs_dir),
        run_id,
        session_id="job-session",
        usage=session_registry_mod.SessionUsage(input=999, output=999, calls=9),
        facts=session_registry_mod.SessionUpdate(
            job_id="check-authn",
            attempt=1,
            phase="6",
            agent_type="dast-check-runner",
            transcript=str(transcript),
        ),
    )

    usage = token_usage_mod.collect(str(runs_dir), run_id)

    assert usage.total.calls == 1
    assert usage.total.output == 17
    assert usage.total.input == 1


def _state_set(args, runs_dir):
    """`state-set` as the CLI row calls it: the redactor's two locations come from the layout, and this
    command settles queue jobs whose result carries the caller's own text."""
    return plan_state_mod.cmd_state_set(
        args, runs_dir=runs_dir,
        project_root=str(pathlib.Path(runs_dir).parent.parent),
        database_path=str(pathlib.Path(runs_dir).parent / "history.db"),
    )


def _state_set_args(run_id, phase):
    return argparse.Namespace(
        run_id=run_id, phase=phase, wave=None, runbook_done=None, change_analysis_done=None,
        audit_done=None, lifecycle=None, verify_add=[], verify_remove=[], prodval_add=[],
        prodval_remove=[], report_add=[], report_remove=[],
    )


class _Clock(datetime.datetime):
    """A clock the test advances, so a run's phases sit apart in time as they do in life."""

    _at = datetime.datetime(2026, 8, 16, 9, 0, tzinfo=datetime.UTC)

    @classmethod
    def start(cls):
        cls._at = datetime.datetime(2026, 8, 16, 9, 0, tzinfo=datetime.UTC)

    @classmethod
    def now(cls, tz=None):
        return cls._at.astimezone(tz) if tz else cls._at

    @classmethod
    def advance(cls, minutes):
        cls._at += datetime.timedelta(minutes=minutes)
        return cls._at


def _run_through_phases(tmp_path, monkeypatch, run_id, work_per_phase):
    """Drive a run through its phases with `work_per_phase[phase]` model calls made during each.

    The run announces each phase through the real command and then does its work, on a clock the test
    advances — a whole test run happens inside one millisecond of wall clock, where no phase boundary
    can separate anything.
    """
    _Clock.start()
    monkeypatch.setattr(token_usage_mod.datetime, "datetime", _Clock)
    runs_dir = str(tmp_path / "runs")
    transcript = tmp_path / "session.jsonl"
    (tmp_path / "runs" / run_id).mkdir(parents=True)
    # Written before it is registered, as the platform writes a session's transcript from its first
    # turn and the hook that registers it fires on a tool call made later.
    _transcript(transcript, [])
    _register(tmp_path / "runs", run_id, transcript)
    activity, records = [], []
    for phase, calls in work_per_phase:
        _Clock.advance(30)
        _state_set(_state_set_args(run_id, phase), runs_dir)
        for index in range(calls):
            at = _Clock.advance(1).isoformat(timespec="milliseconds")
            records.append(_assistant(f"{phase}-{index}", at, output=100, cache_read=1_000))
            activity.append({"ts": at, "agent": "main", "agent_type": ""})
        _transcript(transcript, records)
        (tmp_path / "runs" / run_id / "activity.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in activity)
        )
    return runs_dir


def test_a_finished_run_says_which_step_cost_the_most(tmp_path, monkeypatch):
    """The question the whole measurement exists to answer, asked of a run that has been through its steps.

    The checks here do 5x the work of planning and half the work of verification, and those proportions are
    what the operator acts on: an answer built without per-phase attribution names one step for the
    whole run and sends them to the wrong place.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-cost", [("4", 1), ("6", 5), ("7", 10), ("8", 1)])
    token_usage_mod.write(runs_dir, "run-cost")

    by_phase = token_usage_mod.collect(runs_dir, "run-cost").by_phase
    costliest = max(by_phase, key=lambda phase: token_usage_mod.total_tokens(by_phase[phase]))

    assert costliest == "7"
    assert by_phase["7"].calls == 10
    assert by_phase["6"].calls == 5
    assert by_phase["6"].output == 500
    # The same answer reaches the operator, who reads this run through the integrator rather than on
    # the host.
    published = aist_export_mod.compute_run_metadata("run-cost", runs_dir=runs_dir).token_usage
    assert published["by_phase"]["7"]["name"] == "Verify findings"
    assert published["by_phase"]["7"]["calls"] == 10
    assert published["total"]["calls"] == 17


def test_the_integrator_is_told_what_the_run_spent_without_waiting_for_a_later_stage(
        tmp_path, monkeypatch):
    """The envelope is assembled before the stage that stores the spend artifact runs.

    Reading an earlier artifact can exclude the run's last phase. The export collects current
    usage for itself, as the operator log does.
    """
    runs_dir = _run_through_phases(
        tmp_path, monkeypatch, "run-late", [("6", 4), ("7", 1), ("8", 6)])

    published = aist_export_mod.compute_run_metadata("run-late", runs_dir=runs_dir).token_usage

    assert published["total"]["calls"] == 11
    assert sorted(published["by_phase"]) == ["6", "7", "8"]
    assert published["by_phase"]["8"]["calls"] == 6


def test_the_phases_a_reader_sees_as_one_end_once_with_what_they_cost_together(tmp_path, monkeypatch):
    preparing = _run_through_phases(tmp_path, monkeypatch, "run-ready", [("1", 1), ("3", 2)])
    assert not stream_log_mod.recorded_token_usage(preparing, "run-ready")["last_closed_phase"]

    checking = _run_through_phases(tmp_path, monkeypatch, "run-check", [("1", 1), ("3", 2), ("6", 1)])
    closed = stream_log_mod.recorded_token_usage(checking, "run-check")["last_closed_phase"]
    assert (closed["name"], closed["calls"]) == ("Set up environment", 3)


def test_a_step_that_ends_reports_its_own_cost_not_the_previous_steps(tmp_path, monkeypatch):
    """What the run log publishes as a step closes is that step's figure.

    Refreshed at the wrong moment it carries the previous step forward, and every step in the log
    reads one step behind — the operator chases the step that already finished.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-close", [("4", 1), ("6", 6), ("7", 1)])

    # What the gateway reads to publish the step that just closed, through its own reader.
    closed = stream_log_mod.recorded_token_usage(runs_dir, "run-close")["last_closed_phase"]

    spend = token_usage_mod.collect(runs_dir, "run-close").by_phase
    assert closed["phase"] == "6"
    assert closed["calls"] == 6
    assert closed["name"] == "Run checks"
    assert closed["tokens"] == token_usage_mod.total_tokens(spend["6"])
    assert closed["tokens"] != token_usage_mod.total_tokens(spend["4"])
    # The share the operator reads is of the run as it stood when the step closed — phases 4 and 6,
    # not phase 7, which had not started. Computed against the step itself it would always read
    # 100% and say nothing.
    at_close = token_usage_mod.total_tokens(spend["4"]) + token_usage_mod.total_tokens(spend["6"])
    assert closed["share_percent"] == round(100 * closed["tokens"] / at_close)
    assert closed["share_percent"] < 100


def _subagent(tmp_path, run_id, agent_id, records):
    """A subagent transcript where the platform puts one: `<session>/subagents/agent-<id>.jsonl`."""
    directory = tmp_path / "session" / "subagents"
    directory.mkdir(parents=True, exist_ok=True)
    transcript = directory / f"agent-{agent_id}.jsonl"
    _transcript(transcript, records)
    _register(
        tmp_path / "runs", run_id, transcript,
        session_id=f"agent-{agent_id}", agent_id=agent_id, agent_type="dast-check-runner",
    )


def _state_set_pair(run_id, phase, *, failed=False):
    """The two stream events one `dast state-set` produces: the tool call, then its result."""
    issue = json.dumps({
        "type": "assistant",
        "message": {"content": [{
            "type": "tool_use", "id": f"t-{phase}",
            "input": {"command": f"dast state-set {run_id} --phase {phase}"},
        }]},
    })
    result = json.dumps({
        "type": "user",
        "message": {"content": [{
            "type": "tool_result", "tool_use_id": f"t-{phase}", "is_error": failed,
        }]},
    })
    return issue, result


def test_the_run_log_announces_a_closed_step_once(tmp_path, monkeypatch):
    """The operator is told a step closed when it closes, and is not told again afterwards.

    The stored record outlives its transition, so a reader without a seen-marker re-announces it on
    every later `state-set` — and the contract issues one per wave and one per queue update. An
    operator would be told step 6 closed while step 7 was running.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-log", [("4", 1), ("6", 4), ("7", 1)])
    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-log")
    counter = stream_log_mod.StreamCounters()

    issue, result = _state_set_pair("run-log", "7")
    stream_log_mod.map_stream_line(issue, counter, None, reader)
    at_transition = _published_line(stream_log_mod.map_stream_line(result, counter, None, reader))

    again_issue, again_result = _state_set_pair("run-log", "7")
    stream_log_mod.map_stream_line(again_issue, counter, None, reader)
    after = _published_line(stream_log_mod.map_stream_line(again_result, counter, None, reader))

    assert at_transition is not None
    assert after is None


def test_a_state_set_that_fails_says_so_rather_than_reporting_a_step(tmp_path, monkeypatch):
    """A command that did not complete cannot have closed a step; the operator is told it failed."""
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-fail", [("4", 1), ("6", 2)])
    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-fail")
    counter = stream_log_mod.StreamCounters()

    issue, result = _state_set_pair("run-fail", "7", failed=True)
    stream_log_mod.map_stream_line(issue, counter, None, reader)
    published = stream_log_mod.map_stream_line(result, counter, None, reader)

    assert published == ("[WARN] step did not complete: recording run state",)


def test_a_subagents_spend_is_attributed_to_the_agent_type_that_spent_it(tmp_path, monkeypatch):
    """Most of a deep run's spend is its check-runners; unattributed it reads as an orchestrator-only run.

    A subagent this run logged a command against is counted whole, including calls outside the
    activity window, because its transcript belongs to one agent of one run.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-sub", [("6", 2)])
    _subagent(tmp_path, "run-sub", "a1b2c3", [
        _assistant("s0", "2026-08-16T09:35:00.000Z", output=700, attribution="dast-check-runner"),
        # Hours outside the run's activity window: a transcript belongs to one agent of one run, so
        # a known agent is counted whole rather than trimmed to the window.
        _assistant("s1", "2026-08-16T04:00:00.000Z", output=300, attribution="dast-check-runner"),
    ])
    activity = tmp_path / "runs" / "run-sub" / "activity.jsonl"
    activity.write_text(
        activity.read_text()
        + json.dumps({"ts": "2026-08-16T09:35:00", "agent": "a1b2c3",
                      "agent_type": "dast-check-runner"}) + "\n"
    )

    report = token_usage_mod.collect(runs_dir, "run-sub")
    by_agent = report.by_agent_type

    assert by_agent["dast-check-runner"].calls == 2
    assert by_agent["dast-check-runner"].output == 1000
    assert report.agents_of_type("dast-check-runner") == 1
    assert by_agent["orchestrator"].calls == 2


def test_a_finished_run_publishes_what_it_spent_per_step_and_per_agent(tmp_path, monkeypatch):
    """The operator reads runs through the integrator's log page, so the closing figures go there.

    The host publishes the canonical sample; the gateway does not open its private transcripts.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-spend", [("1", 1), ("3", 1), ("6", 1), ("7", 2)])
    _subagent(tmp_path, "run-spend", "a1b2c3", [
        _assistant("s0", "2026-08-16T09:35:00.000Z", output=700, attribution="dast-check-runner"),
    ])
    activity = tmp_path / "runs" / "run-spend" / "activity.jsonl"
    activity.write_text(
        activity.read_text()
        + json.dumps({"ts": "2026-08-16T09:35:00", "agent": "a1b2c3",
                      "agent_type": "dast-check-runner"}) + "\n"
    )

    token_usage_mod.write(runs_dir, "run-spend")
    lines = stream_log_mod.spend_lines(runs_dir, "run-spend")

    # The figures, not just their labels: `_sized` renders a count, and a line reporting raw integers or
    # the wrong kind is what an operator would have to re-derive from the artifact.
    total = token_usage_mod.collect(runs_dir, "run-spend").total
    assert lines[0] == (
        f"[INFO] model spend: {total.calls:,} calls, "
        f"{round(token_usage_mod.total_tokens(total) / 1e3):,}k tokens "
        f"(output {total.output:,}, thinking {total.thinking:,})"
    )
    exported = aist_export_mod.published_token_usage(runs_dir, "run-spend")["by_phase"]
    spent = token_usage_mod.collect(runs_dir, "run-spend").by_phase
    assert exported["3"]["calls"] == spent["1"].calls + spent["3"].calls
    assert "1" not in exported
    by_agent = lines[2]
    assert by_agent.startswith("[INFO] spend by agent: ")
    assert "dast-check-runner" in by_agent and "orchestrator" in by_agent


def test_two_transitions_in_one_second_keep_their_calls_apart(tmp_path, monkeypatch):
    """A phase that confirms it has nothing to do closes in under a second, and still owns its calls.

    The contract requires announcing such a phase, so back-to-back transitions are expected. Stamped
    to the second, both rows carry one time and every call between them lands on the later phase.
    """
    _Clock.start()
    monkeypatch.setattr(token_usage_mod.datetime, "datetime", _Clock)
    runs_dir = str(tmp_path / "runs")
    transcript = tmp_path / "session.jsonl"
    (tmp_path / "runs" / "run-fast").mkdir(parents=True)
    _transcript(transcript, [])
    _register(tmp_path / "runs", "run-fast", transcript)

    _state_set(_state_set_args("run-fast", "4"), runs_dir)
    _Clock.advance(1 / 600)  # 100 ms — the same wall-clock second
    at = _Clock.advance(1 / 600).isoformat(timespec="milliseconds")
    _transcript(transcript, [_assistant("m0", at, output=50)])
    (tmp_path / "runs" / "run-fast" / "activity.jsonl").write_text(
        json.dumps({"ts": at, "agent": "main", "agent_type": ""}) + "\n"
    )
    _Clock.advance(1 / 600)
    _state_set(_state_set_args("run-fast", "6"), runs_dir)

    by_phase = token_usage_mod.collect(runs_dir, "run-fast").by_phase

    assert by_phase["4"].calls == 1
    assert "6" not in by_phase


def test_the_first_phase_a_run_announces_is_recorded_even_when_it_moves_nothing(tmp_path, monkeypatch):
    """A run's state starts at phase 2, so announcing 2 changes no value — and must still be recorded.

    Recorded only on a change, the run keeps no timeline until phase 3, and everything Phase 2 spends
    — snapshot, the logging canary, the whole gate — is reported as unattributed.
    """
    _Clock.start()
    monkeypatch.setattr(token_usage_mod.datetime, "datetime", _Clock)
    runs_dir = str(tmp_path / "runs")
    transcript = tmp_path / "session.jsonl"
    (tmp_path / "runs" / "run-first").mkdir(parents=True)
    _transcript(transcript, [])
    _register(tmp_path / "runs", "run-first", transcript)

    _state_set(_state_set_args("run-first", "2"), runs_dir)
    at = _Clock.advance(5).isoformat(timespec="milliseconds")
    _transcript(transcript, [_assistant("m0", at, output=90)])
    (tmp_path / "runs" / "run-first" / "activity.jsonl").write_text(
        json.dumps({"ts": at, "agent": "main", "agent_type": ""}) + "\n"
    )

    by_phase = token_usage_mod.collect(runs_dir, "run-first").by_phase

    assert by_phase["2"].calls == 1
    assert "unattributed" not in by_phase


def test_an_agent_type_the_engine_did_not_author_does_not_reach_the_integrator(tmp_path, monkeypatch):
    """The envelope leaves the host from a process that cannot redact, so its keys are admitted by shape.

    An agent type is copied from the platform's `attributionAgent` and from the activity log; neither
    is a vocabulary this engine declares, and the envelope is served to the integrator.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-key", [("6", 1)])
    stored = token_usage_mod.write(runs_dir, "run-key")
    stored["by_agent_type"]["dast-check-runner\nAWS_SECRET_ACCESS_KEY=wJalrXUt"] = {
        "calls": 1, "input": 0, "output": 0, "cache_read": 0, "cache_creation": 0, "agents": 1,
    }
    (tmp_path / "runs" / "run-key" / "token-usage.json").write_text(json.dumps(stored))

    published = aist_export_mod.published_token_usage(runs_dir, "run-key")

    assert list(published["by_agent_type"]) == ["orchestrator"]


def test_the_metrics_endpoint_reports_what_each_step_spent(tmp_path, monkeypatch):
    """The gauge is registered into the live gateway's registry, where a raising collector takes the scrape.

    Its `phase` label carries the artifact's keys, so a step with no name would reach the store as a
    series of its own.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-metrics", [("6", 3), ("7", 1)])
    token_usage_mod.write(runs_dir, "run-metrics")
    collector = metrics_mod.RunTokenCollector(runs_dir)
    monkeypatch.setattr(
        metrics_mod.spool, "live_run_id", lambda *args, **kwargs: "run-metrics"
    )

    families = {family.name: family for family in collector.collect()}

    spend = {
        (sample.labels["phase"], sample.labels["kind"]): sample.value
        for sample in families["dast_run_tokens"].samples
    }
    assert spend[("6", "output")] == 300.0
    assert spend[("7", "output")] == 100.0
    calls = {
        sample.labels["agent_type"]: sample.value
        for sample in families["dast_run_model_calls"].samples
    }
    assert calls == {"orchestrator": 4.0}
    # This run recorded no verdict, so what a check cost is unknown. The family carries no series rather
    # than `tokens_per_check 0`, which is what a run that cost nothing would report — a dashboard alerting
    # on the figure cannot tell those apart.
    assert families["dast_run_economy"].samples == []

    # `/metrics` is served by the same credential-less process as the run log, to a scraper, so an
    # agent type the engine did not author is admitted by shape here as it is in the export.
    poisoned = json.loads((tmp_path / "runs" / "run-metrics" / "token-usage.json").read_text())
    poisoned["by_agent_type"]["dast-check-runner\nAWS_SECRET_ACCESS_KEY=wJalrXUt"] = {"calls": 9}
    (tmp_path / "runs" / "run-metrics" / "token-usage.json").write_text(json.dumps(poisoned))

    families = {family.name: family for family in collector.collect()}

    assert [
        sample.labels["agent_type"] for sample in families["dast_run_model_calls"].samples
    ] == ["orchestrator"]


def test_a_recorded_transition_carries_an_explicit_offset(tmp_path):
    """The timeline is written by one process and read by another, which need not share a zone.

    A naive local stamp read under a different `TZ` shifts every boundary by the offset, and
    `_phase_at` then charges whole phases to the wrong step — with figures that still look plausible.
    Written on the real clock, because a fake one supplies the very property under test.
    """
    (tmp_path / "runs" / "run-tz").mkdir(parents=True)

    token_usage_mod.record_phase(str(tmp_path / "runs"), "run-tz", "4")

    with open(run_folder.phase_timeline_file(str(tmp_path / "runs"), "run-tz")) as handle:
        row = json.loads(handle.read())
    assert datetime.datetime.fromisoformat(row["at"]).utcoffset() is not None


def test_a_phase_the_engine_does_not_know_is_not_published(tmp_path, monkeypatch):
    """The log line is served by a process holding no credentials, so it publishes a closed set only.

    The stored record is a file in the run tree, which is not a closed set; the membership test is
    what keeps a value the engine never authored out of the integration log.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-vocab", [("4", 1), ("6", 2)])
    stored = token_usage_mod.write(runs_dir, "run-vocab", closed_phase="4", closed_at="2026-08-16T09:31:00+00:00")
    stored["last_closed_phase"]["phase"] = "regression\nAWS_SECRET_ACCESS_KEY=wJalrXUt"
    (tmp_path / "runs" / "run-vocab" / "token-usage.json").write_text(json.dumps(stored))
    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-vocab")

    assert stream_log_mod._published_phase_cost(reader, {}) == ""


def test_a_transition_that_could_not_be_written_publishes_nothing(tmp_path, monkeypatch):
    """A record with no stamp cannot be suppressed after publication, so it is never published.

    Published once, every later `state-set` — one per wave, one per queue update — would re-announce
    the same closed step, which is the defect the stamp exists to remove.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-nostamp", [("4", 1), ("6", 2)])
    stored = token_usage_mod.write(runs_dir, "run-nostamp", closed_phase="4", closed_at="")
    (tmp_path / "runs" / "run-nostamp" / "token-usage.json").write_text(json.dumps(stored))
    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-nostamp")

    assert stream_log_mod._published_phase_cost(reader, {}) == ""


def test_a_spend_record_that_cannot_be_written_does_not_cost_the_state_change(tmp_path, monkeypatch):
    """Recording spend is never what the caller came for, so its failure does not take the phase with it.

    Raising here would fail `state-set`, whose exit code the run is gated on — a run would stop
    because its accounting could not be written.
    """
    _Clock.start()
    monkeypatch.setattr(token_usage_mod.datetime, "datetime", _Clock)
    runs_dir = str(tmp_path / "runs")
    (tmp_path / "runs" / "run-ro").mkdir(parents=True)
    _state_set(_state_set_args("run-ro", "4"), runs_dir)

    def _refuse(*args, **kwargs):
        raise OSError("read-only file system")

    monkeypatch.setattr(token_usage_mod, "write", _refuse)
    _state_set(_state_set_args("run-ro", "6"), runs_dir)

    state = json.loads((tmp_path / "runs" / "run-ro" / "run-state.json").read_text())
    assert state["phase"] == "6"


def test_an_unreadable_transcript_does_not_fail_the_audit(tmp_path, monkeypatch, capsys):
    """`audit` gates every run, and it calls the spend store; a raise there fails Phase 8 for every run.

    `write` catches `OSError` only, so a transcript whose `usage` is not a mapping raises
    `AttributeError` out of `collect` and reaches this handler.
    """
    from dastlib.cli import registry as registry_mod

    runs_dir = str(tmp_path / "runs")
    (tmp_path / "runs" / "run-bad").mkdir(parents=True)

    def _refuse(*args, **kwargs):
        raise AttributeError("'str' object has no attribute 'get'")

    monkeypatch.setattr(token_usage_mod, "write", _refuse)
    runtime = argparse.Namespace(layout=argparse.Namespace(runs_dir=runs_dir))

    registry_mod._store_token_usage(runtime, "run-bad")

    assert "token usage not recorded" in capsys.readouterr().out


def test_refreshing_the_figures_keeps_a_transition_the_gateway_has_not_published(tmp_path, monkeypatch):
    """`audit` and `dast tokens` both refresh the record without closing a phase.

    Dropping the pending transition costs the operator that step's line — the same loss `dast tokens`
    was fixed for, arriving instead from the command every run must pass.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-keep", [("4", 1), ("6", 2)])
    closed = token_usage_mod.write(
        runs_dir, "run-keep", closed_phase="4", closed_at="2026-08-16T09:31:00+00:00"
    )["last_closed_phase"]

    refreshed = token_usage_mod.write(runs_dir, "run-keep")

    assert refreshed["last_closed_phase"] == closed


def _audit_pair(run_id):
    """The two stream events one `dast audit` produces: the tool call, then its result."""
    issue = json.dumps({
        "type": "assistant",
        "message": {"content": [{
            "type": "tool_use", "id": "t-audit", "input": {"command": f"dast audit {run_id}"},
        }]},
    })
    result = json.dumps({
        "type": "user",
        "message": {"content": [{"type": "tool_result", "tool_use_id": "t-audit", "is_error": False}]},
    })
    return issue, result


def economy_total(runs_dir, run_id):
    """Every token the run spent, which the per-check figure divides."""
    return token_usage_mod.total_tokens(token_usage_mod.collect(runs_dir, run_id).total)


def test_a_contract_an_agent_opened_is_counted_and_the_work_it_was_spawned_to_do_is_not(tmp_path, monkeypatch):
    """The larger of the read overheads, and the one distinction that decides whether it is worth publishing.

    What counts is a file that IS the reader's own system prompt — an agent's contract, or the orchestrator's.
    Opening one puts a second copy of what the reader already holds into its context, and a spawn line could
    have replaced it. Everything else under `.claude/` is work the doctrine mandates and a spawn cannot
    carry: a check skill is the methodology the agent was spawned to apply, and a phase file, a scenario
    contract and the report format are handed out BY path precisely because the agent needs them whole.
    Counting those would make the figure rise when an agent obeys its contract and fall when it skips it,
    which is the one thing a cost counter must never do.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-contract", [("6", 2)])
    run_dir = tmp_path / "runs" / "run-contract"
    (run_dir / "check_results.json").write_text(json.dumps([{"item": "a"}]))
    with open(run_dir / "activity.jsonl", "a") as activity:
        for seq, command in enumerate((
            "cat .claude/agents/dast-check-runner.md",
            "sed -n 1,80p .claude/agents/dast-check-runner.md",
            "grep -n spawn .claude/commands/monthly-dast.md",
            # Mandated work, not overhead: the methodology, a phase file, the scenario contract. Then two
            # files that are not contracts at all.
            "cat .claude/commands/checks/tls-posture.md",
            "cat .claude/commands/monthly-dast-phases/phase-6.md",
            "cat .claude/commands/perimeter-pentest.md",
            "cat .claude/settings.json",
            "dast check --run-id run-contract --target t --item \"phase-6.md is readable\"",
        ), start=1):
            activity.write(json.dumps({"seq": seq, "agent": "main", "command": command}) + "\n")
    token_usage_mod.write(runs_dir, "run-contract")

    # The count travels to the integrator's export, where one run is compared with the last; the per-file
    # breakdown stays in the run's own record, because a file name is unbounded label cardinality.
    assert aist_export_mod.compute_run_metadata(
        "run-contract", runs_dir=runs_dir).token_usage["economy"]["contract_reads"] == 3
    economy = token_usage_mod.collect(runs_dir, "run-contract").economy.model_dump(by_alias=True, exclude_unset=True)
    assert [(row["artifact"], row["reads"]) for row in economy["by_contract"]] == [
        ("dast-check-runner.md", 2), ("monthly-dast.md", 1),
    ]
    # The operator reads this in the run log, named, so they know which contract to fold into a spawn.
    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-contract")
    issue, result = _audit_pair("run-contract")
    counter = stream_log_mod.StreamCounters()
    stream_log_mod.map_stream_line(issue, counter, None, reader)
    published = _published_line(stream_log_mod.map_stream_line(result, counter, None, reader))
    assert "3 contract files opened rather than carried in a spawn" in published


def test_the_run_log_tells_the_operator_what_one_check_cost_and_what_inflated_it(tmp_path, monkeypatch):
    """The figure the operator sizes the next run on, and the overheads that move it.

    Per-step cost cannot answer this: a harness change spreads across every step, so a run whose checks
    each got twice as expensive looks unremarkable step by step. Without the per-check figure and the
    overheads beside it, the operator learns the run got dearer from the bill instead of from the run.
    """
    runs_dir = _run_through_phases(tmp_path, monkeypatch, "run-econ", [("6", 4), ("8", 1)])
    run_dir = tmp_path / "runs" / "run-econ"
    (run_dir / "check_results.json").write_text(json.dumps([{"item": "a"}, {"item": "b"}]))
    with open(run_dir / "activity.jsonl", "a") as activity:
        activity.write(json.dumps({
            "seq": 1, "agent": "main",
            "command": "until [ -f dast/runtime/runs/run-econ/logs/nmap.log ]; do sleep 5; done",
        }) + "\n")
        activity.write(json.dumps({
            "seq": 2, "agent": "main",
            "command": "python3 -c \"import json; json.load(open('check_results.json'))\"",
        }) + "\n")
        # Neither of these is an overhead, and counting either would inflate the figure the operator sizes
        # the next run by: a `sleep` between two probes is a courtesy to the target, and naming an artifact
        # in a verdict is not reading it.
        activity.write(json.dumps({
            "seq": 3, "agent": "main",
            "command": "curl -s https://target/a && sleep 2 && curl -s https://target/b",
        }) + "\n")
        activity.write(json.dumps({
            "seq": 4, "agent": "main",
            "command": "dast check --run-id run-econ --target t --item \"check_results.json is world-readable\"",
        }) + "\n")
        # An artifact the contract tells an agent to open is not a hand-read: counting it would charge the
        # run for doing what it was told, and the figure is what an operator sizes the next run by.
        activity.write(json.dumps({
            "seq": 5, "agent": "main", "command": "cat dast/runtime/runs/run-econ/run-state.json",
        }) + "\n")
    token_usage_mod.write(runs_dir, "run-econ")

    reader = functools.partial(stream_log_mod.recorded_token_usage, runs_dir, "run-econ")
    issue, result = _audit_pair("run-econ")
    counter = stream_log_mod.StreamCounters()
    stream_log_mod.map_stream_line(issue, counter, None, reader)
    published = _published_line(stream_log_mod.map_stream_line(result, counter, None, reader))

    assert published is not None
    assert "tokens/check over 2 checks" in published
    assert "1 wait loops" in published
    assert "1 hand-reads" in published
    # The same answer reaches the integrator's export, which is where a run is compared to the last one.
    economy = aist_export_mod.compute_run_metadata("run-econ", runs_dir=runs_dir).token_usage["economy"]
    assert economy["checks"] == 2
    assert economy["tokens_per_check"] == round(economy_total(runs_dir, "run-econ") / 2)
    assert economy["waits"] == 1


def _client_account(**models):
    """The client's running account record, one `(input, output, cache_read)` triple per model it called."""
    return {"type": message_blocks.EventType.CLIENT_ACCOUNT.value, "modelUsage": {
        model: {"inputTokens": tokens[0], "outputTokens": tokens[1], "cacheReadInputTokens": tokens[2],
                "cacheCreationInputTokens": 0}
        for model, tokens in models.items()
    }}


def _job_session(runs_dir, run_id, session_id, transcript, *, job_id, attempt, phase="6"):
    session_registry_mod.register(
        str(runs_dir), run_id, session_id=session_id,
        facts=session_registry_mod.SessionUpdate(
            job_id=job_id, attempt=attempt, phase=phase, agent_type="dast-check-runner", transcript=str(transcript),
        ),
    )


def test_calls_that_leave_no_message_are_counted_once_from_the_clients_account(tmp_path):
    """A fetched page summarised on a small model is spend the transcript's messages never show.

    The account is cumulative across a resumed session, so it is counted from its last record, not per record.
    """
    runs_dir = tmp_path / "runs"
    (runs_dir / "run-account").mkdir(parents=True)
    transcript = tmp_path / "job.jsonl"
    _transcript(transcript, [
        _assistant("first", "2026-08-16T10:00:00Z", output=100, cache_read=5_000),
        _client_account(main=(1, 100, 5_000), small=(700, 40, 0)),
        # Resumed for a correction: one more message, and the account restated in full.
        _assistant("second", "2026-08-16T10:05:00Z", output=50, cache_read=6_000),
        _client_account(main=(2, 150, 11_000), small=(700, 40, 0)),
    ])
    _job_session(runs_dir, "run-account", "s1", transcript, job_id="floor-authn", attempt=1)

    total = token_usage_mod.collect(str(runs_dir), "run-account").total

    assert (total.input, total.output, total.cache_read, total.calls) == (702, 190, 11_000, 2)


def test_each_job_reports_what_its_settled_and_discarded_attempts_cost_and_the_integrator_receives_it(tmp_path):
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    from tests.conftest import register_plan_rows

    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "run-jobs"
    (run_dir / "work").mkdir(parents=True)
    register_plan_rows(run_dir, "AUTH-1", item="login", target="https://qa.example.test", skill="authn")
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", inputs=["AUTH-1"], plan_rows=["AUTH-1"], scope=["https://qa.example.test"],
                      status=JobStatus.COMPLETED, attempt=2)
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-jobs")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    refused, settled = tmp_path / "attempt-1.jsonl", tmp_path / "attempt-2.jsonl"
    _transcript(refused, [_assistant("a1", "2026-08-16T10:00:00Z", output=300)])
    _transcript(settled, [_assistant("a2", "2026-08-16T11:00:00Z", output=200)])
    _job_session(runs_dir, "run-jobs", "s1", refused, job_id=job.job_id, attempt=1)
    _job_session(runs_dir, "run-jobs", "s2", settled, job_id=job.job_id, attempt=2)

    spend = token_usage_mod.collect(str(runs_dir), "run-jobs").by_job[job.job_id]
    published = aist_export_mod.compute_run_metadata("run-jobs", runs_dir=str(runs_dir)).token_usage["by_job"]

    assert (spend.checks, spend.attempts, spend.accepted_attempt, spend.discarded_attempts) == (["authn"], 2, 2, 1)
    assert (spend.accepted.output, spend.discarded.output) == (200, 300)
    assert published[job.job_id]["accepted"]["output"] == 200
    assert published[job.job_id]["discarded"]["output"] == 300
    assert published[job.job_id]["checks"] == ["authn"]


def test_a_completed_attempt_later_reopened_stays_accepted_spend(tmp_path):
    """The ledger answers both a reopened completed attempt and the one completed after it as accepted."""
    from dastlib.domain.workflow_models import EndedAttempt, JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-reopen" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", status=JobStatus.COMPLETED, attempt=2,
                      ended_attempts=[EndedAttempt(attempt=1, outcome="accepted")])
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-reopen")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    first, second = tmp_path / "first.jsonl", tmp_path / "second.jsonl"
    _transcript(first, [_assistant("a1", "2026-08-16T10:00:00Z", output=300)])
    _transcript(second, [_assistant("a2", "2026-08-16T11:00:00Z", output=200)])
    _job_session(runs_dir, "run-reopen", "s1", first, job_id=job.job_id, attempt=1)
    _job_session(runs_dir, "run-reopen", "s2", second, job_id=job.job_id, attempt=2)

    spend = token_usage_mod.collect(str(runs_dir), "run-reopen").by_job[job.job_id]

    assert (spend.accepted_attempt, spend.discarded_attempts, spend.accepted.output) == (2, 0, 500)


def test_a_session_the_job_still_holds_is_charged_as_running_not_discarded(tmp_path):
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-live" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", status=JobStatus.RUNNING, attempt=1)
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-live")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    transcript = tmp_path / "live.jsonl"
    _transcript(transcript, [_assistant("live", "2026-08-16T10:00:00Z", output=120)])
    _job_session(runs_dir, "run-live", "s1", transcript, job_id=job.job_id, attempt=1)

    spend = token_usage_mod.collect(str(runs_dir), "run-live").by_job[job.job_id]

    assert (spend.running.output, spend.discarded.output, spend.discarded_attempts) == (120, 0, 0)


@pytest.mark.parametrize(("lifecycle", "bucket"), [("stopped", "discarded"), ("not-a-lifecycle", "running")])
def test_a_held_sessions_bucket_follows_the_runs_lifecycle_and_an_unreadable_one_fails_nothing(
    tmp_path, lifecycle, bucket,
):
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-over" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", status=JobStatus.RUNNING, attempt=1)
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-over")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    pathlib.Path(run_folder.run_state_file(str(runs_dir), "run-over")).write_text(
        json.dumps({"phase": "6", "lifecycle": lifecycle}), encoding="utf-8")
    transcript = tmp_path / "held.jsonl"
    _transcript(transcript, [_assistant("held", "2026-08-16T10:00:00Z", output=120)])
    _job_session(runs_dir, "run-over", "s1", transcript, job_id=job.job_id, attempt=1)

    spend = token_usage_mod.collect(str(runs_dir), "run-over").by_job[job.job_id]

    assert getattr(spend, bucket).output == 120


def test_an_export_told_the_run_is_over_charges_an_attempt_still_held_as_discarded(tmp_path):
    """The one caller that knows the run is over before its lifecycle says so states it, and the export obeys."""
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-filed" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", status=JobStatus.RUNNING, attempt=1)
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-filed")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    transcript = tmp_path / "held.jsonl"
    _transcript(transcript, [_assistant("held", "2026-08-16T10:00:00Z", output=120)])
    _job_session(runs_dir, "run-filed", "s1", transcript, job_id=job.job_id, attempt=1)

    exported = aist_export_mod.published_token_usage(str(runs_dir), "run-filed", run_over=True)["by_job"][job.job_id]

    assert (exported["running"]["output"], exported["discarded"]["output"]) == (0, 120)


def test_transcript_lines_of_the_wrong_shape_are_skipped_not_fatal(tmp_path):
    """A transcript is the platform's; a line it wrote in another shape costs that line, never every reader of
    the run's spend — the finalizer filing the run among them."""
    runs_dir = tmp_path / "runs"
    (runs_dir / "run-odd").mkdir(parents=True)
    transcript = tmp_path / "odd.jsonl"
    transcript.write_text("\n".join(json.dumps(line) for line in (
        {"type": "assistant", "message": "not a mapping"},
        {"type": "assistant", "message": {"id": "a", "usage": "not a mapping"}},
        {"type": "assistant", "message": {"id": {"nested": 1}, "usage": {"output_tokens": "12"}}},
        ["a", "list"],
        {"type": "assistant", "timestamp": "2026-08-16T10:00:00Z",
         "message": {"id": "b", "usage": {"output_tokens": 30}}},
    )) + "\n", encoding="utf-8")
    _job_session(runs_dir, "run-odd", "s1", transcript, job_id="floor-authn", attempt=1)

    total = token_usage_mod.collect(str(runs_dir), "run-odd").total
    assert (total.output, total.calls) == (42, 2), "a line that describes no call is not one"


def test_a_child_agents_spend_is_counted_once_although_the_parents_account_includes_it(tmp_path):
    runs_dir = tmp_path / "runs"
    (runs_dir / "run-child").mkdir(parents=True)
    parent = tmp_path / "parent.jsonl"
    child = tmp_path / "parent" / "subagents" / "agent-abc.jsonl"
    _transcript(child, [_assistant("child-call", "2026-08-16T10:01:00Z", output=600)])
    _transcript(parent, [
        _assistant("parent-call", "2026-08-16T10:00:00Z", output=100),
        _client_account(main=(2, 700, 0)),
    ])
    _job_session(runs_dir, "run-child", "parent", parent, job_id="floor-authn", attempt=1)
    session_registry_mod.register(
        str(runs_dir), "run-child", session_id="parent", agent_id="abc",
        facts=session_registry_mod.SessionUpdate(job_id="floor-authn", attempt=1, phase="6", transcript=str(child)),
    )

    assert token_usage_mod.collect(str(runs_dir), "run-child").total.output == 700


def test_a_session_driving_several_runs_adds_no_account_it_cannot_place_in_this_runs_window(tmp_path):
    runs_dir = _armed_run(
        tmp_path, "run-window",
        records=[_assistant("in-window", "2026-08-16T14:00:00Z", output=100),
                 _client_account(main=(1, 100, 0), small=(5_000, 300, 0))],
        activity=[{"ts": "2026-08-16T14:00:00", "agent": "main", "agent_type": ""}],
    )

    total = token_usage_mod.collect(runs_dir, "run-window").total

    assert (total.input, total.output) == (1, 100)


def test_a_refusal_answered_in_the_same_session_is_still_a_discarded_attempt(tmp_path):
    """The integrator reads how often a job was refused; one session for both attempts must not hide it."""
    from dastlib.domain.workflow_models import EndedAttempt, JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-hot" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", status=JobStatus.COMPLETED, attempt=2, session_attempt=1,
                      ended_attempts=[EndedAttempt(attempt=1, outcome="rejected")])
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-hot")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    transcript = tmp_path / "session.jsonl"
    _transcript(transcript, [_assistant("both", "2026-08-16T10:00:00Z", output=250)])
    for attempt in (1, 2):
        _job_session(runs_dir, "run-hot", "s1", transcript, job_id=job.job_id, attempt=attempt)

    spend = token_usage_mod.collect(str(runs_dir), "run-hot").by_job[job.job_id]

    assert (spend.attempts, spend.discarded_attempts, spend.accepted.output, spend.discarded.output) == (2, 1, 250, 0)


def test_a_session_continued_after_its_experiment_is_one_attempt_and_its_whole_spend_is_accepted(tmp_path):
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-cont" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", inputs=["AUTH-1"], scope=["https://qa.example.test"],
                      status=JobStatus.COMPLETED, attempt=3,
                      operations=[{"operation_id": f"op-{n}", "attempt": n, "state": "completed",
                                   "requested_at": "2026-08-16T10:30:00Z", "request": {
                                       "argv": ["true"], "deadline": "2026-08-16T11:00:00Z", "description": "wait"}}
                                  for n in (1, 2)])
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-cont")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    transcript = tmp_path / "session.jsonl"
    _transcript(transcript, [_assistant("before", "2026-08-16T10:00:00Z", output=200),
                             _assistant("after", "2026-08-16T11:00:00Z", output=50)])
    # The one session was opened on attempt 1 and continued on each later claim; its row carries the latest.
    for attempt in (1, 2, 3):
        _job_session(runs_dir, "run-cont", "s1", transcript, job_id=job.job_id, attempt=attempt)

    spend = token_usage_mod.collect(str(runs_dir), "run-cont").by_job[job.job_id]

    assert (spend.attempts, spend.discarded_attempts, spend.accepted.output, spend.discarded.output) == (1, 0, 250, 0)



def test_a_child_agent_of_a_continued_session_is_part_of_its_one_attempt(tmp_path):
    from dastlib.domain.workflow_models import JobLedger, JobStatus, WorkflowJob

    runs_dir = tmp_path / "runs"
    (runs_dir / "run-kid" / "work").mkdir(parents=True)
    job = WorkflowJob(job_id="row-floor-AUTH-1", purpose="check", agent_contract="check", objective="Check login",
                      phase="6", inputs=["AUTH-1"], scope=["https://qa.example.test"],
                      status=JobStatus.COMPLETED, attempt=2,
                      operations=[{"operation_id": f"op-{n}", "attempt": n, "state": "completed",
                                   "requested_at": "2026-08-16T10:30:00Z", "request": {
                                       "argv": ["true"], "deadline": "2026-08-16T11:00:00Z", "description": "wait"}}
                                  for n in (1,)])
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), "run-kid")).write_text(
        JobLedger(jobs=[job]).model_dump_json(), encoding="utf-8")
    parent = tmp_path / "parent.jsonl"
    child = tmp_path / "parent" / "subagents" / "agent-kid.jsonl"
    _transcript(parent, [_assistant("parent-call", "2026-08-16T10:00:00Z", output=100)])
    _transcript(child, [_assistant("child-call", "2026-08-16T10:01:00Z", output=600)])
    # The child was ingested on the session's first claim; the session itself was continued on the second.
    session_registry_mod.register(
        str(runs_dir), "run-kid", session_id="s1", agent_id="kid",
        facts=session_registry_mod.SessionUpdate(job_id=job.job_id, attempt=1, phase="6", transcript=str(child)),
    )
    for attempt in (1, 2):
        _job_session(runs_dir, "run-kid", "s1", parent, job_id=job.job_id, attempt=attempt)

    spend = token_usage_mod.collect(str(runs_dir), "run-kid").by_job[job.job_id]

    assert (spend.attempts, spend.discarded_attempts, spend.accepted.output, spend.discarded.output) == (1, 0, 700, 0)


def test_a_compatible_servers_partial_per_call_usage_gives_way_to_the_clients_account(tmp_path):
    """Streamed through a compatible server, a transcript can record each call's whole prompt and no output; what
    the client was finally told is in its account."""
    runs_dir = tmp_path / "runs"
    (runs_dir / "run-partial").mkdir(parents=True)
    transcript = tmp_path / "job.jsonl"
    _transcript(transcript, [
        _assistant("first", "2026-08-16T10:00:00Z", output=0),
        _assistant("second", "2026-08-16T10:01:00Z", output=0),
        _client_account(local=(300, 120, 9_000)),
    ])
    _job_session(runs_dir, "run-partial", "s1", transcript, job_id="floor-authn", attempt=1)

    total = token_usage_mod.collect(str(runs_dir), "run-partial").total

    assert (total.input, total.output, total.cache_read, total.calls) == (300, 120, 9_000, 2)
