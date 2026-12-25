"""A job session that answers again after its first terminal result keeps every answer as a receipt, settles on
the first, and is recoverable only after a completed exit."""

import json

import pytest
from dastlib import message_blocks
from dastlib.findings.transcript_reconciliation import transcript_reconciliation
from dastlib.run import session_registry
from dastlib.run.runner_one_shot import PUBLISHED_DETAIL_CHARS, OneShotStream, recovered_response
from dastlib.secret_scrub import ProjectRedactor
from pydantic import ValidationError

RUN_ID = "run-late-answers"


def _result(job_id, *, detail, num_turns, cost, status="vuln"):
    """One `result` event as the CLI's stream-json emits it at the end of a session turn."""
    return {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "num_turns": num_turns,
        "total_cost_usd": cost,
        "structured_output": {
            "run_id": RUN_ID,
            "job_id": job_id,
            "attempt": 1,
            "outcome": "completed",
            "payload": {"results": [{"verdict": {"check_id": job_id, "status": status, "evidence_seqs": "1,2"}}]},
            "detail": detail,
        },
        "usage": {
            "input_tokens": 4,
            "output_tokens": 100,
            "cache_read_input_tokens": 1000,
            "cache_creation_input_tokens": 10,
        },
    }


#: Two sessions that answered, then answered again with a different body before their stream stopped: the
#: first job twice, the second three times. Cost is cumulative across a session, so it rises per answer.
TWO_ANSWERS = [
    _result("job-a", detail="first answer", num_turns=39, cost=8.5),
    _result("job-a", detail="second answer", num_turns=3, cost=10.5),
]
THREE_ANSWERS = [
    _result("job-b", detail="first answer", num_turns=68, cost=9.5),
    _result("job-b", detail="second answer", num_turns=3, cost=10.25),
    _result("job-b", detail="third answer", num_turns=3, cost=11.75),
]


@pytest.mark.parametrize(
    ("events", "calls", "cost"),
    [(TWO_ANSWERS, 42, 10.5), (THREE_ANSWERS, 74, 11.75)],
    ids=["two-answers", "three-answers"],
)
def test_late_answers_are_retained_and_the_first_answer_settles(tmp_path, events, calls, cost):
    job_id = events[0]["structured_output"]["job_id"]

    def retain(terminal):
        session_registry.register(
            str(tmp_path),
            RUN_ID,
            session_id="session",
            terminal_response=terminal,
            response_invocation="original-process",
            facts=session_registry.SessionUpdate(job_id=job_id, attempt=1),
        )

    stream = OneShotStream(ProjectRedactor((), ()), on_terminal=retain)
    stream.consume(json.dumps(events[0]), lambda _line: None)
    assert session_registry.lookup(str(tmp_path), RUN_ID, session_id="session").terminal_responses[0].event == events[0]
    assert recovered_response(str(tmp_path), RUN_ID, session_id="session", attempt=1) is None
    for event in events[1:]:
        stream.consume(json.dumps(event), lambda _line: None)
    assert stream.terminal.payload == events[0]
    assert stream.settle(0) == (events[0]["structured_output"], "")
    row = session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session",
        facts=session_registry.SessionUpdate(
            process_state=session_registry.ProcessState.EXITED,
            terminal_event=session_registry.CLEAN_PROCESS_EXIT,
        ),
    )
    assert len(row.terminal_responses) == len(events)
    assert row.usage.calls == calls
    assert row.cost_usd == cost
    assert recovered_response(
        str(tmp_path), RUN_ID, session_id="session", attempt=1) == events[0]["structured_output"]


def test_repeated_same_answer_is_idempotent_but_requires_clean_exit(tmp_path):
    event = _result("job-c", detail="the one answer", num_turns=75, cost=6.75, status="inconclusive")
    for _ in range(2):
        session_registry.register(
            str(tmp_path),
            RUN_ID,
            session_id="session",
            terminal_response=message_blocks.TerminalEvent.from_frame(event),
            response_invocation="one-process",
            facts=session_registry.SessionUpdate(attempt=1),
        )
    row = session_registry.lookup(str(tmp_path), RUN_ID, session_id="session")
    assert len(row.terminal_responses) == 1
    assert row.usage.calls == 75
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session",
        usage=session_registry.SessionUsage.from_platform_response(event["usage"], num_turns=75),
        facts=session_registry.SessionUpdate(attempt=1),
    )
    assert session_registry.lookup(str(tmp_path), RUN_ID, session_id="session").usage == row.usage
    assert recovered_response(str(tmp_path), RUN_ID, session_id="session", attempt=1) is None
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session",
        facts=session_registry.SessionUpdate(
            process_state=session_registry.ProcessState.EXITED,
            terminal_event=session_registry.process_exit_event(143),
        ),
    )
    assert recovered_response(str(tmp_path), RUN_ID, session_id="session", attempt=1) is None
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session",
        facts=session_registry.SessionUpdate(terminal_event="process-exit:0"),
    )
    assert recovered_response(str(tmp_path), RUN_ID, session_id="session", attempt=1) == event["structured_output"]
    assert recovered_response(str(tmp_path), RUN_ID, session_id="session", attempt=2) is None


def test_a_misspelt_fact_fails_the_write_instead_of_registering_a_row_that_carries_nothing(tmp_path):
    """The call fails where it is written, and the registry stays empty.

    Two of the writers are hook scripts that swallow every exception, so the alternative is a row that
    looks complete and carries nothing: `transcript_records` then returns no transcript and the audit
    certifies as reconciling a run whose commands it never checked.
    """
    with pytest.raises(ValidationError):
        session_registry.register(
            str(tmp_path),
            RUN_ID,
            session_id="session-misspelt",
            facts=session_registry.SessionUpdate(transcrpt="/transcripts/session.jsonl"),
        )

    assert session_registry.lookup(str(tmp_path), RUN_ID, session_id="session-misspelt") is None


def test_a_transcript_naming_no_file_leaves_the_run_reconcilable(tmp_path):
    """A spawn that stops before the platform writes its transcript still reaches the hook, which
    reports the path the payload named. Recorded, that path is indistinguishable from a transcript
    removed after the fact, so the audit reports the whole run's log as unchecked.
    """
    written = tmp_path / "session.jsonl"
    written.write_text("", encoding="utf-8")
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session-written",
        facts=session_registry.SessionUpdate(transcript=str(written)),
    )
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session-written",
        agent_id="sub-aborted",
        facts=session_registry.SessionUpdate(
            agent_type="dast-check-runner", transcript=str(tmp_path / "never-written.jsonl")
        ),
    )

    reconciliation = transcript_reconciliation(str(tmp_path), RUN_ID)

    assert reconciliation.unreadable == ()
    assert reconciliation.countable is True
    # Visible rather than dropped: the audit can say the platform wrote no transcript for that session
    # without that answer joining the ones it reads as a prevented reconciliation.
    assert reconciliation.unwritten == ("never-written.jsonl",)
    # The aborted spawn is still on the record — what moves is only the path nothing wrote.
    aborted = session_registry.lookup(
        str(tmp_path), RUN_ID, session_id="session-written", agent_id="sub-aborted")
    assert (aborted.agent_type, aborted.transcript) == ("dast-check-runner", "")
    assert aborted.transcript_unwritten == str(tmp_path / "never-written.jsonl")


def test_a_parent_session_transcript_that_resolves_to_nothing_still_fails_the_audit(tmp_path):
    """Every other transcript of a run hangs off its session's own, so one that does not resolve is a
    reconciliation nobody performed — not a spawn with nothing to reconcile. The child-agent case this
    separation exists for must not reclassify it."""
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session-vanished",
        facts=session_registry.SessionUpdate(transcript=str(tmp_path / "parent.jsonl")),
    )

    reconciliation = transcript_reconciliation(str(tmp_path), RUN_ID)

    assert [row.split(":")[0] for row in reconciliation.unreadable] == ["parent.jsonl"]
    assert reconciliation.unwritten == ()
    assert reconciliation.countable is False


def test_a_transcript_the_platform_writes_late_stops_being_reported_as_unwritten(tmp_path):
    """Two writers report a child agent's transcript: the stop hook, which can name it before the file
    appears, and the `subagents/` sweep, which registers it once it is there. Held as two fields that
    never clear each other, the audit says no transcript was written for a session whose transcript it
    has just reconciled."""
    late = tmp_path / "late.jsonl"
    for _ in range(2):
        session_registry.register(
            str(tmp_path),
            RUN_ID,
            session_id="session-late",
            agent_id="sub-late",
            facts=session_registry.SessionUpdate(transcript=str(late)),
        )
        late.write_text("", encoding="utf-8")

    row = session_registry.lookup(str(tmp_path), RUN_ID, session_id="session-late", agent_id="sub-late")

    assert (row.transcript, row.transcript_unwritten) == (str(late), "")


def test_a_new_agent_row_carries_the_job_its_parent_session_is_serving(tmp_path):
    """A subagent's row is opened from its session's, and that is the only place it learns its job.

    The PostToolUse hook opens an agent row stating nothing but the agent's type, so a row that did
    not inherit would carry no `job_id`: `execution_by_job` skips such a row without a word, and the
    activity trail files that agent's commands under an empty job, attempt 0 and no phase.
    """
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session-with-subagents",
        facts=session_registry.SessionUpdate(job_id="row-floor-auth", attempt=2, phase="6"),
    )

    row = session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id="session-with-subagents",
        agent_id="sub-1",
        facts=session_registry.SessionUpdate(agent_type="dast-check-runner"),
    )

    assert (row.job_id, row.attempt, row.phase) == ("row-floor-auth", 2, "6")
    assert row.agent_type == "dast-check-runner"


def test_a_writer_reporting_an_earlier_attempt_leaves_the_live_one_alone(tmp_path):
    """A hook from a killed attempt can report after its successor has started.

    Its facts are stale by definition, and the registry is what says which session is live: letting
    them land would point `process_id` at a process that has exited and leave the run looking for it.
    """
    session_id = "session-relaunched"
    session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id=session_id,
        facts=session_registry.SessionUpdate(
            job_id="job-d", attempt=2, phase="6", process_id=4242,
            process_state=session_registry.ProcessState.RUNNING,
        ),
    )

    row = session_registry.register(
        str(tmp_path),
        RUN_ID,
        session_id=session_id,
        facts=session_registry.SessionUpdate(
            job_id="job-d", attempt=1, phase="3", process_id=11,
            process_state=session_registry.ProcessState.EXITED,
        ),
    )

    assert (row.attempt, row.phase, row.process_id) == (2, "6", 4242)
    assert row.process_state == session_registry.ProcessState.RUNNING


def test_duplicate_notifications_do_not_invalidate_identical_results():
    event = TWO_ANSWERS[0]
    stream = OneShotStream(ProjectRedactor((), ()))
    for _ in range(3):
        stream.consume(json.dumps(event), lambda _line: None)
    assert stream.settle(0) == (event["structured_output"], "")


def test_a_launch_the_cli_refused_is_not_retried_to_the_full_attempt_bound():
    """A process that spoke no protocol was refused before a session began.

    Its cause answers the same way every attempt, so it counts against `RetryPolicy`'s futile bound
    instead of the attempt bound.
    """
    stream = OneShotStream(ProjectRedactor((), ()))
    stream.note_diagnostic('Error: --json-schema is not a valid JSON Schema: unknown keyword "x"',
                           lambda _line: None)

    assert stream.launch_refused is True


def test_a_session_that_spoke_and_then_stumbled_keeps_its_whole_budget():
    """One stray non-protocol line mid-session is not a refused launch, and may well settle next time."""
    stream = OneShotStream(ProjectRedactor((), ()))
    stream.consume(json.dumps({"type": "system", "subtype": "init"}), lambda _line: None)
    stream.consume("a stray warning that is not protocol", lambda _line: None)

    assert stream.launch_refused is False


def test_a_reason_cut_to_length_never_publishes_part_of_a_credential():
    """Cut first, the piece of the credential left at the end matches no known secret."""
    secret = "sk-" + "S" * 40
    stream = OneShotStream(ProjectRedactor([(secret, "account.token")], []))
    words = "x" * (PUBLISHED_DETAIL_CHARS - 20) + " " + secret
    stream.consume(json.dumps({"type": "result", "subtype": "error_during_execution", "is_error": True,
                               "num_turns": 1, "result": words, "errors": [words]}), lambda _line: None)

    assert "sk-S" not in stream.settle(1)[1]


def test_a_refused_launch_is_recorded_with_the_sentence_the_process_printed():
    """The stored failure names the cause where it is read, instead of counting unreadable lines."""
    published = []
    stream = OneShotStream(ProjectRedactor([("sk-SECRET", "account.token")], []))
    stream.note_diagnostic("Error: --json-schema is not a valid JSON Schema (token sk-SECRET)",
                           published.append)

    _structured, detail = stream.settle(1)
    assert "--json-schema is not a valid JSON Schema" in detail
    assert "sk-SECRET" not in detail and "«redacted:account.token»" in detail
    # The published session log is the artifact the incident needed; it carries the same redacted line.
    assert published == ["Error: --json-schema is not a valid JSON Schema (token «redacted:account.token»)"]


def test_mid_session_output_is_counted_but_never_quoted_into_the_stored_result():
    """A settled result is durable history the backup carries off-box, so it quotes no in-session text.

    `dast/config/backup-excludes.txt` keeps the raw stream out of third-party storage because this
    redactor cannot recognise a credential the target itself minted; a line printed after the session
    began may carry one, so only a refused launch — which precedes any target contact — is quoted.
    """
    stream = OneShotStream(ProjectRedactor((), ()))
    stream.consume(json.dumps({"type": "system", "subtype": "init"}), lambda _line: None)
    stream.consume("Authorization: Bearer target-minted-value", lambda _line: None)

    _structured, detail = stream.settle(1)
    assert detail == "session produced 1 non-protocol lines"
    assert "target-minted-value" not in detail
