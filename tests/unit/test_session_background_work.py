"""A job session's own background work: what settles the job, and how long the session is kept.

The client stays alive while background tasks the session started still run, and wakes the session for each
one that ends. A session that answers is settled on that answer, whatever the client does afterwards, and is
owed only a short drain. A session that must wait for its work declares an interim wait: it is kept until
the work wakes it or its deadline passes, and is never kept past that.

Each case drives a real child process through `invoke_process`, with real signals and the real session
registry; the child speaks the client's stream protocol in the shape these cases state.
"""

import datetime
import json
import os
import sys
import time
from functools import partial

import pytest
from dastlib import claude_backend
from dastlib.run import runner_one_shot, session_registry
from dastlib.secret_scrub import ProjectRedactor

RUN_ID = "run-session-background-work"
#: The run-stop cooperative grace, far longer than anything a settled or expired session is owed.
RUN_STOP_GRACE = 120
#: Wall time inside which a session these cases expect stopped promptly must have returned.
PROMPT = 15


def _result(*, outcome="completed", detail="", operation=None, num_turns=3, structured=True):
    event = {"type": "result", "subtype": "success", "is_error": False, "num_turns": num_turns,
             "usage": {"input_tokens": 1, "output_tokens": 1}}
    if structured:
        event["structured_output"] = {
            "run_id": RUN_ID, "job_id": "job", "attempt": 1, "outcome": outcome, "detail": detail,
            "payload": None if outcome == "waiting" else
            {"results": [{"verdict": {"check_id": "C-1", "status": "safe", "evidence_seqs": "1"}}]},
            **({"operation": operation} if operation is not None else {}),
        }
    return event


def _tasks(*task_ids):
    return {"type": "system", "subtype": "background_tasks_changed", "tasks": [{"task_id": t} for t in task_ids]}


def _waiting(seconds, description="nuclei over the assigned host"):
    deadline = datetime.datetime.now(datetime.UTC) + datetime.timedelta(seconds=seconds)
    return _result(outcome="waiting", operation={"deadline": deadline.isoformat(), "description": description})


_REFUSED = {"type": "system", "subtype": "api_retry", "error": "rate_limit", "error_status": 429}
_SPOKE = {"type": "assistant", "message": {"content": [{"type": "text", "text": "Removing upload-1"}]}}


def _session(tmp_path, steps, *, wait_ceiling=600, sentinel=None, watches_stop=True, waits_out_capacity=True):
    """Run a child that prints each frame (a number is a pause in seconds), then idles as a client would."""
    lines = ["import sys, time", "sys.stdin.read()"]
    for step in steps:
        if step == "import signal":
            lines.append("import signal; signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))")
        elif isinstance(step, int | float):
            lines.append(f"time.sleep({step})")
        elif step == "stop-run":
            lines.append(f"open({str(sentinel)!r}, 'w').close()")
        elif step == "exit":
            lines.append("sys.exit(0)")
        else:
            lines.append(f"print({json.dumps(step)!r}, flush=True)")
    lines.append("time.sleep(300)")
    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", "\n".join(lines)], project_root=str(tmp_path), instruction="packet",
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
        grace_seconds=RUN_STOP_GRACE, poll_seconds=0.05, wait_ceiling_seconds=wait_ceiling,
        sentinel_path=str(sentinel or ""), watches_stop=watches_stop,
    )
    started = time.monotonic()
    with (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, claude_backend.ClaudeConnection(
                {**os.environ, claude_backend.WAIT_OUT_CAPACITY: "1" if waits_out_capacity else ""},
                None, ProjectRedactor((), ())), log,
            register=partial(session_registry.register, str(tmp_path), RUN_ID, session_id="session"),
            requested=lambda: False,
        )
    row = session_registry.lookup(str(tmp_path), RUN_ID, session_id="session")
    return outcome, time.monotonic() - started, row


@pytest.fixture
def short_drain(monkeypatch):
    monkeypatch.setattr(runner_one_shot, "RESULT_DRAIN_SECONDS", 1)


def test_an_answer_settles_the_job_whatever_its_leftover_background_work_does_afterwards(tmp_path, short_drain):
    first = _result(detail="scan complete, 0 matches")
    outcome, elapsed, row = _session(tmp_path, [
        _tasks("timer-1", "timer-2"), first,
        # A leftover timer ends: the client opens a turn of its own, settles it empty, then the model rewords.
        {"type": "system", "subtype": "task_notification", "task_id": "timer-1", "status": "completed"},
        {"type": "system", "subtype": "init"}, _result(num_turns=0, structured=False),
        {"type": "system", "subtype": "init"}, _result(detail="scan complete, 0 matches, timers done"),
    ])

    assert (outcome.detail, outcome.structured_output) == ("", first["structured_output"])
    assert elapsed < PROMPT, f"an answered session was kept {elapsed:.0f}s"
    assert session_registry.completed_process_exit(row.terminal_event)
    assert runner_one_shot.recovered_response(
        str(tmp_path), RUN_ID, session_id="session", attempt=1) == first["structured_output"]


def test_an_answered_client_that_exits_on_its_own_terms_when_stopped_still_settles(tmp_path, short_drain):
    """A client that handles the drain's SIGTERM itself exits `128 + SIGTERM`, not killed; that is the same stop."""
    first = _result(detail="scan complete, 0 matches")
    outcome, _elapsed, row = _session(tmp_path, [
        "import signal", _tasks("timer-1"), first,
    ])

    assert (outcome.detail, outcome.structured_output) == ("", first["structured_output"])
    assert session_registry.completed_process_exit(row.terminal_event)


def test_a_declared_wait_keeps_the_session_until_its_work_wakes_it_and_the_answer_carries_the_result(tmp_path):
    final = _result(detail="nuclei finished: 5902 templates, 0 matches")
    outcome, _elapsed, row = _session(tmp_path, [
        _tasks("nuclei"), _waiting(60),
        3,  # longer than the watcher's poll: the waiting session must not be stopped meanwhile
        {"type": "system", "subtype": "task_notification", "task_id": "nuclei", "status": "completed"},
        _tasks(), {"type": "system", "subtype": "init"}, _result(num_turns=0, structured=False),
        {"type": "system", "subtype": "init"}, final, "exit",
    ])

    assert (outcome.detail, outcome.structured_output) == ("", final["structured_output"])
    assert row.terminal_event == session_registry.CLEAN_PROCESS_EXIT


def _notification_settled(**facts):
    """The client's own frame for a task that ended while no turn was open, as sessions have recorded it."""
    return {"type": "result", "subtype": "success", "is_error": False, "num_turns": 0, "result": "",
            "duration_api_ms": 0, "origin": {"kind": "task-notification"}, **facts}


def test_a_resumed_session_settles_on_its_answer_not_on_the_task_its_stop_ended(tmp_path, short_drain):
    """A turn that may not wait opens with the notification of the work stopped before it was resumed."""
    final = _result(detail="settled from the evidence held")
    outcome, elapsed, _row = _session(tmp_path, [
        {"type": "system", "subtype": "init"}, _notification_settled(),
        1, {"type": "system", "subtype": "init"}, final,
    ], wait_ceiling=0)

    assert (outcome.detail, outcome.structured_output) == ("", final["structured_output"])
    assert elapsed < PROMPT
    assert runner_one_shot.recovered_response(
        str(tmp_path), RUN_ID, session_id="session", attempt=1) == final["structured_output"]


def test_a_session_that_only_settled_a_notification_and_ended_is_refused(tmp_path):
    outcome, elapsed, _row = _session(tmp_path, [_notification_settled(), "exit"], wait_ceiling=0)

    assert outcome.structured_output is None
    assert "without a terminal result event" in outcome.detail
    assert elapsed < PROMPT


def test_a_client_that_took_no_turn_and_says_why_settles_with_its_reason(tmp_path, short_drain):
    outcome, elapsed, _row = _session(tmp_path, [
        _notification_settled(subtype="error_during_execution", is_error=True, result="credit exhausted"),
    ])

    assert outcome.structured_output is None
    assert "credit exhausted" in outcome.detail
    assert elapsed < PROMPT


def test_a_failed_wake_up_leaves_a_declared_wait_standing(tmp_path, short_drain):
    final = _result(detail="nuclei finished")
    outcome, _elapsed, _row = _session(tmp_path, [
        _tasks("nuclei", "timer"), _waiting(60),
        _notification_settled(subtype="error_during_execution", is_error=True, result="overloaded"),
        1, _tasks(), final,
    ])

    assert (outcome.detail, outcome.structured_output) == ("", final["structured_output"])


@pytest.mark.parametrize(("declared", "ceiling"), [(2, 600), (600, 2)], ids=["own-deadline", "operator-ceiling"])
def test_a_wait_whose_work_never_ends_is_stopped_at_its_bound_and_left_for_correction(tmp_path, declared, ceiling):
    outcome, elapsed, _row = _session(tmp_path, [_tasks("nuclei"), _waiting(declared)], wait_ceiling=ceiling)

    assert outcome.structured_output is None
    assert outcome.wait_unanswered
    assert "reached its deadline" in outcome.detail
    assert elapsed < PROMPT, f"an expired wait was kept {elapsed:.0f}s"


def test_a_wait_with_nothing_running_is_ended_at_once_instead_of_hanging(tmp_path):
    outcome, elapsed, _row = _session(tmp_path, [_tasks(), _waiting(600)])

    assert outcome.structured_output is None
    assert outcome.wait_unanswered
    assert "none of its background tasks" in outcome.detail
    assert elapsed < PROMPT


def test_a_session_that_may_not_wait_is_ended_at_once(tmp_path):
    outcome, elapsed, _row = _session(tmp_path, [_tasks("nuclei"), _waiting(600)], wait_ceiling=0)

    assert outcome.wait_unanswered
    assert "may not wait" in outcome.detail
    assert elapsed < PROMPT


def test_a_run_stop_during_a_wait_stops_the_idle_session_without_the_cooperative_grace(tmp_path):
    sentinel = tmp_path / "stop"
    outcome, elapsed, _row = _session(tmp_path, [_tasks("nuclei"), _waiting(600), 1, "stop-run"], sentinel=sentinel)

    assert outcome.structured_output is None
    assert not outcome.wait_unanswered
    assert outcome.detail == "the run was stopped while the session waited on its background work"
    assert elapsed < PROMPT, f"a waiting session was given {elapsed:.0f}s of run-stop grace it cannot use"


@pytest.mark.parametrize("watches_stop", [True, False], ids=["research", "closing"])
def test_a_run_stop_ends_any_session_that_waits_out_the_backend_s_limit(tmp_path, watches_stop):
    """A limit can last days, and the runner drives no other run until this one has ended."""
    sentinel = tmp_path / "stop"
    outcome, elapsed, _row = _session(
        tmp_path, [_SPOKE, _REFUSED, 1, "stop-run"], sentinel=sentinel, watches_stop=watches_stop)

    assert outcome.structured_output is None
    assert outcome.detail == "the run was stopped while the session waited out the model backend's limit"
    assert elapsed < PROMPT


def test_a_closing_session_started_after_the_stop_repeats_a_refused_call_within_its_own_bound(tmp_path, short_drain):
    sentinel = tmp_path / "stop"
    answer = _result(detail="released")
    outcome, _elapsed, _row = _session(
        tmp_path, ["stop-run", _REFUSED, 1, _SPOKE, answer], sentinel=sentinel, watches_stop=False,
        waits_out_capacity=False)

    assert (outcome.detail, outcome.structured_output) == ("", answer["structured_output"])


def test_a_run_stop_leaves_a_closing_session_that_works_to_finish(tmp_path, short_drain):
    sentinel = tmp_path / "stop"
    answer = _result(detail="released")
    outcome, _elapsed, _row = _session(
        tmp_path, [_REFUSED, _SPOKE, "stop-run", 1, answer, 0.3, _REFUSED], sentinel=sentinel, watches_stop=False)

    assert (outcome.detail, outcome.structured_output) == ("", answer["structured_output"])
