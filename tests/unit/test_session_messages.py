"""Messages a job's owner sends its session while it works.

Each case drives a real child process through `invoke_process`. The child speaks the client's streaming
protocol: it takes a queued message between two steps and repeats its frame at that moment.
"""

import json
import os
import sys
import textwrap
import time
from functools import partial

import pytest
from dastlib import claude_backend
from dastlib.run import runner_one_shot, session_registry
from dastlib.run.session_messages import SessionInbox, SessionMessage
from dastlib.secret_scrub import ProjectRedactor

RUN_ID = "run-session-messages"
#: Wall time inside which a session that answered must have been let go.
PROMPT = 15

_CLIENT = textwrap.dedent('''
    import json, sys, time
    # Unbuffered, so that a frame not taken yet is still in the pipe for `select` to see.
    sys.stdin = open(0, "rb", buffering=0)
    assert "--replay-user-messages" in sys.argv
    taken = []
    def emit(frame):
        print(json.dumps(frame), flush=True)
    def take():
        frame = json.loads(sys.stdin.readline())
        taken.append(frame["message"]["content"])
        emit({**frame, "isReplay": True})
    def answer():
        emit({"type": "result", "subtype": "success", "num_turns": 1, "structured_output": {"taken": taken}})
    take()
''')


class Inbox(SessionInbox):
    def __init__(self, *messages, broken=0, refusals=0, stop_after=None):
        self.stop_after = stop_after
        self.messages = [SessionMessage(text, text) for text in messages]
        self.read = []
        self.broken = broken
        self.refusals = refusals

    def unread(self):
        if self.broken:
            self.broken -= 1
            raise OSError("database is locked")
        return [message for message in self.messages if message.id not in self.read]

    def stopped(self):
        return self.stop_after is not None and len(self.read) >= self.stop_after

    def mark_read(self, message_id):
        if self.refusals:
            self.refusals -= 1
            raise OSError("database is locked")
        ids = [message.id for message in self.messages]
        self.read = ids[:ids.index(message_id) + 1]


def _run(tmp_path, script, inbox, redactor=None, grace_seconds=120):
    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", _CLIENT + textwrap.dedent(script)], project_root=str(tmp_path),
        instruction="packet\nof two lines", inbox=inbox, grace_seconds=grace_seconds, poll_seconds=0.02,
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
    )
    started = time.monotonic()
    with (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, claude_backend.ClaudeConnection(dict(os.environ), None, redactor or ProjectRedactor((), ())), log,
            register=partial(session_registry.register, str(tmp_path), RUN_ID, session_id="session"),
            requested=lambda: False,
        )
    return outcome, time.monotonic() - started


def test_messages_reach_the_working_session_once_and_in_order(tmp_path):
    inbox = Inbox("first", "second", broken=3)
    outcome, elapsed = _run(tmp_path, """
        take(); time.sleep(0.3); take(); time.sleep(0.3); answer()
        # The client leaves once its input is closed and nothing is queued in it.
        assert sys.stdin.read() == b""
    """, inbox)
    assert (outcome.detail, outcome.exit_status) == ("", 0)
    assert outcome.structured_output == {"taken": ["packet\nof two lines", "first", "second"]}
    assert inbox.read == ["first", "second"]
    assert elapsed < PROMPT


def test_a_message_the_session_skipped_is_not_covered_by_the_receipt_of_a_later_one(tmp_path):
    inbox = Inbox("held back", "taken")
    outcome, _elapsed = _run(tmp_path, """
        held = sys.stdin.readline()
        take(); time.sleep(0.3); answer()
    """, inbox)
    assert outcome.structured_output == {"taken": ["packet\nof two lines", "taken"]}
    assert inbox.read == []


def test_a_receipt_the_owner_could_not_store_is_reported_again(tmp_path):
    inbox = Inbox("only", refusals=1)
    outcome, _elapsed = _run(tmp_path, "take(); time.sleep(0.5); answer()", inbox)
    assert outcome.structured_output == {"taken": ["packet\nof two lines", "only"]}
    assert inbox.read == ["only"]


def test_a_receipt_refused_right_before_the_answer_is_still_recorded(tmp_path):
    inbox = Inbox("only", refusals=1)
    outcome, _elapsed = _run(tmp_path, "take(); answer()", inbox)
    assert outcome.structured_output == {"taken": ["packet\nof two lines", "only"]}
    assert inbox.read == ["only"]


def test_a_message_taken_up_after_the_answer_stays_unread_and_starts_no_work(tmp_path):
    inbox = Inbox("too late")
    outcome, elapsed = _run(tmp_path, """
        import select
        select.select([sys.stdin], [], [])
        answer(); time.sleep(1.5); take()
        open("worked-after-the-answer", "w").close()
        time.sleep(300)
    """, inbox)
    assert outcome.structured_output == {"taken": ["packet\nof two lines"]}
    assert inbox.read == []
    assert elapsed < PROMPT
    assert not (tmp_path / "worked-after-the-answer").exists()


def test_a_session_that_dies_with_a_message_on_the_way_reports_its_own_exit(tmp_path):
    inbox = Inbox("unseen")
    outcome, _elapsed = _run(tmp_path, "time.sleep(0.2); sys.exit(7)", inbox)
    assert outcome.structured_output is None
    assert "exited 7" in outcome.detail
    assert inbox.read == []


def test_a_secret_in_a_message_is_not_kept_in_the_session_log(tmp_path):
    secret = "synthetic-operator-secret"
    outcome, _elapsed = _run(tmp_path, "take(); answer()", Inbox(f"use {secret}"),
                             ProjectRedactor([(secret, "account.password")], []))
    assert secret in json.dumps(outcome.structured_output)
    assert secret not in (tmp_path / "stream.jsonl").read_text()


def test_a_job_without_an_inbox_reads_plain_text_to_the_end_of_its_input(tmp_path):
    script = ("import json, sys; text = sys.stdin.read(); print(json.dumps({'type': 'result', 'subtype': 'success', "
              "'structured_output': {'text': text, 'arguments': sys.argv[1:]}}))")
    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", script], project_root=str(tmp_path), instruction="packet",
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1), grace_seconds=5, poll_seconds=0.02,
    )
    with (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, claude_backend.ClaudeConnection(dict(os.environ), None, ProjectRedactor((), ())), log,
            register=lambda **_facts: None, requested=lambda: False,
        )
    assert outcome.structured_output == {"text": "packet", "arguments": []}


_STOPPED = """
    def stopped():
        frame = json.loads(sys.stdin.readline())
        assert frame["type"] == "control_request"
        assert frame["request"] == {"subtype": "interrupt", "cancel_queued": True}
        emit({"type": "control_response", "response": {"subtype": "success", "request_id": frame["request_id"]}})
    begin = lambda: emit({"type": "system", "subtype": "init"})
    aborted = {"type": "result", "subtype": "error_during_execution", "is_error": True, "num_turns": 2}
"""


def _stopping(script):
    return textwrap.dedent(_STOPPED) + textwrap.dedent(script)


def test_a_stopped_session_ends_without_an_answer_and_says_so(tmp_path):
    inbox = Inbox("first", stop_after=1)
    late = SessionMessage("late", "written after the stop")
    unread = inbox.unread
    inbox.unread = lambda: [*unread(), *([late] if inbox.stopped() else [])]
    outcome, elapsed = _run(tmp_path, _stopping("""
        begin(); take(); stopped(); emit(aborted)
        open("sent-after-the-stop", "wb").write(sys.stdin.read())
        sys.exit(1)
    """), inbox)
    assert (tmp_path / "sent-after-the-stop").read_text() == ""
    assert outcome.interrupted and outcome.structured_output is None
    assert inbox.read == ["first"]
    assert elapsed < PROMPT


def test_a_stop_waits_until_the_session_has_begun_its_turn(tmp_path):
    outcome, _elapsed = _run(tmp_path, _stopping("""
        import select
        early = bool(select.select([sys.stdin], [], [], 0.5)[0])
        begin(); stopped()
        if not early:
            emit(aborted)
        else:
            answer()
    """), Inbox(stop_after=0))
    assert outcome.interrupted


def test_an_answer_that_was_on_its_way_when_the_stop_came_stands(tmp_path):
    outcome, _elapsed = _run(tmp_path, _stopping("begin(); stopped(); answer()"), Inbox(stop_after=0))
    assert not outcome.interrupted
    assert outcome.structured_output == {"taken": ["packet\nof two lines"]}


@pytest.mark.parametrize(("script", "began"), [
    ("begin(); stopped(); time.sleep(300)", True),
    ("time.sleep(300)", False),
], ids=["ignores-it", "never-begins"])
def test_a_session_that_does_not_end_when_stopped_is_ended_after_its_grace(tmp_path, script, began):
    outcome, elapsed = _run(tmp_path, _stopping(script), Inbox(stop_after=0), grace_seconds=1)
    assert outcome.interrupted
    assert outcome.took_no_turn != began
    assert elapsed < PROMPT


def test_a_client_that_reads_nothing_is_stopped_all_the_same(tmp_path):
    request = runner_one_shot.ProcessRequest(
        command=[sys.executable, "-c", "import time; time.sleep(300)"], project_root=str(tmp_path),
        instruction="x" * 1_000_000, inbox=Inbox(stop_after=0), grace_seconds=1, poll_seconds=0.02,
        attribution=session_registry.SessionAttribution(job_id="job", attempt=1),
    )
    started = time.monotonic()
    with (tmp_path / "stream.jsonl").open("w") as log:
        outcome = runner_one_shot.invoke_process(
            request, claude_backend.ClaudeConnection(dict(os.environ), None, ProjectRedactor((), ())), log,
            register=lambda **_facts: None, requested=lambda: False,
        )
    assert outcome.took_no_turn and time.monotonic() - started < PROMPT
