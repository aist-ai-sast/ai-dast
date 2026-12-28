"""The conversation of an agent job with its operator, with no job behind it."""

import pytest
from dastlib.domain.conversation import Conversation, ConversationMessage, MessageRole
from dastlib.gateway.conversation_view import conversation_data, working


def _ask(conversation, body, **facts):
    conversation.add_input(ConversationMessage(role=MessageRole.OPERATOR, body=body, created_at=1), **facts)
    return conversation.messages[-1].id


@pytest.fixture
def conversation():
    conversation = Conversation(claimed_input_revision=1)
    conversation.begin_turn(at=100)
    conversation.report_step(at=110, said="Reading the source")
    return conversation


def _shown(conversation):
    return [message.body or [step.text for step in message.progress.steps] for message in conversation.messages]


def test_the_turn_goes_on_below_what_it_read_and_above_what_it_did_not(conversation):
    first = _ask(conversation, "Is it needed?")
    _ask(conversation, "And the other one?")
    conversation.mark_read(first)
    conversation.report_step(at=120, did="Look for callers")
    assert _shown(conversation) == [["Reading the source"], "Is it needed?", ["Look for callers"], "And the other one?"]
    document = conversation_data(conversation, working(conversation), will_be_read=True)
    assert [message.get("unread", False) for message in document["messages"]] == [False, False, False, True]
    assert document["activity"] == {
        "state": "working", "since": "1970-01-01T00:01:40+00:00", "detail": "Look for callers"}
    over = conversation_data(conversation, None, will_be_read=False)
    assert over["activity"] is None and not any("unread" in message for message in over["messages"])


def test_a_question_read_before_anything_was_reported_leaves_no_empty_report_above_it():
    conversation = Conversation(claimed_input_revision=1)
    conversation.begin_turn(at=100)
    conversation.mark_read(_ask(conversation, "Is it needed?"))
    conversation.report_step(at=120, said="Reading the source")
    assert _shown(conversation) == ["Is it needed?", ["Reading the source"]]


def test_a_turn_that_only_finishes_the_earlier_one_reports_above_what_waits_for_the_next(conversation):
    _ask(conversation, "No accounts")
    conversation.begin_turn(at=200, reads_input=False)
    conversation.settle_report(at=210, body="The preparation is cancelled")
    assert _shown(conversation) == [["Reading the source"], "The preparation is cancelled", "No accounts"]
    assert [message.body for message in conversation.unread_messages] == ["No accounts"]
    conversation.begin_turn(at=300)
    conversation.report_step(at=310, said="Leaving the accounts out")
    assert _shown(conversation)[-2:] == ["No accounts", ["Leaving the accounts out"]]


def test_input_that_needs_a_new_turn_and_all_after_it_stay_unread(conversation):
    first = _ask(conversation, "Is it needed?")
    _ask(conversation, "Settings updated", changes_inputs=True)
    last = _ask(conversation, "Go on")
    conversation.mark_read(last)
    assert [message.body for message in conversation.unread_messages] == ["Settings updated", "Go on"]
    assert first not in {message.id for message in conversation.unread_messages}


@pytest.mark.parametrize(("ending", "steps"), [
    ({"body": "Not needed"}, []),
    ({"body": "Paused for a restart", "interrupted": True}, ["Reading the source", "Look for callers"]),
    ({"body": "Waiting for you", "stopped": True}, ["Reading the source", "Look for callers"]),
    ({}, ["Reading the source", "Look for callers"]),
])
def test_the_next_session_is_told_the_answer_or_every_step_of_a_turn_that_has_none(conversation, ending, steps):
    conversation.mark_read(_ask(conversation, "Is it needed?"))
    conversation.report_step(at=120, said="Look for callers")
    conversation.settle_report(at=130, **ending)
    told = conversation.history()
    assert [step["text"] for message in told for step in message.get("progress", {}).get("steps", ())] == steps
    assert [message["body"] for message in told if message["body"]] == [
        "Is it needed?", *([ending["body"]] if ending else [])]
    assert "progress" not in next(message for message in told if message["role"] == "operator")


def test_a_long_turn_keeps_every_step(conversation):
    for index in range(300):
        conversation.report_step(at=120, said=f"Step {index}")
    assert _shown(conversation) == [["Reading the source", *(f"Step {index}" for index in range(300))]]
