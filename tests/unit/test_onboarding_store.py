"""A dialog survives retries and restarts without stale workers or approvals changing its outcome."""

import pytest
from dastlib.domain.onboarding_models import (
    OnboardingInput,
    OnboardingProposal,
    OnboardingState,
    ProposalLimitation,
    ProposedTarget,
)
from dastlib.onboarding.store import STOPPED, OnboardingConflict, OnboardingNotFound, OnboardingStore
from dastlib.preparation.models import PreparationReceipt, PreparationRequest
from dastlib.secret_scrub import ProjectRedactor


def test_progress_is_redacted_and_updates_one_turn_without_invalidating_actions(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    revision = store.get("a", task.id).revision
    store.record_progress(claim, said="Inspecting existing targets")
    store.record_progress(claim, said="Credential private-password found")
    current = store.get("a", task.id)
    assert current.revision == revision
    assert len(current.messages) == 2
    assert "Inspecting existing targets" in current.messages[-1].progress.steps[0].text
    assert "private-password" not in current.model_dump_json()
    finished = store.finish(claim, message="Which environment should be investigated?")
    assert len(finished.messages) == 2
    assert finished.messages[-1].id == current.messages[-1].id
    assert finished.messages[-1].progress.completed_at == 100
    assert finished.messages[-1].body == "Which environment should be investigated?"


def _told(task):
    """Each message after the opening request: its author, and its body or else the text of its steps."""
    return [(message.role.value, message.body or [step.text for step in message.progress.steps])
            for message in task.messages[1:]]


def test_work_and_answer_follow_the_question_they_take_up(tmp_path):
    clock = [100]
    store = _store(tmp_path, now=lambda: clock[0])
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=600)
    store.record_progress(claim, said="Registering accounts")
    first, second = (store.add_message("a", task.id, body, expected_revision=task.revision, body=body).messages[-1]
                     for body in ("Is a media server needed?", "And the partner accounts?"))
    store.record_progress(claim, said="Still registering")
    waiting = ["Registering accounts", "Still registering"]
    assert _told(store.get("a", task.id)) == [
        ("dast", waiting), ("operator", first.body), ("operator", second.body)]
    clock[0] = 160
    store.mark_read(claim, first.id)
    store.record_progress(claim, said="Checking the source")
    current = store.get("a", task.id)
    assert _told(current) == [
        ("dast", waiting), ("operator", first.body), ("dast", ["Checking the source"]), ("operator", second.body)]
    assert [message.progress.completed_at for message in current.messages if message.progress] == [160, None]
    store.mark_read(claim, second.id)
    finished = store.finish(claim, message="Neither is needed")
    assert _told(finished)[-2:] == [("operator", second.body), ("dast", "Neither is needed")]
    assert finished.state == OnboardingState.WAITING


def test_a_stop_after_a_question_was_read_is_reported_below_it(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    store.record_progress(claim, said="Registering accounts")
    question = store.add_message("a", task.id, "ask", expected_revision=task.revision, body="Which accounts?")
    store.mark_read(claim, question.messages[-1].id)
    _stop(store, task)
    settled = store.checkpoint(claim, message="")
    assert _told(settled) == [("dast", ["Registering accounts"]), ("operator", "Which accounts?"), ("dast", STOPPED)]
    assert [message.stopped for message in settled.messages if message.progress] == [False, True]


def test_a_limitation_that_redaction_lengthens_leaves_the_task_usable(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    title = "The checks sign in with private-password".ljust(90, ".")
    ready = store.finish(store.claim(lease_seconds=30), message="Review", proposal=OnboardingProposal(
        summary="Review", targets=(ProposedTarget(target="shop", revision="a" * 64),),
        limitations=(ProposalLimitation(title=title, detail="Detail", importance="note"),)))
    assert "private-password" not in ready.model_dump_json()
    assert store.get("a", task.id).proposal == ready.proposal


def test_delete_fences_worker_cleans_history_and_keeps_creation_retry_deleted(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    deleting = store.request_delete("a", task.id, "delete", expected_revision=task.revision)
    assert deleting.state == OnboardingState.DELETING
    with pytest.raises(OnboardingConflict):
        store.finish(claim, message="A late answer")
    with pytest.raises(OnboardingNotFound):
        store.request_delete("other", task.id, "delete", expected_revision=task.revision)
    cleaned = []
    deleted = store.delete(deleting, cleanup=lambda task, ids: cleaned.append((task.id, ids)))
    assert cleaned == [(task.id, ())]
    assert deleted.state == OnboardingState.DELETED
    assert not deleted.messages and not deleted.research_notes and not deleted.request.prompt
    assert store.request_delete("a", task.id, "delete", expected_revision=task.revision) == deleted
    assert store.create("a", "create", _request()) == deleted
    with pytest.raises(OnboardingConflict):
        store.add_message("a", task.id, "late", expected_revision=task.revision, body="Resume")


def test_deletion_cleans_current_receipts_without_blocking_other_conversations(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    request = PreparationRequest(key="build", purpose="build", description="Build", profile="build", argv=("true",))
    store.request_preparation(claim, request)
    stale = store.request_delete("a", task.id, "delete", expected_revision=task.revision)
    receipt = PreparationReceipt(key="build", digest="intent", purpose="build", description="Build", profile="build",
                                 image_id="image", container="owned", state="uncertain")
    store.settle_abandoned_preparation(stale, receipt)
    cleaned = []

    def cleanup(current, resource_ids):
        assert current.preparation == [receipt]
        assert not resource_ids
        other = _store(tmp_path).create("a", "other", _request())
        cleaned.append(other.id)

    assert store.delete(stale, cleanup=cleanup).state == OnboardingState.DELETED
    assert store.get("a", cleaned[0]).state == OnboardingState.QUEUED


def test_existing_task_loads_without_retired_access_projection(tmp_path):
    import json
    import sqlite3

    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    payload = task.model_dump(mode="json")
    payload["access"] = {"credential_refs": ["legacy-account"], "aws_profiles": []}
    payload["preparation_input_revision"] = 1
    with sqlite3.connect(store.database) as connection:
        connection.execute("UPDATE onboarding_tasks SET document=? WHERE id=?", (json.dumps(payload), task.id))
    assert "access" not in store.get("a", task.id).model_dump()
    claim = store.claim(lease_seconds=30)
    assert store.finish(claim, message="Continued").state == OnboardingState.WAITING


def _store(tmp_path, now=lambda: 100):
    return OnboardingStore(
        tmp_path / "control.sqlite", redactor=ProjectRedactor([("private-password", "example.password")], []), now=now,
    )


def _request():
    return OnboardingInput(target_url="https://example.test", prompt="Explore authenticated roles")


def _proposal():
    return OnboardingProposal(summary="Review account checks",
                              targets=(ProposedTarget(target="example", revision="a" * 64),))


@pytest.mark.parametrize("target_kind", ["source-driven", "blackbox"])
def test_artifact_target_without_hosted_address_survives_dialog_restart(tmp_path, target_kind):
    store = _store(tmp_path)
    request = OnboardingInput(target_kind=target_kind, prompt="Investigate the Android client; APK to follow")
    task = store.create("a", "create", request)
    store.add_message("a", task.id, "build-context", expected_revision=task.revision,
                      body="Build requires Linux x86_64, the resulting APK targets arm64")
    reopened = _store(tmp_path)
    claimed = reopened.claim(lease_seconds=30)
    waiting = reopened.finish(claimed, message="Please attach the source snapshot or APK")
    assert waiting.id == task.id
    assert waiting.request.target_url == ""
    assert waiting.request.target_kind.value == target_kind
    assert waiting.state == OnboardingState.WAITING
    assert [message.body for message in waiting.messages] == [
        request.prompt, "Build requires Linux x86_64, the resulting APK targets arm64",
        "Please attach the source snapshot or APK",
    ]


def test_retries_restart_and_owner_isolation_preserve_one_conversation(tmp_path):
    store = _store(tmp_path)
    task = store.create("integration-a", "create-1", _request())
    assert store.create("integration-a", "create-1", _request()).id == task.id
    with pytest.raises(OnboardingConflict):
        store.create("integration-a", "create-1", _request().model_copy(update={"prompt": "different"}))
    with pytest.raises(OnboardingNotFound):
        store.get("integration-b", task.id)
    updated = store.add_message("integration-a", task.id, "message-1", expected_revision=task.revision,
                                body="The password private-password belongs in the credential channel")
    reopened = _store(tmp_path)
    repeated = reopened.add_message("integration-a", task.id, "message-1", expected_revision=task.revision,
                                    body="The password private-password belongs in the credential channel")
    assert repeated == updated
    assert len(repeated.messages) == 2
    assert "private-password" not in repeated.model_dump_json()
    assert repeated.request.auto_register is True


def test_new_input_during_research_is_processed_before_proposal_can_be_approved(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    store.add_message("a", task.id, "more", expected_revision=task.revision, body="Also test the viewer role")
    stale = store.finish(claim, message="Investigated owner role", proposal=_proposal())
    assert stale.state == OnboardingState.QUEUED and stale.proposal is None
    next_claim = store.claim(lease_seconds=30)
    proposed = store.finish(next_claim, message="Both roles investigated", proposal=_proposal())
    assert proposed.state == OnboardingState.PROPOSED
    revised = store.add_message("a", task.id, "more-again", expected_revision=task.revision,
                                body="Please explain the floor checks")
    assert revised.messages[-1].body == "Please explain the floor checks"
    assert revised.proposal == proposed.proposal, "the last proposal stays readable while it is reworked"
    with pytest.raises(OnboardingConflict):
        store.add_message("a", task.id, "future", expected_revision=revised.revision + 1, body="Invalid future")
    with pytest.raises(OnboardingConflict):
        store.approve("a", task.id, "stale-approval", expected_revision=proposed.revision,
                      proposal_digest=proposed.proposal_digest)
    assert store.get("a", task.id) == revised


@pytest.mark.parametrize("state", [
    OnboardingState.PUBLISHED, OnboardingState.PUBLISHING, OnboardingState.DELETING])
def test_a_task_with_nothing_left_to_stop_refuses_a_cancellation(tmp_path, state):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    with store._transaction() as connection:
        store._write(connection, task.model_copy(update={"state": state}))

    with pytest.raises(OnboardingConflict):
        store.cancel("a", task.id, "cancel", expected_revision=task.revision)
    assert store.get("a", task.id).state == state


def test_expired_worker_and_cancelled_worker_cannot_publish_a_response(tmp_path):
    clock = [100]
    store = _store(tmp_path, now=lambda: clock[0])
    task = store.create("a", "create", _request())
    expired = store.claim(lease_seconds=30)
    clock[0] = 131
    replacement = store.claim(lease_seconds=30)
    with pytest.raises(OnboardingConflict):
        store.finish(expired, message="A stale result", proposal=_proposal())
    store.cancel("a", task.id, "cancel", expected_revision=task.revision)
    with pytest.raises(OnboardingConflict):
        store.finish(replacement, message="A cancelled result", proposal=_proposal())
    assert store.claim(lease_seconds=30) is None


def test_configuration_can_follow_research_progress_but_cannot_overwrite_new_operator_input(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    changed = store.configure(
        "a", task.id, "configure", expected_input_revision=task.input_revision,
        request=task.request.model_copy(update={"auto_register": False}),
    )
    assert changed.request.auto_register is False
    assert changed.input_revision == task.input_revision + 1
    stale = store.finish(claim, message="Earlier research", proposal=_proposal())
    assert stale.state == OnboardingState.QUEUED and stale.proposal is None
    with pytest.raises(OnboardingConflict, match="operator inputs changed"):
        store.configure("a", task.id, "overwrite", expected_input_revision=task.input_revision,
                        request=task.request)
    assert store.get("a", task.id).request.auto_register is False


def test_only_exact_proposal_can_enter_publication_and_retry_does_not_repeat_approval(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    proposed = store.finish(store.claim(lease_seconds=30), message="Ready for review", proposal=_proposal())
    with pytest.raises(OnboardingConflict):
        store.approve("a", task.id, "approve", expected_revision=proposed.revision, proposal_digest="wrong")
    publishing = store.approve("a", task.id, "approve", expected_revision=proposed.revision,
                               proposal_digest=proposed.proposal_digest)
    assert publishing.state == OnboardingState.PUBLISHING
    assert store.approve("a", task.id, "approve", expected_revision=proposed.revision,
                         proposal_digest=proposed.proposal_digest) == publishing
    with pytest.raises(OnboardingConflict):
        store.add_message("a", task.id, "race", expected_revision=publishing.revision, body="Change scope")


def test_target_only_onboarding_keeps_the_address_in_the_conversation_after_restart(tmp_path):
    task = _store(tmp_path).create("owner", "create", OnboardingInput(target_url="https://example.test"))
    reopened = _store(tmp_path)
    claimed = reopened.claim(lease_seconds=30)
    loaded = reopened.get(claimed.owner, claimed.task_id)
    assert loaded.id == task.id
    assert loaded.messages[0].body == "https://example.test"
    assert loaded.request.prompt == ""


def _stop(store, task, request_id="stop"):
    return store.stop("a", task.id, request_id, expected_revision=task.revision)


@pytest.mark.parametrize("written", [None, "before", "after"])
def test_stopped_work_waits_for_the_operator_unless_they_already_wrote(tmp_path, written):
    clock = [100]
    store = _store(tmp_path, now=lambda: clock[0])
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    if written == "before":
        store.add_message("a", task.id, "more", expected_revision=task.revision, body="Only the viewer role")
    stopping = _stop(store, task)
    assert stopping.state == OnboardingState.RESEARCHING and stopping.stopped and not stopping.stoppable
    assert _stop(store, task) == stopping, "a retried command changes nothing"
    if written == "after":
        store.add_message("a", task.id, "more", expected_revision=task.revision, body="Only the viewer role")
    settled = store.checkpoint(claim, message="")
    turn = next(message for message in settled.messages if message.progress)
    assert turn.stopped and turn.progress.completed_at
    if written:
        assert settled.state == OnboardingState.QUEUED and not settled.stopped and turn.body == ""
    else:
        assert settled.state == OnboardingState.WAITING and settled.stopped and turn.body == STOPPED
        clock[0] += 10 ** 7
        assert store.claim(lease_seconds=30) is None, "nothing but the operator resumes stopped work"
        resumed = store.add_message("a", task.id, "more", expected_revision=task.revision, body="Go on")
        assert resumed.state == OnboardingState.QUEUED and not resumed.stopped
    assert store.claim(lease_seconds=30) is not None


def test_a_stop_between_two_turns_starts_no_next_one_and_after_the_last_changes_nothing(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    assert not task.stoppable, "a task nothing has read yet is waiting for research, not doing it"
    store.checkpoint(store.claim(lease_seconds=30), message="Read the documents")
    stopped = _stop(store, task)
    assert stopped.state == OnboardingState.WAITING and stopped.messages[-1].body == STOPPED
    store.add_message("a", task.id, "more", expected_revision=task.revision, body="Go on")
    asked = store.finish(store.claim(lease_seconds=30), message="Which address?")
    late = _stop(store, task, "late")
    assert (late.state, late.stopped, late.revision) == (OnboardingState.WAITING, False, asked.revision)


def test_an_answer_that_beats_the_stop_stands(tmp_path):
    store = _store(tmp_path)
    task = store.create("a", "create", _request())
    claim = store.claim(lease_seconds=30)
    _stop(store, task)
    proposed = store.finish(claim, message="Ready", proposal=_proposal())
    assert proposed.state == OnboardingState.PROPOSED and not proposed.stopped
