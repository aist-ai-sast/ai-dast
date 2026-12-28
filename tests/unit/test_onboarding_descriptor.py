"""The creation form is the request validator's schema, including provider-owned defaults."""

from types import SimpleNamespace

import jsonschema
import pytest
from dastlib.domain.onboarding_models import (
    OnboardingInput,
    OnboardingProposal,
    OnboardingState,
    OnboardingTask,
    ProposedTarget,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind
from dastlib.gateway.onboarding_descriptor import creation_document, task_document
from dastlib.gateway.onboarding_proposal import ProposalView
from dastlib.onboarding.store import OnboardingStore
from dastlib.preparation.models import PreparationRequest
from dastlib.registry.target_bundles import TargetBundleStore
from dastlib.secret_scrub import ProjectRedactor
from pydantic import ValidationError


def test_creation_descriptor_accepts_blackbox_without_sources_and_defaults_to_registration():
    document = creation_document()
    submitted = {"target_kind": "blackbox", "target_url": "https://example.test", "prompt": "Explore the account roles"}
    action = document.actions[0]
    jsonschema.Draft7Validator(action.form_schema).validate(submitted)
    assert OnboardingInput.model_validate(submitted).auto_register is True
    assert action.form_schema["properties"]["auto_register"]["default"] is True
    assert document.descriptor_digest == creation_document().descriptor_digest
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft7Validator(action.form_schema).validate({**submitted, "target_kind": "network"})
    with pytest.raises(ValidationError):
        OnboardingInput.model_validate({**submitted, "target_kind": "network"})


@pytest.mark.parametrize("target_kind", ["source-driven", "blackbox"])
def test_creation_form_accepts_an_artifact_target_without_inventing_an_address(target_kind):
    submitted = {"target_kind": target_kind, "prompt": "Investigate this desktop application"}
    schema = creation_document().actions[0].form_schema
    jsonschema.Draft7Validator(schema).validate(submitted)
    assert OnboardingInput.model_validate(submitted).target_url == ""


def test_target_address_starts_onboarding_without_requiring_repeated_instructions():
    submitted = {"target_url": "https://example.test"}
    schema = creation_document().actions[0].form_schema
    jsonschema.Draft7Validator(schema).validate(submitted)
    assert OnboardingInput.model_validate(submitted).prompt == ""
    assert "resource_refs" not in schema["properties"]
    assert "credential_refs" not in schema["properties"]


@pytest.fixture
def view(tmp_path):
    return ProposalView(TargetBundleStore(tmp_path / "bundles", validate=lambda _spec: []),
                        describe_check=str, redact=str)


def test_task_forms_offer_attachments_and_selected_credential_references(view):
    task = OnboardingTask(id="task", owner="owner", updated_at=100,
                          request=OnboardingInput(target_url="https://example.test", credential_refs=["test-reader"]))
    resource = OnboardingResource(id="resource", task_id=task.id, name="instructions.txt",
                                  kind=ResourceKind.DOCUMENT, digest="digest", size=12)
    actions = {action.id: action for action in task_document(task, (resource,), view=view).actions}
    schema = actions["configure"].form_schema
    jsonschema.Draft7Validator(schema).validate({"resource_refs": [resource.id], "credential_refs": ["test-reader"]})
    for values in ({"resource_refs": ["another-task-resource"]}, {"credential_refs": ["ungranted-account"]}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.Draft7Validator(schema).validate(values)
    upload = actions["attach"]
    jsonschema.Draft7Validator(upload.form_schema).validate(
        {"name": "access.json", "kind": "credentials", "message": ""})
    assert upload.transport == "file" and upload.file_name_field == "name"


@pytest.mark.parametrize("state", OnboardingState)
def test_every_task_state_reaches_the_operator_in_words(state, view):
    task = OnboardingTask(id="task", owner="owner", updated_at=100, state=state,
                          request=OnboardingInput(target_url="https://example.test"))
    assert task_document(task, (), view=view).status not in {"", state.value}


@pytest.mark.parametrize(("state", "stopped", "offered", "status"), [
    (OnboardingState.RESEARCHING, False, True, "DAST is working"),
    (OnboardingState.RESEARCHING, True, False, "Stopping"),
    (OnboardingState.WAITING, True, False, "Waiting for you"),
    (OnboardingState.WAITING, False, False, "Your answer is needed"),
])
def test_stop_is_offered_while_there_is_work_to_stop(state, stopped, offered, status, view):
    task = OnboardingTask(id="task", owner="owner", updated_at=100, state=state, stopped=stopped,
                          input_revision=1, claimed_input_revision=1,
                          request=OnboardingInput(target_url="https://example.test"))
    document = task_document(task, (), view=view)
    actions = {action.id: action for action in document.actions}
    assert document.status == status
    assert ("stop" in actions) == offered
    assert ("ui:placeholder" in actions["message"].ui_schema["body"]) == stopped


def test_the_activity_times_the_whole_turn_and_names_its_latest_step(tmp_path, view):
    clock = [100]
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []), now=lambda: clock[0])
    task = store.create("owner", "create", OnboardingInput(target_url="https://example.test"))

    def activity():
        return task_document(store.get("owner", task.id), (), view=view).data["activity"]

    assert activity() == {"state": "working", "since": None, "detail": ""}
    claim = store.claim(lease_seconds=600)
    store.record_progress(claim, said="Registering accounts")
    clock[0] = 160
    asked = store.add_message("owner", task.id, "ask", expected_revision=task.revision, body="Which accounts?")
    store.mark_read(claim, asked.messages[-1].id)
    store.record_progress(claim, said="Checking the source", did="Read the roles")
    assert activity() == {"state": "working", "since": "1970-01-01T00:01:40+00:00", "detail": "Read the roles"}
    store.finish(claim, message="Which role matters?")
    assert activity() == {"state": "needs_you", "since": None, "detail": "Reply here to continue"}
    store.cancel("owner", task.id, "cancel", expected_revision=store.get("owner", task.id).revision)
    assert activity() is None


class _Readable(ProposalView):
    """A view of a proposal whose every revision could be read."""

    def __init__(self):
        """Nothing is read from a bundle store."""

    def render(self, _proposal):
        return SimpleNamespace(blocks=(), data={}, complete=True)


@pytest.mark.parametrize(("facts", "readable", "asked"), [
    ({"state": OnboardingState.PROPOSED}, True, "Approve the proposal or reply here"),
    ({"state": OnboardingState.PROPOSED}, False, "Reply here to continue"),
    ({"state": OnboardingState.FAILED, "publication_error": "refused"}, True, "Retry the publication or reply here"),
    ({"state": OnboardingState.FAILED, "publication_error": "refused"}, False, "Reply here to continue"),
    ({"state": OnboardingState.FAILED, "research_error": "refused"}, True, "Reply here to continue"),
    ({"state": OnboardingState.PUBLISHING}, True, None),
])
def test_the_operator_is_asked_only_for_what_the_document_offers(facts, readable, asked, view):
    task = OnboardingTask(
        id="task", owner="owner", updated_at=100, request=OnboardingInput(target_url="https://example.test"),
        proposal=OnboardingProposal(summary="Review", targets=(ProposedTarget(target="example", revision="a" * 64),)),
        proposal_digest="digest", approved_digest="digest", **facts)
    document = task_document(task, (), view=_Readable() if readable else view)
    activity = document.data["activity"]
    assert (activity["detail"] if activity["state"] == "needs_you" else None) == asked
    assert any(action.id == "approve" for action in document.actions) == (
        asked is not None and asked != "Reply here to continue")


@pytest.mark.parametrize(("cancelled", "marked"), [(False, True), (True, False)])
def test_a_message_no_session_took_stays_marked_until_the_task_is_over(tmp_path, view, cancelled, marked):
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []), now=lambda: 100)
    task = store.create("owner", "create", OnboardingInput(target_url="https://example.test"))
    claim = store.claim(lease_seconds=600)
    store.request_preparation(claim, PreparationRequest(
        key="account", purpose="provision", description="Create it", profile="installed", argv=("make",)))
    store.stop("owner", task.id, "stop", expected_revision=task.revision)
    store.add_message("owner", task.id, "ask", expected_revision=task.revision, body="No new accounts")
    failed = store.fail(claim, error="The preparation could not be ended")
    assert failed.state == OnboardingState.FAILED
    if cancelled:
        store.cancel("owner", task.id, "cancel", expected_revision=failed.revision)
    message = task_document(store.get("owner", task.id), (), view=view).data["messages"][-1]
    assert (message["body"], message.get("unread", False)) == ("No new accounts", marked)
