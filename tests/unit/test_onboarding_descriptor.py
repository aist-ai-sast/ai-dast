"""The creation form is the request validator's schema, including provider-owned defaults."""

import jsonschema
import pytest
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState, OnboardingTask
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind
from dastlib.gateway.onboarding_descriptor import creation_document, task_document
from dastlib.gateway.onboarding_proposal import ProposalView
from dastlib.registry.target_bundles import TargetBundleStore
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
