"""The creation form is the request validator's schema, including provider-owned defaults."""

import jsonschema
import pytest
from dastlib.domain.onboarding_models import OnboardingInput
from dastlib.gateway.onboarding_descriptor import creation_document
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
