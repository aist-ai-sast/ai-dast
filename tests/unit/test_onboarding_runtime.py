"""Publication uses the existing runtime catalog and the same policy as scan admission."""

from pathlib import Path

import pytest
import yaml
from dastlib.domain.onboarding_models import (
    OnboardingInput,
    OnboardingProposal,
    OnboardingState,
    ProposedBinding,
    ProposedTarget,
)
from dastlib.gateway import integrators
from dastlib.gateway.onboarding_descriptor import task_document
from dastlib.onboarding.runtime import TargetPublicationSettings, publisher_for_runtime
from dastlib.registry.target_bundles import BundleInvalid
from dastlib.registry.target_catalog import build_target_catalog
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import launch_requirements_for
from pydantic import ValidationError


@pytest.mark.parametrize("aws_profile", [None, "probe-test"])
def test_approved_publication_is_loaded_by_the_ordinary_runtime_without_a_code_release(
    isolated_dast, tmp_path, aws_profile,
):
    isolated_dast.own_project()
    if aws_profile is None:
        org = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
        org.pop("aws", None)
        org_path = tmp_path / "org-without-aws.yaml"
        org_path.write_text(yaml.safe_dump(org))
        isolated_dast.env["DAST_ORG_CONFIG"] = str(org_path)
    runtime = isolated_dast.load_runtime()
    publisher = publisher_for_runtime(runtime)
    draft = tmp_path / "draft"
    draft.mkdir()
    payload = {
        "name": "onboarded", "description": "Locally published target", "component_type": "api-backend",
        "product_family": "synthetic", "scenario_type": "blackbox",
        "environments": {"default_tier": "local", "local": {"host_template": "https://example.test", "rules": "full"}},
        "required_checks": [{"id": "AUTHN", "skill": "auth", "scope": "session handling"}],
        "integration": {
            "enabled": True, "scenarios": ["autonomous"], "autonomous": {"enabled": False},
            "parameters": {"schema": {"$schema": "https://json-schema.org/draft/2020-12/schema",
                                      "type": "object", "additionalProperties": False, "properties": {}},
                           "defaults": {}},
        },
    }
    limitation = "AWS discovery unavailable; cloud deployment identity was not verified. HTTP checks remain available."
    if aws_profile:
        payload["environments"]["local"]["aws_profile"] = aws_profile
    # No live AWS calls belong to publication, including when the agreed draft names a profile.
    aws_bin = tmp_path / "bin"
    aws_bin.mkdir()
    aws_marker = tmp_path / "aws-called"
    fake_aws = aws_bin / "aws"
    fake_aws.write_text('#!/bin/sh\ntouch "$AWS_CALL_MARKER"\nexit 42\n')
    fake_aws.chmod(0o755)
    isolated_dast.env.update(PATH=f"{aws_bin}:{isolated_dast.env.get('PATH', '')}", AWS_CALL_MARKER=str(aws_marker))
    (draft / "target.yaml").write_text(yaml.safe_dump(payload))
    manifest = publisher.bundles.prepare(draft)
    catalog, _refusals = build_target_catalog(
        [TargetSpec.from_mapping(payload)], allowed_target_ids=["onboarded"],
        resolve_launch_requirements=launch_requirements_for,
    )
    proposed = ProposedTarget(target="onboarded", revision=manifest.revision, binding=ProposedBinding(
        capability_revision=catalog[0].capability_revision, schema_digest=catalog[0].schema_digest,
    ))
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection, name="onboarding-test", cidrs=[], targets=[], policy=integrators.merge_policy({}),
            expires_at=None, now=runtime.now(), capabilities=["targets:onboard"],
        )
    task = publisher.store.create(str(owner["id"]), "create", OnboardingInput(
        target_url="https://example.test", prompt="Investigate the blackbox target",
    ))
    claim = publisher.store.claim(lease_seconds=30)
    task = publisher.store.finish(claim, message="Review", proposal=OnboardingProposal(
        summary="Review the session check", review={},
        targets=(proposed,), limitations=(limitation,) if aws_profile else (),
    ))
    document = task_document(task)
    assert any(action.id == "approve" for action in document.actions)
    assert document.data["limitations"] == ([limitation] if aws_profile else [])
    publisher.store.approve(task.owner, task.id, "approve", expected_revision=task.revision,
                            proposal_digest=task.proposal_digest)
    isolated_dast.run("onboarding", "publish-pending")
    spec = runtime.load_valid_spec("onboarded")
    assert spec.description == payload["description"]
    assert spec.bundle.revision == manifest.revision
    assert Path(spec.directory).is_relative_to(Path(runtime.layout.history_dir) / "target-bundles")
    published = publisher.store.get(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert not aws_marker.exists()
    assert task_document(published).data["limitations"] == document.data["limitations"]
    assert published.published_bindings[0].request_id == "approve"
    assert published.published_bindings[0].binding == proposed.binding
    assert published.published_bindings[0].proposal_digest == published.approved_digest

    # A binding referring to another capability must fail before changing the active target.
    invalid = proposed.model_copy(update={
        "replaces_revision": manifest.revision,
        "binding": proposed.binding.model_copy(update={"capability_revision": "sha256:wrong-capability"}),
    })
    changed = publisher.store.create(task.owner, "changed", OnboardingInput(
        target_url="https://example.test", prompt="Review another binding",
    ))
    claim = publisher.store.claim(lease_seconds=30)
    changed = publisher.store.finish(claim, message="Review", proposal=OnboardingProposal(
        summary="Changed binding", review={}, targets=(invalid,),
    ))
    publisher.store.approve(changed.owner, changed.id, "approve-changed", expected_revision=changed.revision,
                            proposal_digest=changed.proposal_digest)
    refused = publisher.publish(changed.owner, changed.id)
    assert refused.state == OnboardingState.FAILED
    assert "does not match" in refused.publication_error
    assert refused.published_bindings == []
    assert runtime.load_valid_spec("onboarded").bundle.revision == manifest.revision
    payload["required_checks"][0]["skill"] = "not-a-real-check"
    (draft / "target.yaml").write_text(yaml.safe_dump(payload))
    with pytest.raises(BundleInvalid):
        publisher.bundles.prepare(draft)
    assert runtime.load_valid_spec("onboarded").bundle.revision == manifest.revision


def test_invalid_git_configuration_never_silently_falls_back_to_local_storage():
    assert TargetPublicationSettings().storage == "local"
    with pytest.raises(ValidationError):
        TargetPublicationSettings.model_validate({"storage": "git"})
    with pytest.raises(ValidationError):
        TargetPublicationSettings.model_validate({"storage": "gitlab"})
