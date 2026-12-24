"""Publication uses the existing runtime catalog and the same policy as scan admission."""

from pathlib import Path

import pytest
import yaml
from dastlib.domain.onboarding_models import (
    OnboardingInput,
    OnboardingProposal,
    OnboardingState,
    ProposalLimitation,
    ProposedBinding,
    ProposedTarget,
)
from dastlib.onboarding.runtime import TargetPublicationSettings, publisher_for_runtime
from dastlib.registry.target_bundles import BundleInvalid
from dastlib.registry.target_catalog import build_target_catalog
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import launch_requirements_for
from pydantic import ValidationError

from tests.helpers.onboarding_targets import onboarding_document, onboarding_integrator, public_api_target


@pytest.mark.parametrize("aws_profile", [None, "probe-test"])
def test_approved_publication_is_loaded_by_the_ordinary_runtime_without_a_code_release(
    isolated_dast, tmp_path, aws_profile,
):
    isolated_dast.own_project()
    if aws_profile is None:
        isolated_dast.overlay_org(drop=("aws",))
    runtime = isolated_dast.load_runtime()
    publisher = publisher_for_runtime(runtime)
    draft = tmp_path / "draft"
    draft.mkdir()
    payload = public_api_target("onboarded")
    limitation = ProposalLimitation(title="The cloud deployment identity was not verified",
                                    detail="AWS discovery is unavailable. HTTP checks remain available.",
                                    importance="note")
    if aws_profile:
        payload["environments"]["test"]["aws_profile"] = aws_profile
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
    owner = onboarding_integrator(runtime)
    task = publisher.store.create(owner, "create", OnboardingInput(
        target_url="https://example.test", prompt="Investigate the blackbox target",
    ))
    claim = publisher.store.claim(lease_seconds=30)
    task = publisher.store.finish(claim, message="Review", proposal=OnboardingProposal(
        summary="Review the session check",
        targets=(proposed,), limitations=(limitation,) if aws_profile else (),
    ))
    document = onboarding_document(runtime, task)
    assert any(action["id"] == "approve" for action in document["actions"])
    assert [item["title"] for item in document["data"].get("limitations", [])] == (
        [limitation.title] if aws_profile else [])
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
    assert onboarding_document(runtime, published)["data"].get("limitations") == document["data"].get("limitations")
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
        summary="Changed binding",  targets=(invalid,),
    ))
    publisher.store.approve(changed.owner, changed.id, "approve-changed", expected_revision=changed.revision,
                            proposal_digest=changed.proposal_digest)
    refused = publisher.publish(changed.owner, changed.id)
    assert refused.state == OnboardingState.FAILED
    assert "does not match" in refused.publication_error
    assert refused.published_bindings == []
    assert runtime.load_valid_spec("onboarded").bundle.revision == manifest.revision
    payload["assets"][0]["required_checks"][0]["skill"] = "not-a-real-check"
    (draft / "target.yaml").write_text(yaml.safe_dump(payload))
    with pytest.raises(BundleInvalid):
        publisher.bundles.prepare(draft)
    assert runtime.load_valid_spec("onboarded").bundle.revision == manifest.revision


def test_invalid_publication_storage_never_silently_falls_back_to_local_storage():
    assert TargetPublicationSettings().storage == "local"
    assert TargetPublicationSettings.model_validate({"storage": "git"}).storage == "git"
    with pytest.raises(ValidationError):
        TargetPublicationSettings.model_validate({"storage": "gitlab"})
    with pytest.raises(ValidationError):
        TargetPublicationSettings.model_validate({"storage": "git", "git": {"remote": "elsewhere"}})
