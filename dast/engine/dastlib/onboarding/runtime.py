"""Compose onboarding publication with the installation's existing catalog and policy."""

from enum import StrEnum
from pathlib import Path
from typing import Literal

import jsonschema
from pydantic import BaseModel, ConfigDict

from dastlib.domain.onboarding_models import ProposedTarget
from dastlib.layout import SHARED_RUNBOOKS
from dastlib.onboarding.git_descriptions import GitDescriptions
from dastlib.onboarding.publication import OnboardingPublisher
from dastlib.onboarding.store import OnboardingConflict, OnboardingStore
from dastlib.registry.target_bundles import TargetBundleStore
from dastlib.registry.target_catalog import DastTargetCapability, build_target_catalog
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import launch_requirements_for
from dastlib.secret_scrub import project_redactor


class PublicationStorage(StrEnum):
    """Where published target descriptions are kept."""

    LOCAL = "local"
    #: An ordinary directory in the targets checkout, committed and pushed with the host's git.
    GIT = "git"


class TargetPublicationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Members as a `Literal`, so the settings schema states the values inline.
    storage: Literal[PublicationStorage.LOCAL, PublicationStorage.GIT] = PublicationStorage.LOCAL


def capability_for_binding(spec: TargetSpec) -> DastTargetCapability:
    """Resolve the ordinary catalog capability, preserving the reason a binding cannot exist."""
    catalog, refusals = build_target_catalog(
        [spec],
        allowed_target_ids=[spec.name],
        resolve_launch_requirements=launch_requirements_for,
    )
    if refusals:
        raise ValueError("; ".join(refusals))
    if len(catalog) != 1:
        raise ValueError("a binding requires integration.enabled: true; autonomous readiness is configured separately")
    return catalog[0]


def validate_binding_publication(bundles: TargetBundleStore, proposed: ProposedTarget) -> None:
    """The approved binding must describe the same capability the ordinary catalog will serve."""
    binding = proposed.binding
    if binding is None:
        return
    spec = TargetSpec.from_mapping(bundles.revision_payload(proposed.target, proposed.revision))
    capability = capability_for_binding(spec)
    if (
        binding.capability_revision != capability.capability_revision
        or binding.schema_digest != capability.schema_digest
    ):
        raise OnboardingConflict("approved binding does not match the target capability")
    requires_repository = launch_requirements_for(spec.to_dict()).requires_repository()
    if (requires_repository and binding.source_repo_key not in capability.repository_keys) or (
        not requires_repository and binding.source_repo_key
    ):
        raise OnboardingConflict("approved binding repository does not match the target scenario")
    try:
        jsonschema.Draft202012Validator(capability.parameter_schema).validate(binding.parameter_snapshot)
    except jsonschema.ValidationError as error:
        raise OnboardingConflict("approved binding parameters do not match the target schema") from error


def store_for_runtime(runtime) -> OnboardingStore:
    """Gateway and host worker address the same conversation store and redaction policy."""
    layout = runtime.layout
    return OnboardingStore(
        Path(layout.onboarding_dir) / "control.sqlite",
        redactor=project_redactor(layout.project_root, layout.database_path),
    )


def _publication_storage(runtime) -> PublicationStorage:
    return TargetPublicationSettings.model_validate(runtime.settings.org.get("target_publication") or {}).storage


def bundles_for_runtime(runtime) -> TargetBundleStore:
    """The gateway shows the same target versions the host worker prepares and publishes."""
    layout = runtime.layout
    return TargetBundleStore(
        layout.target_bundles_dir,
        active=layout.target_specs_dir,
        validate=runtime.validate_spec_payload,
        shared_runbooks=Path(layout.project_root) / SHARED_RUNBOOKS,
        materialize=_publication_storage(runtime) == PublicationStorage.GIT,
    )


def publisher_for_runtime(runtime) -> OnboardingPublisher:
    layout = runtime.layout
    store, bundles = store_for_runtime(runtime), bundles_for_runtime(runtime)
    persistence = GitDescriptions() if _publication_storage(runtime) == PublicationStorage.GIT else None
    return OnboardingPublisher(
        store,
        bundles,
        workspace=Path(layout.onboarding_host_dir),
        access_connection=runtime.open_connection,
        persistence=persistence,
        validate_publication=lambda proposed: validate_binding_publication(bundles, proposed),
    )
