"""Compose onboarding publication with the installation's existing catalog and policy."""

from enum import StrEnum
from pathlib import Path
from typing import Literal

import jsonschema
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib.domain.onboarding_models import ProposedTarget
from dastlib.onboarding.access import HostAccess
from dastlib.onboarding.git_descriptions import GitDescriptions
from dastlib.onboarding.publication import OnboardingPublisher
from dastlib.onboarding.store import OnboardingStore
from dastlib.registry.target_bundles import TargetBundleStore
from dastlib.registry.target_catalog import DastTargetCapability, build_target_catalog
from dastlib.registry.target_spec import TargetSpec
from dastlib.scenarios.registry import launch_requirements_for
from dastlib.secret_scrub import project_redactor


class GitDescriptionSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    remote: str = Field(min_length=1)
    branch: str = Field(min_length=1)
    author_name: str = Field(min_length=1)
    author_email: str = Field(min_length=1)
    timeout_seconds: float = Field(default=120, gt=0, allow_inf_nan=False)


class PublicationStorage(StrEnum):
    """Where published target descriptions are kept."""

    LOCAL = "local"
    GIT = "git"


class TargetPublicationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Members as a `Literal`, so the settings schema states the values inline.
    storage: Literal[PublicationStorage.LOCAL, PublicationStorage.GIT] = PublicationStorage.LOCAL
    git: GitDescriptionSettings | None = None

    @model_validator(mode="after")
    def _git_matches_storage(self):
        if (self.storage == PublicationStorage.GIT) != (self.git is not None):
            raise ValueError("Git description settings are required exactly when target_publication.storage is git")
        return self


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
    directory = bundles.revisions / proposed.target / proposed.revision
    spec = TargetSpec.from_mapping(yaml.safe_load((directory / "target.yaml").read_text()))
    capability = capability_for_binding(spec)
    if (
        binding.capability_revision != capability.capability_revision
        or binding.schema_digest != capability.schema_digest
    ):
        raise ValueError("approved binding does not match the target capability")
    requires_repository = launch_requirements_for(spec.to_dict()).requires_repository()
    if (requires_repository and binding.source_repo_key not in capability.repository_keys) or (
        not requires_repository and binding.source_repo_key
    ):
        raise ValueError("approved binding repository does not match the target scenario")
    try:
        jsonschema.Draft202012Validator(capability.parameter_schema).validate(binding.parameter_snapshot)
    except jsonschema.ValidationError as error:
        raise ValueError("approved binding parameters do not match the target schema") from error


def store_for_runtime(runtime, *, host=False) -> OnboardingStore:
    """Gateway and host worker address the same conversation store and redaction policy."""
    layout = runtime.layout
    return OnboardingStore(
        Path(layout.onboarding_dir) / "control.sqlite",
        redactor=project_redactor(layout.project_root, layout.database_path),
        host_access=HostAccess(Path(layout.onboarding_host_dir) / "access.sqlite") if host else None,
    )


def publisher_for_runtime(runtime) -> OnboardingPublisher:
    layout = runtime.layout
    configuration = TargetPublicationSettings.model_validate(runtime.settings.org.get("target_publication") or {})
    store = store_for_runtime(runtime, host=True)
    bundles = TargetBundleStore(
        layout.target_bundles_dir,
        active=layout.target_specs_dir,
        validate=runtime.validate_spec_payload,
        shared_runbooks=Path(layout.project_root) / "dast" / "runbooks",
    )
    persistence = None
    if configuration.git is not None:
        persistence = GitDescriptions(
            **configuration.git.model_dump(),
            workspace=Path(layout.onboarding_host_dir) / "git-work",
        )
    return OnboardingPublisher(
        store,
        bundles,
        workspace=Path(layout.onboarding_host_dir),
        access_connection=runtime.open_connection,
        persistence=persistence,
        validate_publication=lambda proposed: validate_binding_publication(bundles, proposed),
    )
