"""Optional AWS observations through the host's existing profiles and snapshot collectors."""

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain.target_context_models import AwsDeploymentContext
from dastlib.registry.spec_models import AwsDiscovery, EnvironmentTier
from dastlib.run.snapshot_runtime import aws_context_for_target


class AWSResearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile: str = Field(min_length=1)
    stand: str = Field(min_length=1)
    regions: tuple[str, ...] = Field(min_length=1)
    cluster_glob: str = ""
    image_repo: str = ""
    version_service: str = ""


class AWSResearchObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    available: bool
    limitation: str
    context: AwsDeploymentContext | None = None


def investigate_aws(task, request: AWSResearchRequest, *, guard) -> AWSResearchObservation:
    """Profile names are grants, not secret values to transport from AIST."""
    guard()
    if request.profile not in task.access.aws_profiles:
        return AWSResearchObservation(
            available=False, limitation="The selected host AWS profile is not granted to this task.",
        )
    discovery = AwsDiscovery(
        regions=list(request.regions), cluster_glob=request.cluster_glob,
        image_repo=request.image_repo, version_service=request.version_service,
    )
    _profile, observation = aws_context_for_target(
        request.stand,
        discovery,
        EnvironmentTier(aws_profile=request.profile),
        guard=guard,
    )
    guard()
    if not observation.account:
        return AWSResearchObservation(
            available=False, limitation="Host AWS session is unavailable. Independent target research can continue.",
        )
    return AWSResearchObservation(
        available=True,
        context=observation,
        limitation=(
            "Empty collections do not prove that infrastructure is absent; "
            "permissions and rollout state may limit observations."
        ),
    )
