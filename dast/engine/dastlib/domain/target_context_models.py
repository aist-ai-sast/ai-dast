"""Runtime target-context artifact models — what a run recorded about the target it tested.

These read `snapshot/target-context.json`, which `snapshot` writes once and everything downstream reads: the
check plan, change analysis, the audit, the report. How they read and write is `domain_base.ArtifactModel`'s;
this module is the fields and their on-disk spellings, and nothing else.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pydantic import Field

from dastlib.domain.domain_base import ArtifactModel, Flag, Rows, Text, Texts, TraitsEnum
from dastlib.source_archives import SourceArchive


class EnvRules(StrEnum):
    """What a run may do to one environment tier, as the target spec declares it and a job carries it, widest first."""

    FULL = "full"
    CONTROLLED_WRITE = "controlled-write"
    READ_ONLY = "read-only"
    OFF_LIMITS = "off-limits"


class RuntimeEnvironmentContext(ArtifactModel):
    tier: Text = ""
    stand: Text = ""
    #: The run's one host when it has exactly one; `addresses` names every asset's.
    host: Text = ""
    addresses: dict[str, str] = Field(default_factory=dict)
    rules: Text = ""
    aws_profile: Text = ""


class AwsImageContext(ArtifactModel):
    service: Text = ""
    image: Text = ""
    task_definition: Text = ""
    registered_at: Text = ""


class AwsRunningImageContext(ArtifactModel):
    service: Text = ""
    image: Text = ""
    task: Text = ""
    name: Text = ""
    status: Text = ""
    digest: Text = ""
    started_at: Text = ""


class AwsRepositoryImageContext(ArtifactModel):
    image_repo: Text = ""
    tags: Texts = Field(default_factory=list)
    digest: Text = ""
    pushed_at: Text = ""


class AwsDeploymentContext(ArtifactModel):
    account: Text = ""
    cluster: Text = ""
    region: Text = ""
    image_repo: Text = ""
    image_tag: Text = ""
    pushed_at: Text = ""
    version: Text = ""
    images: Rows[AwsImageContext] = Field(default_factory=list)
    running_images: Rows[AwsRunningImageContext] = Field(default_factory=list)
    repository_image: AwsRepositoryImageContext = Field(default_factory=AwsRepositoryImageContext)
    started_at: Text = ""
    limitations: Texts = Field(default_factory=list)



class SourceReference(ArtifactModel):
    """A declared source and its Git revision or archive identity, shared by run artifacts."""

    repo: Text = ""
    # Material that is not a repository (a built package, a bundle the target serves). A source entry carries
    # either this or `repo`, per the target schema's `sources[]` — modelled here so the distinction
    # survives into the run artifacts instead of living only among the unmodelled keys.
    artifact: Text = ""
    archive: SourceArchive | None = None
    path: Text = ""
    role: Text = ""
    commit: Text = ""
    branch: Text = ""


class RuntimeSourcePin(ArtifactModel):
    """How the deployed commit was resolved for this run — deliberately NOT the same model as
    `resolved_target_models.ResolvedTargetSourcePin`.

    That one carries what the SPEC declares (`diff_paths`, the reference hint) and feeds change analysis; this
    one carries what RESOLUTION produced (`resolved_from`) and feeds the stored run context. Same spec block,
    two different facts, both consumed — merging them would conflate what was declared with what was found.
    """

    repo: Text = ""
    commit: Text = ""
    resolved_from: Text = ""


@dataclass(frozen=True)
class UnavailableTraits:
    #: The whole queue holds until an operator resumes it.
    holds_the_run: bool
    #: What the run does, as an operator reads it.
    effect: str


class UnavailablePolicy(TraitsEnum):
    """What a run does while something its remaining work needs does not answer."""

    traits: UnavailableTraits

    CONTINUE = "continue", UnavailableTraits(holds_the_run=False, effect="The run goes on")
    PAUSE = "pause", UnavailableTraits(holds_the_run=True, effect="The run waits for an operator")


class DependencyReference(ArtifactModel):
    """One entry of a target's `depends_on[]`. Shared by both spec-derived run artifacts."""

    target: Text = ""
    why: Text = ""
    optional: Flag = False
    setup: Text = ""
    on_unavailable: UnavailablePolicy = UnavailablePolicy.CONTINUE


class TargetRuntimeContext(ArtifactModel):
    name: Text = ""
    component_type: Text = ""
    description: Text = ""
    product_family: Text = ""
    environment: RuntimeEnvironmentContext = Field(default_factory=RuntimeEnvironmentContext)
    aws: AwsDeploymentContext = Field(default_factory=AwsDeploymentContext)
    sources: Rows[SourceReference] = Field(default_factory=list)
    source_pin: RuntimeSourcePin = Field(default_factory=RuntimeSourcePin)
    depends_on: Rows[DependencyReference] = Field(default_factory=list)
