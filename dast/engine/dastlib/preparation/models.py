"""Execution requests describe work; installation profiles alone grant host capabilities."""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from dastlib.domain.execution_state import OperationState
from dastlib.domain.file_models import RelativeTextFiles


@dataclass(frozen=True)
class PreparationInput:
    """One granted input a preparation mounts: the host path, where it appears inside, and its identity."""

    source: Path
    destination: str
    identity: str


@dataclass(frozen=True)
class EvidenceFile:
    """One verified file a completed preparation left: its name in the operation, where it is, its digest."""

    name: str
    path: Path
    digest: str


class PreparationPurpose(StrEnum):
    RESEARCH = "research"
    BUILD = "build"
    PROVISION = "provision"
    PROBE = "probe"
    CLEANUP = "cleanup"


class DockerNetwork(StrEnum):
    """The docker network modes a profile names. `HOST` and a `container:` namespace are refused."""

    NONE = "none"
    DEFAULT = "default"
    HOST = "host"


#: The prefix of a docker network mode that joins another container's namespace.
CONTAINER_NAMESPACE_PREFIX = "container:"


class ExecutionProfile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    description: str
    image: str = Field(min_length=1)
    network: str = DockerNetwork.NONE
    platform: str = ""
    user: str = ""
    devices: tuple[str, ...] = ()
    memory: str = ""
    cpus: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    pids_limit: int | None = Field(default=None, gt=0)
    maximum_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    builder: str = ""
    build_network: Literal[DockerNetwork.NONE, DockerNetwork.DEFAULT] = DockerNetwork.NONE

    @field_validator("network")
    @classmethod
    def _isolated_network(cls, value):
        if not value or value == DockerNetwork.HOST or value.startswith(CONTAINER_NAMESPACE_PREFIX):
            raise ValueError("preparation uses an isolated network, not a host or foreign container namespace")
        return value


class PreparationSettings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    executable: str = "docker"
    profiles: dict[str, ExecutionProfile] = Field(default_factory=dict)
    poll_seconds: float = Field(default=1, gt=0, allow_inf_nan=False)
    control_timeout_seconds: float = Field(default=60, gt=0, allow_inf_nan=False)


class ImageBuild(BaseModel):
    """A standard Dockerfile evaluated by an operator-selected BuildKit builder."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    context: str = Field(description="Exact mounted resource path of the source directory, or /recipe")
    dockerfile: str = Field(description="File name in the operation's files mapping")
    target: str = ""
    arguments: dict[str, str] = Field(default_factory=dict)


class PreparationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    key: str = Field(
        min_length=1, description="Stable identity of one external operation; reuse it to recover its result"
    )
    purpose: PreparationPurpose
    description: str = Field(min_length=1)
    profile: str = Field(min_length=1)
    argv: tuple[str, ...] = Field(min_length=1)
    files: RelativeTextFiles = Field(
        default_factory=dict, description="UTF-8 recipe files mounted read-only at /recipe"
    )
    resource_refs: tuple[str, ...] = ()
    credential_refs: tuple[str, ...] = ()
    timeout_seconds: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    build: ImageBuild | None = None

    @model_validator(mode="after")
    def _valid_recipe(self):
        if any(not argument or "\x00" in argument for argument in self.argv):
            raise ValueError("recipe argv must contain nonempty NUL-free arguments")
        if self.build and self.build.dockerfile not in self.files:
            raise ValueError("build Dockerfile must belong to the operation's recipe files")
        return self


class PreparationReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str
    digest: str
    purpose: PreparationPurpose
    description: str
    profile: str
    image_id: str
    state: OperationState
    container: str
    started_at: float = 0
    exit_code: int | None = None
    detail: str = ""
    artifacts: dict[str, str] = Field(default_factory=dict)
    credential_refs: tuple[str, ...] = ()
    #: The kernel killed a process of the container for memory; its exit code can still be zero. Kept out of the
    #: stored receipt, which an engine without this field would refuse: the executor stores it beside the receipt.
    memory_killed: bool = Field(default=False, exclude=True)


class PreparationIntent(BaseModel):
    """The exact non-secret inputs recorded before issuing an external operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    namespace: str
    request: PreparationRequest
    profile: ExecutionProfile
    inputs: dict[str, str]
    credential_targets: tuple[str, ...] | None = None

    @property
    def longest_seconds(self) -> float | None:
        """The bound on the operation: the shorter of what was asked for and what the profile allows, or None."""
        return min((bound for bound in (self.request.timeout_seconds, self.profile.maximum_seconds)
                    if bound is not None), default=None)
