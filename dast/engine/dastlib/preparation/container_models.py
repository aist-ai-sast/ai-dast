"""Docker response fields consumed by the shared preparation executor."""

from enum import StrEnum

from pydantic import AliasPath, BaseModel, ConfigDict, Field


class ContainerStatus(StrEnum):
    """The docker `State.Status` values the executor acts on by name: it starts a created container and
    settles an ended one by its exit code. A container in any other status is polled until it ends or
    the operation deadline kills it and settles the receipt as uncertain."""

    CREATED = "created"
    EXITED = "exited"
    DEAD = "dead"


#: The statuses in which a container's process has ended and its exit code is final.
ENDED_STATUSES = frozenset((ContainerStatus.EXITED, ContainerStatus.DEAD))


class ObjectInspection(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)

    id: str = Field(alias="Id", min_length=1)
    preparation_digest: str | None = Field(
        default=None, validation_alias=AliasPath("Config", "Labels", "dast.preparation"),
    )


class ContainerState(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)

    status: str = Field(alias="Status")
    running: bool = Field(alias="Running")
    exit_code: int = Field(alias="ExitCode")
    started_at: str = Field(alias="StartedAt")
    #: Set for any process of the container the kernel killed for memory, its main one or not.
    memory_killed: bool = Field(default=False, alias="OOMKilled")


class ContainerInspection(ObjectInspection):
    state: ContainerState = Field(alias="State")
