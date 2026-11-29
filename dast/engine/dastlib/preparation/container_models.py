"""Docker response fields consumed by the shared preparation executor."""

from pydantic import AliasPath, BaseModel, ConfigDict, Field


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


class ContainerInspection(ObjectInspection):
    state: ContainerState = Field(alias="State")
