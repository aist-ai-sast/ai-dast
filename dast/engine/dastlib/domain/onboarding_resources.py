"""Resource identities and upload commands, independent of their file and database stores."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from dastlib.domain.file_models import FileName
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingMutation


class ResourceKind(StrEnum):
    SOURCE = "source"
    DOCUMENT = "document"
    ARTIFACT = "artifact"
    CREDENTIALS = "credentials"


class ResourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    name: FileName = Field(min_length=1, title="File name")
    kind: ResourceKind = Field(
        title="Resource type",
        description="Source: ZIP or TAR snapshot. Credentials: a private JSON mapping of account names to records; "
        "DAST imports these into the existing credential file on its host; the conversation retains references only.",
    )
    provenance: str = Field(default="", title="Origin / revision", description="Repository, commit or artifact origin")
    replaces: str = Field(default="", title="Replace an existing attachment")

class ResourceUploadCommand(OnboardingMutation):
    values: ResourceInput


class OnboardingCreationInput(OnboardingInput):
    attachments: list[ResourceInput] = Field(default_factory=list, title="Attachments")


class CreateOnboardingCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=1)
    values: OnboardingCreationInput


class ResourceUploadQuery(BaseModel):
    command: str = Field(description="JSON-encoded ResourceUploadCommand; the body contains the raw file")


class ResourceIntakeSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    maximum_bytes: int | None = Field(default=None, gt=0)


class OnboardingResource(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: FileName
    task_id: str
    name: FileName
    kind: ResourceKind
    digest: str
    size: int = Field(ge=0)
    provenance: str = ""
    replaces: str = ""
    credential_refs: tuple[str, ...] = ()
    consumed: bool = False
