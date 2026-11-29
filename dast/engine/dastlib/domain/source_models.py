"""Operator-authorized acquisition of a checkout in the existing source store."""

from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

from dastlib.domain.git_ref import valid_git_ref


class SourceOrigin(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    remote: str = Field(min_length=1, description="Git remote using the host's existing Git authentication")
    initial_ref: str = Field(
        description="Branch, tag or commit for the first checkout; existing checkouts are retained",
    )

    @field_validator("remote")
    @classmethod
    def _credentialless_remote(cls, value):
        if value.startswith("-") or any(ord(character) < 32 for character in value):
            raise ValueError("Git remote must be an address, not an option or control sequence")
        if "://" in value:
            address = urlsplit(value)
            if address.password is not None or (address.scheme in {"http", "https"} and address.username is not None):
                raise ValueError("Git credentials belong in the host's existing authentication, not the remote URL")
            if address.query or address.fragment:
                raise ValueError("Git remote must not carry query parameters or fragments; use host authentication")
        return value

    @field_validator("initial_ref")
    @classmethod
    def _valid_initial_ref(cls, value):
        if not valid_git_ref(value):
            raise ValueError("initial_ref must be a Git branch, tag or commit")
        return value
