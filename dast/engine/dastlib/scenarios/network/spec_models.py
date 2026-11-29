"""The target-spec fields owned only by the network-perimeter scenario."""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import Field, model_validator

from dastlib.registry.spec_models import (
    BaseTargetSpec,
    OpenSpecModel,
    StrictClosedSpecModel,
    check_name,
)


class NetworkCheck(OpenSpecModel):
    skill: Annotated[str, check_name("network_checks skill")]
    scope_note: str | None = None


class NetworkScope(StrictClosedSpecModel):
    default_limit: int | None = Field(default=None, ge=1)
    per_role_cap: int | None = Field(default=None, ge=1)
    recheck_after_days: int | None = Field(default=None, ge=1)
    deep_recheck_after_days: int | None = Field(default=None, ge=1)


class NetworkTargetSpec(BaseTargetSpec):
    """A perimeter spec: fresh assets and checks, with no source/build fields."""

    scenario_type: Literal["network"]
    network_checks: list[NetworkCheck]
    network_scope: NetworkScope = Field(default_factory=NetworkScope)

    @model_validator(mode="after")
    def _has_network_checks(self):
        if not self.network_checks:
            raise ValueError("network target must declare at least one network check")
        return self
