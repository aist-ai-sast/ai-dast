"""How a run gets its stand."""

from __future__ import annotations

from dataclasses import dataclass, fields
from enum import StrEnum
from typing import ClassVar

from dastlib.integration_contract import DastTrigger, optional_trigger_wire
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry_mod


class StandResolution(StrEnum):
    """The selected stand and the authority that selected it."""

    #: Hand-listed inventory: the gateway picked the winner from the spec's own `stands`, so there is a
    #: pre-selection to drift-check against at finalize.
    GATEWAY_SELECTED = "gateway-selected"
    #: Dynamic inventory: the host-side scan session resolved the stand live against the trigger ref, so the
    #: commits come from the audited report.
    RESOLVED_LIVE = "resolved-live"
    #: The scenario declares no stands at all, so there is nothing to select and no commit to record. The
    #: perimeter scenario is the instance: what it tests is discovered per run and changes in DNS.
    NONE = "none"


def stand_resolution_for(spec):
    """Return no selection, live resolution, or gateway selection from scenario requirements and inventory."""
    launch = scenarios_registry_mod.launch_requirements_for(spec.to_dict())
    if not targets_mod.enters_stand_selection(
        spec, requires_declared_stands=launch.requires_declared_stands()
    ):
        return StandResolution.NONE
    if targets_mod.integration_inventory_mode(spec) is targets_mod.StandInventorySource.DYNAMIC:
        return StandResolution.RESOLVED_LIVE
    return StandResolution.GATEWAY_SELECTED


@dataclass(frozen=True, slots=True)
class NoStand:
    """The selection record of a run that has no stand to select."""

    #: The word its record carries, by which `unselected_stand` tells the kinds apart.
    MODE: ClassVar[str] = str(StandResolution.NONE)

    note: str = "this scenario declares no stands; what the run tests is resolved by the scenario itself"

    @classmethod
    def named_by(cls, environment) -> NoStand:
        """The record of a run whose request may have named the tier it re-tests on."""
        named = environment is not None and environment.tier
        return cls(f"the re-test was requested on {environment.tier}") if named else cls()

    def to_wire(self) -> dict[str, str]:
        return {"mode": self.MODE, "note": self.note}


@dataclass(frozen=True, slots=True)
class LiveStand:
    """The selection record of a run whose stand the scan session on the host resolves."""

    MODE: ClassVar[str] = str(targets_mod.StandInventorySource.DYNAMIC)

    resolver: str
    tier: str
    commit_repo: str
    note: str = "stand + deployed commit resolved live by the scan session against the trigger ref"

    @classmethod
    def declared(cls, config) -> LiveStand:
        return cls(resolver=str(config.resolver), tier=config.tier, commit_repo=config.commit_repo)

    def to_wire(self) -> dict[str, str]:
        return {"mode": self.MODE, "note": self.note, "resolver": self.resolver, "tier": self.tier,
                "commit_repo": self.commit_repo}


#: What a run the gateway ranked no stand for records in place of a ranking.
UnselectedStand = NoStand | LiveStand


def unselected_stand(record) -> UnselectedStand | None:
    """The record a run without a ranked stand wrote, or None for the record of a ranked one."""
    kind = next((kind for kind in (NoStand, LiveStand) if record.get("mode") == kind.MODE), None)
    if kind is None:
        return None
    return kind(**{field.name: str(record.get(field.name) or "") for field in fields(kind)})


@dataclass(frozen=True, slots=True)
class DeferredTrigger:
    """A trigger the gateway passes on unresolved, and the way the run gets its stand instead."""

    mode: str
    trigger: DastTrigger | None

    def to_wire(self) -> dict:
        return {"resolution": self.mode, "trigger": optional_trigger_wire(self.trigger)}
