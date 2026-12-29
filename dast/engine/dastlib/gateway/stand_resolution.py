"""How a run gets its stand, and the checkouts its declared stands are ranked on."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from dastlib import layout as layout_mod
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.stand_selection import LocalGitHistory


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
class UnselectedStand:
    """The selection record of a run the gateway ranked no stand for."""

    resolution: StandResolution
    note: str
    resolver: str = ""
    tier: str = ""
    commit_repo: str = ""

    @classmethod
    def none(cls, environment=None) -> UnselectedStand:
        """No stand is selected: the scenario declares none, or the re-test named another tier."""
        named = environment is not None and environment.tier
        return cls(
            StandResolution.NONE,
            f"the re-test was requested on {environment.tier}" if named else
            "this scenario declares no stands; what the run tests is resolved by the scenario itself",
        )

    @classmethod
    def live(cls, config) -> UnselectedStand:
        """The scan session on the host resolves the stand."""
        return cls(
            StandResolution.RESOLVED_LIVE,
            "stand + deployed commit resolved live by the scan session against the trigger ref",
            resolver=str(config.resolver), tier=config.tier, commit_repo=config.commit_repo,
        )

    @classmethod
    def from_wire(cls, record) -> UnselectedStand | None:
        """The record `to_wire` wrote, or None for the record of a ranked stand."""
        resolution = next((known for known, mode in _MODES.items() if mode == record.get("mode")), None)
        if resolution is None:
            return None
        return cls(resolution, **{
            field: str(record.get(field) or "") for field in ("note", "resolver", "tier", "commit_repo")})

    @property
    def mode(self) -> str:
        return _MODES[self.resolution]

    def to_wire(self) -> dict[str, str]:
        record = {"mode": self.mode, "note": self.note}
        if self.resolution is StandResolution.RESOLVED_LIVE:
            record |= {"resolver": self.resolver, "tier": self.tier, "commit_repo": self.commit_repo}
        return record


#: The recorded word for each way a run goes without a ranked stand.
_MODES = {
    StandResolution.NONE: str(StandResolution.NONE),
    StandResolution.RESOLVED_LIVE: str(targets_mod.StandInventorySource.DYNAMIC),
}


def _resolved_mirrors(runtime, spec):
    """This spec's repository keys mapped to the mirror directories they resolve to, under the root."""
    root = Path(runtime.layout.instance_root).resolve()
    repositories = {}
    for key, relative in (spec.repos or {}).items():
        try:
            candidate = Path(layout_mod.target_repo_dir(str(root), {str(key): str(relative)}, str(key))).resolve()
        except layout_mod.SourceLocationRefused:
            # Out-of-root locations cannot participate in stand ranking.
            continue
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        repositories[str(key)] = candidate
    return repositories


def source_mirrors_for_spec(runtime, spec):
    """Return distinct mirror directories claimed by a run of this spec."""
    return frozenset(str(path) for path in _resolved_mirrors(runtime, spec).values())


def history_for_spec(runtime, spec):
    return LocalGitHistory(_resolved_mirrors(runtime, spec))
