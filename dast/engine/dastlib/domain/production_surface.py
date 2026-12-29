"""Where a run's findings are cross-validated on production, asset by asset."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from dastlib.domain import host_scope as host_scope_mod


def _host(value) -> str:
    return host_scope_mod.normalize_host(str(value or "")) or ""


@dataclass(frozen=True)
class ProductionSurface:
    """The controlled-write tier's address of each asset, and the addresses the run itself tested.

    A finding's production counterpart is the production address of the asset its target belongs to:
    the asset whose tested address is that host or a host below it. A run that tested one asset owns every
    target it reached, so its one production address answers for all of them.
    """

    addresses: Mapping[str, str] = field(default_factory=dict)
    tested: Mapping[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.addresses)

    def holds(self, target) -> bool:
        """Whether `target` is itself on production, so its verdict already is a production verdict.

        A target is on production when it is on a production address's origin (host and port); on the host
        of an asset this run tested at its production address, on any port or scheme, since the run tested
        production there; or when it belongs to such an asset. A host merely below a production domain is
        not: a stand is routinely addressed under the production apex, or on another port of an apex the run
        did not test.
        """
        host = _host(target)
        if not host:
            return False
        if any(host_scope_mod.same_origin(target, address) for address in self.addresses.values()):
            return True
        on_production = self._tested_on_production()
        return any(host == _host(self.tested[asset]) for asset in on_production) or (
            self.asset_of(target) in on_production)

    def _tested_on_production(self) -> tuple[str, ...]:
        """The assets this run tested at their production address."""
        return tuple(asset for asset, tested in self.tested.items()
                     if asset in self.addresses and host_scope_mod.same_origin(tested, self.addresses[asset]))

    def asset_of(self, target) -> str:
        """The asset a tested `target` belongs to (`host_scope.owning_key`), or `""` when none owns it.

        A run that tested one asset owns every target it reached, related hosts included.
        """
        owner = host_scope_mod.owning_key(target, self.tested)
        if not owner and len(self.tested) == 1:
            return next(iter(self.tested))
        return owner

    def unvalidated_reason(self, target) -> str:
        """Why a finding on `target` is prod-not-validated without a cross-validation, or `""` when it owes
        one, already stands on production, or the run declares no production tier.

        Production runs only some components, so a finding on one it lacks has nothing there to re-test; and
        a host no asset this run tested owns has no production counterpart at all.
        """
        if not self or self.holds(target) or self.owes_validation(target):
            return ""
        asset = self.asset_of(target)
        if asset:
            return f"production runs no {asset!r}, so there is nothing there to re-test this finding on"
        return "no asset this run tested owns this host, so production has no counterpart to re-test it on"

    def owes_validation(self, target) -> bool:
        """Whether a finding on `target` owes a production cross-validation: production is not where it
        was found, and production carries its component. A component production does not carry has nothing
        there to validate, so its finding is prod-not-validated rather than owed."""
        return bool(self) and not self.holds(target) and bool(self.counterpart(target))

    def may_owe_validation(self) -> bool:
        """Whether any finding of this run could owe one: false once every asset it tested has been tested on
        production, or has no production address.

        Decided by asset: a tested address two assets share names neither, while a finding below it may name one.
        """
        on_production = self._tested_on_production()
        return bool(self) and (not self.tested or any(
            self.addresses.get(asset) and asset not in on_production for asset in self.tested))

    def _untested_sole_address(self) -> str:
        """The one production address of a run that recorded no tested asset, which answers for everything."""
        return next(iter(self.addresses.values())) if len(self.addresses) == 1 and not self.tested else ""

    def counterparts(self) -> tuple[str, ...]:
        """Every production address a finding of this run can be cross-validated at, in declaration order."""
        if sole := self._untested_sole_address():
            return (sole,)
        return tuple(str(self.addresses[asset]) for asset in self.tested if self.addresses.get(asset))

    def counterpart(self, target) -> str:
        """The production address a finding on `target` is cross-validated at, or `""` when it has none."""
        return self._untested_sole_address() or str(self.addresses.get(self.asset_of(target)) or "")
