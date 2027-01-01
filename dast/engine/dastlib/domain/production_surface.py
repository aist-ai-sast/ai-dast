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

    A finding's production counterpart is the production address of the asset it is about, by name: a part of the
    target, or a dependency, whose own target declares where its production is. A finding that names no asset is
    about the only part the run tested.
    """

    addresses: Mapping[str, str] = field(default_factory=dict)
    tested: Mapping[str, str] = field(default_factory=dict)
    #: The production address of each dependency that has one.
    dependencies: Mapping[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return bool(self.addresses)

    def holds(self, finding) -> bool:
        """Whether `finding` was made on production itself, so its verdict already is a production verdict.

        It was when every asset the run tested was at its production address, whatever else the finding is about;
        when its target is on a production address's origin (host and port); on the host
        of an asset this run tested at its production address, on any port or scheme, since the run tested
        production there; or when it is about such an asset. A host merely below a production domain is
        not: a stand is routinely addressed under the production apex, or on another port of an apex the run
        did not test.
        """
        target = finding.target
        host = _host(target)
        if not host:
            return False
        declared = (*self.addresses.values(), *self.dependencies.values())
        if any(host_scope_mod.same_origin(target, address) for address in declared):
            return True
        on_production = self._tested_on_production()
        if on_production and len(on_production) == len(self.tested):
            return True
        return any(host == _host(self.tested[asset]) for asset in on_production) or (
            self._asset_of(finding) in on_production)

    def _tested_on_production(self) -> tuple[str, ...]:
        """The assets this run tested at their production address."""
        return tuple(asset for asset, tested in self.tested.items()
                     if asset in self.addresses and host_scope_mod.same_origin(tested, self.addresses[asset]))

    def _asset_of(self, finding) -> str:
        """The asset `finding` is about: the one its work named, else the only one this run tested."""
        return finding.asset or (next(iter(self.tested)) if len(self.tested) == 1 else "")

    def unvalidated_reason(self, finding) -> str:
        """Why `finding` is prod-not-validated without a cross-validation, or `""` when it owes
        one, already stands on production, or the run declares no production tier.

        A finding on an asset with no declared production address has nowhere to be re-tested; and one about no
        single asset has no production counterpart at all.
        """
        if not self or self.holds(finding) or self.owes_validation(finding):
            return ""
        if asset := self._asset_of(finding):
            return f"no production address is declared for {asset!r}, so there is nowhere to re-test this finding"
        return "the check is about no single asset of the target, so production has no counterpart to re-test it on"

    def owes_validation(self, finding) -> bool:
        """Whether `finding` owes a production cross-validation: production is not where it
        was found, and production carries its component. A component production does not carry has nothing
        there to validate, so its finding is prod-not-validated rather than owed."""
        return bool(self) and not self.holds(finding) and bool(self.counterpart(finding))

    def may_owe_validation(self) -> bool:
        """Whether any finding of this run could owe one: false once every asset it tested has been tested on
        production, or when neither those left nor a dependency has a production address.
        """
        elsewhere = [asset for asset in self.tested if asset not in self._tested_on_production()]
        return bool(self) and (not self.tested or bool(elsewhere) and bool(
            self.dependencies or any(self.addresses.get(asset) for asset in elsewhere)))

    def _untested_sole_address(self) -> str:
        """The one production address of a run that recorded no tested asset, which answers for everything."""
        return next(iter(self.addresses.values())) if len(self.addresses) == 1 and not self.tested else ""

    def counterparts(self) -> tuple[str, ...]:
        """Every production address a finding of this run can be cross-validated at, in declaration order."""
        own = (sole,) if (sole := self._untested_sole_address()) else tuple(
            str(self.addresses[asset]) for asset in self.tested if self.addresses.get(asset))
        return tuple(dict.fromkeys((*own, *self.dependencies.values())))

    def counterpart(self, finding) -> str:
        """The production address `finding` is cross-validated at, or `""` when it has none."""
        asset = self._asset_of(finding)
        if not asset:
            return self._untested_sole_address()
        return str(self.addresses.get(asset) or self.dependencies.get(asset) or "")
