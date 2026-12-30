"""Whether a run can re-test what it is asked to, and the environment it has to prepare for that."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import PlanRowStatus, RunType
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import check_budget
from dastlib.run.retest_planning import RetestPlanner


class RetestRefused(ValueError):
    """The findings cannot be re-tested by one run as asked, and the message says why."""


@dataclass(frozen=True)
class RetestEnvironment:
    """The one environment a re-test prepares, as the launch values an operator would have typed for it."""

    tier: str = ""
    stand: str = ""
    #: Every host the run is armed with when some address is not declared; none arms the tier as declared.
    hosts: tuple[str, ...] = ()
    #: The assets a pool target's run is confined to, in `--scope` form.
    scope: str = ""
    env_rules: str = ""

    def launch_values(self):
        """The request fields this environment settles; a blank one is left to the launch's own defaults."""
        values = {"tier": self.tier, "stand": self.stand, "hosts": self.hosts, "scope": self.scope,
                  "env_rules": self.env_rules}
        return {"run_type": RunType.RETEST.value, **{name: value for name, value in values.items() if value}}


@dataclass(frozen=True)
class RetestAdmission:
    """Judges a re-test request before a run exists for it."""

    planner: RetestPlanner
    #: The most checks one run of this target populates (`check_budget.resolve_budget`).
    budget: int | None = None

    @classmethod
    def of(cls, planner, *, parameters, org_default):
        return cls(planner, check_budget.resolve_budget(planner.spec, parameters, org_default=org_default))

    @property
    def spec(self) -> TargetSpec:
        return self.planner.spec

    def environment(self, subjects, *, tier="", stand="") -> RetestEnvironment:
        """The environment the run would prepare for these findings, or `RetestRefused`."""
        subjects = tuple(subjects)
        if not subjects:
            raise RetestRefused("a re-test names at least one finding")
        if self.budget and len(subjects) > self.budget:
            raise RetestRefused(
                f"{len(subjects)} findings exceed the {self.budget} checks one run of this target performs; "
                "raise max_checks_per_run or split the request"
            )
        rows = self.planner.rows(subjects)
        self._refuse_unperformable(rows)
        targets = tuple(dict.fromkeys(
            address for subject, row in zip(subjects, rows, strict=True)
            for address in subject.addresses or [row.target]))
        return self._environment(targets, tier=tier, stand=stand)

    @staticmethod
    def _refuse_unperformable(rows):
        repeated = [row for row_id, count in Counter(row.id for row in rows).items() if count > 1
                    for row in rows if row.id == row_id][:1]
        if repeated:
            raise RetestRefused(f"{repeated[0].item!r} is named twice")
        refused = [f"{row.item or row.target or row.id}: {row.rationale}"
                   for row in rows if row.status == PlanRowStatus.CANNOT_PERFORM]
        if refused:
            raise RetestRefused("; ".join(refused))

    def _environment(self, targets, *, tier, stand):
        if not self.spec.declared_addresses():
            return RetestEnvironment(
                tier=tier, stand=stand, scope=host_scope_mod.scope_naming(targets),
                env_rules=self._rules(tier or self.spec.default_tier()))
        served = {target: self._places_of(target, tier=tier) for target in targets}
        chosen = self._prepared_place(served.values(), tier=tier, stand=stand)
        # Production needs nothing prepared: the session gets its addresses and accounts beside the prepared stand's,
        # and the re-test contract states what it may do there.
        joined = [target for target, places in served.items()
                  if chosen not in places and not targets_mod.on_production_host(self.spec, target)]
        narrowest = self._rules(chosen[0], *(place[0] for target in joined for place in served[target]))
        return RetestEnvironment(
            tier=chosen[0], stand=chosen[1],
            hosts=self._hosts(chosen, joined, alone=not any(served.values())),
            # An environment prepared for its own addresses alone keeps the rules it declares.
            env_rules=narrowest if joined else "",
        )

    def _places_of(self, target, *, tier):
        """The `(tier, stand)` places the spec declares for an address, or none.

        A host two tiers share is production's unless the request names the other: production's rules are narrower.
        """
        on_host = self.spec.environments_on_host(target)
        if not tier and len({place[0] for place in on_host}) > 1:
            production = targets_mod.production_environment(self.spec)[0]
            return tuple(place for place in on_host if place[0] == production) or on_host
        return on_host or tuple(place for place in self.spec.environments_above(target) if tier in ("", place[0]))

    def _prepared_place(self, served, *, tier, stand):
        """The `(tier, stand)` that serves the most of the addresses, the target's default tier first."""
        default = self.spec.default_tier()
        places = [place for place in self.spec.places() if tier in ("", place[0]) and stand in ("", place[1])]
        counts = Counter(place for found in served for place in found if place in places)
        if counts:
            return max(places, key=lambda place: (counts[place], place[0] == default))
        tier = tier or default
        if not stand and not self.spec.scannable_stand_ids(tier) and self.spec.tier_addresses(tier):
            raise RetestRefused(f"name the stand to prepare on tier {tier}")
        return tier, stand or next(iter(self.spec.scannable_stand_ids(tier)), "")

    def _hosts(self, place, undeclared, *, alone):
        """The run's hosts when some address is not declared: the tier's own stay, as sign-in may need them.

        The one asset of a tier re-tested only at another address is that asset moved there, which is what
        naming the one address alone means to `TargetSpec.resolve_environment`.
        """
        if not undeclared:
            return ()
        own = self.spec.tier_addresses(*place)
        moved = alone and len(own) == 1 and len(undeclared) == 1
        return tuple(dict.fromkeys([*(() if moved else own.values()), *undeclared]))

    def _rules(self, *tiers):
        """The narrowest rules among `tiers`, never wider than a production tier's: a run has one set of rules, and
        some of its addresses are not the prepared tier's."""
        stated = {self.spec.resolve_environment("", tier_override=tier).rules for tier in tiers}
        if EnvRules.OFF_LIMITS in stated:
            raise RetestRefused("the target declares an environment of these addresses off-limits")
        widest_first = list(EnvRules)
        return max([EnvRules.CONTROLLED_WRITE, *filter(None, stated)], key=widest_first.index)
