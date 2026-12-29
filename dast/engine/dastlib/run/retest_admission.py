"""Whether a run can re-test what it is asked to, and the environment it has to prepare for that."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import PlanRowStatus, RunType
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import check_backlog as check_backlog_mod
from dastlib.run.retest_planning import RetestPlanner


class RetestRefused(ValueError):
    """The findings cannot be re-tested by one run as asked, and the message says why."""


class RetestUnconfirmed(RetestRefused):
    """The findings can be re-tested once the request names the tier they are on."""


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
    #: The most checks one run of this target populates (`check_backlog.resolve_budget`).
    budget: int | None = None

    @classmethod
    def of(cls, planner, *, parameters, org_default):
        return cls(planner, check_backlog_mod.resolve_budget(planner.spec, parameters, org_default=org_default))

    @property
    def spec(self) -> TargetSpec:
        return self.planner.spec

    def admit(self, subjects, *, tier="", stand="") -> RetestEnvironment:
        """The environment the run would prepare for these findings, or `RetestRefused`."""
        environment = self.environment(subjects, tier=tier, stand=stand)
        if refusal := self.unnamed_tier(environment, tier=tier):
            raise RetestUnconfirmed(refusal)
        return environment

    def unnamed_tier(self, environment, *, tier) -> str:
        """Why the run waits for its tier to be named, or `""`: naming a tier is the permission to test there,
        and only the target's default one is tested without it."""
        if tier or environment.tier in ("", self.spec.default_tier()):
            return ""
        return (f"these findings are on {environment.tier}; name `tier` {environment.tier!r} in the request to allow "
                "a re-test there")

    def environment(self, subjects, *, tier="", stand="") -> RetestEnvironment:
        """The one environment that serves these findings, whether or not its tier has been named."""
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
        return self._environment(rows, tier=tier, stand=stand)

    @staticmethod
    def _refuse_unperformable(rows):
        repeated = [row for row_id, count in Counter(row.id for row in rows).items() if count > 1
                    for row in rows if row.id == row_id][:1]
        if repeated:
            raise RetestRefused(f"{repeated[0].item!r} is named twice at {repeated[0].target}")
        refused = [f"{row.item or row.target or row.id}: {row.rationale}"
                   for row in rows if row.status == PlanRowStatus.CANNOT_PERFORM]
        if refused:
            raise RetestRefused("; ".join(refused))

    def _environment(self, rows, *, tier, stand):
        targets = tuple(dict.fromkeys(row.target for row in rows))
        if not self.spec.declared_addresses():
            return RetestEnvironment(
                tier=tier, stand=stand, scope=host_scope_mod.scope_naming(targets),
                env_rules=self._rules(tier or self.spec.default_tier()))
        declared = {target: places for target in targets if (places := self._declared_places(target, tier=tier))}
        chosen = self._one_place(declared, tier=tier, stand=stand)
        undeclared = [target for target in targets if target not in declared]
        return RetestEnvironment(
            tier=chosen[0], stand=chosen[1],
            hosts=self._hosts(chosen, undeclared, alone=not declared),
            env_rules=self._rules(chosen[0]) if undeclared else "",
        )

    def _declared_places(self, target, *, tier):
        """The `(tier, stand)` places the spec declares for an address, or none.

        A host that is only below a declared domain belongs there unless another tier is asked for: stands are
        routinely addressed under the production domain, and the request says which one this is.
        """
        on_host = self.spec.environments_on_host(target)
        tiers = tuple(dict.fromkeys(place[0] for place in on_host))
        if not tier and len(tiers) > 1:
            raise RetestUnconfirmed(f"{target} is on a host that {', '.join(tiers)} share; "
                                    "name the `tier` it belongs to")
        above = self.spec.environments_above(target)
        return on_host or tuple(place for place in above if tier in ("", place[0]))

    def _one_place(self, declared, *, tier, stand):
        """The `(tier, stand)` serving every declared address, the target's default tier first."""
        if not declared:
            tier = tier or self.spec.default_tier()
            stands = self.spec.scannable_stand_ids(tier)
            unlisted = not stands and self.spec.tier_addresses(tier)
            if not stand and (len(stands) > 1 or unlisted):
                known = f": {', '.join(stands)}" if stands else ""
                raise RetestRefused(f"name the stand to prepare on tier {tier}{known}")
            return tier, stand or next(iter(stands), "")
        common = [place for place in next(iter(declared.values()))
                  if all(place in places for places in declared.values())
                  and tier in ("", place[0]) and stand in ("", place[1])]
        if not common:
            where = "; ".join(f"{target} is on {', '.join(self.spec.place_label(*place) for place in places)}"
                              for target, places in declared.items())
            asked = f" and {self.spec.place_label(tier, stand)} was asked for" if tier or stand else ""
            raise RetestRefused(f"one run prepares one environment: {where}{asked}; launch one re-test for each")
        return min(common, key=lambda place: place[0] != self.spec.default_tier())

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

    def _rules(self, tier):
        """The rules at an address the spec does not vouch for: never wider than a production tier's."""
        rules = self.spec.resolve_environment("", tier_override=tier).rules
        return EnvRules.CONTROLLED_WRITE.value if not rules or targets_mod.wider_than_production(rules) else rules
