"""Whether a run can re-test what it is asked to, and the environment it has to prepare for that."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import PlanRowStatus, RunType
from dastlib.domain.retest_models import LaunchedRetestSubject
from dastlib.domain.target_context_models import EnvRules
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import check_budget, production as production_mod
from dastlib.run.retest_planning import RetestPlanner
from dastlib.workflow import facts as facts_mod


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
    #: What the run is launched with: each finding as asked, with where it is re-tested.
    findings: tuple[LaunchedRetestSubject, ...] = ()

    def launch_values(self):
        """The request fields this environment settles; a blank one is left to the launch's own defaults."""
        values = {"tier": self.tier, "stand": self.stand, "hosts": self.hosts, "scope": self.scope,
                  "env_rules": self.env_rules}
        return {"run_type": RunType.RETEST.value, **{name: value for name, value in values.items() if value}}


def _launched(subject, *, elsewhere=""):
    return LaunchedRetestSubject(**subject.model_dump(), elsewhere=elsewhere)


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
        asked = tuple(zip(subjects, rows, strict=True))
        if not self.spec.declares_addresses():
            return self._undeclared_environment(asked, tier=tier, stand=stand)
        return self._environment(asked, tier=tier, stand=stand)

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

    def _undeclared_environment(self, asked, *, tier, stand):
        """The environment of a target that declares no address: the hosts its findings are on, or none for an
        application or another artifact, whose run prepares it as any run of the target does."""
        scope = host_scope_mod.scope_naming(
            address for subject, row in asked for address in subject.addresses or [row.target]
            if host_scope_mod.canonical_host(address))
        return RetestEnvironment(
            tier=tier, stand=stand, scope=scope,
            env_rules=self._rules(tier or self.spec.default_tier()) if scope else "",
            findings=tuple(_launched(subject) for subject, _row in asked))

    def _environment(self, asked, *, tier, stand):
        places = [self._asked_places(subject, row, tier=tier, stand=stand) for subject, row in asked]
        served = {}
        for by_address in places:
            for address, at in by_address.items():
                served[address] = (*served.get(address, ()), *at)
        chosen = self._prepared_place(
            [at for by_address in places for at in by_address.values()], tier=tier, stand=stand)
        # Production needs nothing prepared: the session gets its addresses and accounts beside the prepared stand's,
        # and the re-test contract states what it may do there.
        joined = [target for target, at in served.items() if target
                  and (chosen not in at or not self._places_of(target, tier=""))
                  and not targets_mod.on_production_host(self.spec, target)]
        narrowest = self._rules(chosen[0], *(place[0] for target in joined for place in served[target]))
        return RetestEnvironment(
            tier=chosen[0], stand=chosen[1],
            hosts=self._hosts(chosen, joined, alone=not any(served.values())),
            # An environment prepared for its own addresses alone keeps the rules it declares.
            env_rules=narrowest if joined else "",
            findings=tuple(
                _launched(subject, elsewhere="" if subject.addresses else next(
                    (address for address, at in by_address.items() if chosen not in at), ""))
                for (subject, _row), by_address in zip(asked, places, strict=True)),
        )

    def _asked_places(self, subject, row, *, tier, stand):
        """Each address the finding is re-tested at, with the `(tier, stand)` places that serve it.

        Where the requester names none, that is the address its asset has now on the environment it was found on. A
        finding about the target as a whole has an environment and no address, and so has one in a dependency: the run
        prepares that and learns its address then. A host that is neither is where it was.
        """
        if subject.addresses:
            return {address: self._places_of(address, tier=tier) for address in subject.addresses}
        place = self._found_on(row, tier=tier, stand=stand)
        address = self.spec.tier_addresses(*place).get(row.asset, "")
        if row.asset and not address:
            if row.asset in self.spec.dependency_names():
                return {"": (place,)}
            if row.asset == host_scope_mod.canonical_host(row.target):
                return {row.target: (place,)}
            raise RetestRefused(
                f"{row.item or row.id}: the target declares no address of {row.asset!r} "
                f"on {self.spec.place_label(*place)}")
        return {address: (place,)}

    def _found_on(self, row, *, tier, stand):
        """The `(tier, stand)` the requester names, else production for a finding made there, else the one the
        finding's run tested while the target has it."""
        runs_dir = self.planner.runs_dir
        recorded = facts_mod.job_target(runs_dir, row.source_run)
        if not tier and targets_mod.production_surface(
                self.spec, production_mod.tested_addresses(runs_dir, row.source_run),
                production_mod.dependency_production(runs_dir, row.source_run)).holds(row):
            tier = targets_mod.production_environment(self.spec)[0]
        tier = tier or (recorded.tier if recorded.tier in self.spec.tier_names() else self.spec.default_tier())
        stands = self.spec.scannable_stand_ids(tier)
        if not stand and recorded.tier == tier and (recorded.stand in stands or not stands):
            stand = recorded.stand
        return tier, self._stand(tier, stand)

    def _stand(self, tier, stand):
        """The stand to prepare on `tier`: the one given, else the first the target lists."""
        stand = stand or next(iter(self.spec.scannable_stand_ids(tier)), "")
        if not stand and self.spec.tier_addresses(tier):
            raise RetestRefused(f"name the stand to prepare on tier {tier}")
        return stand

    def _places_of(self, target, *, tier):
        """The `(tier, stand)` places the spec declares for an address the requester named, or none.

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
        counts = Counter(place for found in served for place in found
                         if tier in ("", place[0]) and stand in ("", place[1]))
        if counts:
            return max(counts, key=lambda place: (counts[place], place[0] == default))
        tier = tier or default
        return tier, self._stand(tier, stand)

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
