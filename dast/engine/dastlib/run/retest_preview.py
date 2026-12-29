"""What a re-test would do with each finding it is asked about, before anything is launched."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from dastlib.run.retest_admission import RetestAdmission, RetestRefused


@dataclass(frozen=True)
class RetestPlace:
    """One declared address of the finding's asset, and the environment that serves it."""

    tier: str
    stand: str
    address: str


@dataclass(frozen=True)
class RetestEnvironmentChoice:
    """One environment the target declares, as a requester chooses between them."""

    tier: str
    stand: str
    label: str
    #: Whether the target declares it production, which it does by its `controlled-write` rule. A tier under any
    #: other rule reads false whatever it is called, a read-only live one included.
    production: bool

    @classmethod
    def declared(cls, spec) -> tuple[RetestEnvironmentChoice, ...]:
        production = spec.controlled_write_tiers()
        return tuple(cls(tier, stand, spec.place_label(tier, stand), tier in production)
                     for tier, stand in spec.environment_choices())


@dataclass(frozen=True)
class PreviewedFinding:
    finding_id: str
    title: str
    address: str
    #: Why this finding cannot be re-tested as asked; blank when it can.
    refusal: str
    #: Where else the target declares the same asset, for a fix rolled out on another instance.
    places: tuple[RetestPlace, ...]


@dataclass(frozen=True)
class RetestPreview:
    """The answer to a request that has not been launched."""

    findings: tuple[PreviewedFinding, ...]
    #: The environments the target declares, one per tier and stand; a tier without stands is one.
    environments: tuple[RetestEnvironmentChoice, ...]
    tier: str = ""
    stand: str = ""
    #: The rules the run would keep to when an address is not declared; blank keeps the environment's own.
    env_rules: str = ""
    #: Why the request as a whole would be refused; blank when it would be admitted.
    refusal: str = ""

    @classmethod
    def of(cls, admission: RetestAdmission, subjects, *, tier="", stand="") -> RetestPreview:
        rows = admission.planner.rows(subjects)
        findings = tuple(
            PreviewedFinding(subject.finding_id, row.item, row.target, row.rationale, cls._places(admission.spec, row))
            for subject, row in zip(subjects, rows, strict=True)
        )
        environments = RetestEnvironmentChoice.declared(admission.spec)
        try:
            environment = admission.environment(subjects, tier=tier, stand=stand)
        except RetestRefused as refused:
            return cls(findings, environments, refusal=str(refused))
        return cls(findings, environments, environment.tier, environment.stand, environment.env_rules,
                   refusal=admission.unnamed_tier(environment, tier=tier))

    @staticmethod
    def _places(spec, row):
        asset = spec.asset_of(row.target)
        return tuple(
            RetestPlace(tier, stand, spec.tier_addresses(tier, stand)[asset]) for tier, stand in spec.places()
            if asset and spec.tier_addresses(tier, stand).get(asset)
        )

    def to_wire(self):
        return asdict(self)
