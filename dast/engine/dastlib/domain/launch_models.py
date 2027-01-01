"""Typed durable values used while a workflow launch is prepared."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BeforeValidator

from dastlib.domain.domain_base import ArtifactModel, Count, Flag, Loose, Mapping, Rows, Text, Texts, comma_values
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.domain.retest_models import LaunchedRetestSubject
from dastlib.domain.stand_models import StandOption
from dastlib.domain.workflow_models import LaunchMode


def _known_mode(value: Any) -> Any:
    """A recorded launch mode this engine knows, or `""` for any other value."""
    return value if isinstance(value, str) and value in tuple(LaunchMode) else ""


#: The hosts an operator confined a run to; a launch recorded as one comma-separated string is read the same.
NamedHosts = Annotated[
    Texts, BeforeValidator(lambda value: list(comma_values(value)) if isinstance(value, str) else value)
]


class LaunchFloor(ArtifactModel):
    count: Count | None = None
    ids: Texts = []


class LaunchExploration(ArtifactModel):
    count: Count = 0
    ids: Texts = []


class LaunchAuthentication(ArtifactModel):
    methods: Loose = []
    credentials_store: Text = ""
    credential_redaction: Mapping = {}
    missing_account_refs: Texts = []
    unprovisionable_account_refs: Texts = []
    #: Production accounts with no stored credential, for a run whose findings are re-tested there.
    absent_production_account_refs: Texts = []


class OperatorGate(ArtifactModel):
    gate: Text = ""
    why: Text = ""
    policy_path: Text = ""


class DependencyProduction(ArtifactModel):
    """The production a dependency's own target declared when the run was launched."""

    target: ResolvedTarget
    #: The hosts that target puts outside an engagement.
    exclude: Texts = []

    @property
    def address(self) -> str:
        """Where it is; "" when it is at no single address."""
        addresses = tuple(self.target.addresses.values())
        return addresses[0] if len(addresses) == 1 else ""


class RunPreparation(ArtifactModel):
    """Mechanical facts resolved before Phase 0 performs external work."""

    target: Text = ""
    scenario_type: Text = ""
    capabilities: Mapping = {}
    tier: Text = ""
    env_rules: Text = ""
    target_host: Text = ""
    #: Asset id -> its address on the resolved tier, as `TargetSpec.resolve_environment` answered.
    addresses: Mapping = {}
    #: Dependency -> its production, for each one whose target declares it.
    dependency_production: dict[str, DependencyProduction] = {}
    #: Hosts the operator named that no asset serves: part of the run, owed no asset's floor.
    extra_hosts: Texts = []
    aws_profile: Text = ""
    stands: Texts = []
    stand: Text = ""
    run_type: Text = ""
    run_type_basis: Text = ""
    floor: LaunchFloor = LaunchFloor()
    explore: LaunchExploration = LaunchExploration()
    auth: LaunchAuthentication = LaunchAuthentication()
    operator_gates: Rows[OperatorGate] = []
    stand_options: Rows[StandOption] = []


class HostResolution(ArtifactModel):
    """What a run resolved about the host it tests; every value blank when it resolved nothing.

    Its values are kept as recorded, so a corrupted one stays different from what the run resolves.
    """

    selected_stand: Any = {}
    trigger_resolution: Any = None
    source_commits: Any = {}

    @classmethod
    def recorded(cls, value: Any) -> HostResolution | None:
        """A launch document's resolution, or None for a value no producer writes."""
        return cls.model_validate(value) if isinstance(value, dict) else None

    @property
    def resolved(self) -> bool:
        return any(self.model_dump().values())

    def to_wire(self) -> dict:
        return self.model_dump(exclude_unset=True) if self.resolved else {}

    def agrees_with(self, other: HostResolution) -> bool:
        """Whether both say the same, "nothing resolved" being one answer however it was written down."""
        return self.to_wire() == other.to_wire()


class LaunchInvocation(ArtifactModel):
    """Invocation values that become immutable once a run is created."""

    scope: Text = ""
    scope_is_file: Flag = False
    limit: Count = 0
    hosts: NamedHosts = []
    env_rules: Text = ""
    note: Text = ""
    retest: Rows[LaunchedRetestSubject] = []


class WorkflowLaunch(ArtifactModel):
    """Tolerant wire model for ``work/launch.json``.

    Tolerant per field, not per document: every field coerces or falls back to its own default, so a
    value this engine cannot read costs that value and nothing else. One writer still builds the file
    by hand (`workflow/launch_document.initialise_run`), and the seal hashes whatever Phase 0 wrote — so a
    document written wrong seals and validates cleanly, and a reader that discarded the whole record
    over one field would lose the credential refs a run was told it lacks.
    """

    version: Count = 1
    run_id: Text = ""
    target: Text = ""
    scenario_type: Text = ""
    #: A member, or `""` — the field's own default — for a record naming no mode this engine knows, which
    #: costs that value and nothing else. `""` rather than `None`, so a record re-written from this model
    #: keeps the bytes it was read from.
    mode: Annotated[LaunchMode | Literal[""], BeforeValidator(_known_mode)] = ""
    prepared: RunPreparation = RunPreparation()
    connection: Text = ""
    invocation: LaunchInvocation = LaunchInvocation()
    #: Kept as stored: `HostResolution.recorded` reads it, and a value it refuses has to survive a rewrite.
    host_resolution: Any = {}
    note: Text = ""
    hosts: Texts = []
    #: Asset id -> address the scenario armed, for the work that resolves against one asset's host.
    addresses: Mapping = {}
    scoped_assets_path: Text = ""
    engagement_assets: Texts = []
    phase_0_prepared: Flag = False
    phase_0_prepared_at: Text = ""
    created_at: Text = ""
    scenario_inputs: Mapping = {}
    stand_options: Rows[StandOption] = []
    operator_objectives: Loose = []
    operator_validation_requirements: Loose = []
