"""Typed durable values used while a workflow launch is prepared."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BeforeValidator

from dastlib.domain.domain_base import ArtifactModel, Count, Flag, Loose, Mapping, Rows, Text, Texts, comma_values
from dastlib.domain.retest_models import RetestSubject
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


class LaunchInvocation(ArtifactModel):
    """Invocation values that become immutable once a run is created."""

    scope: Text = ""
    scope_is_file: Flag = False
    limit: Count = 0
    hosts: NamedHosts = []
    env_rules: Text = ""
    note: Text = ""
    retest: Rows[RetestSubject] = []


class WorkflowLaunch(ArtifactModel):
    """Tolerant wire model for ``work/launch.json``.

    Tolerant per field, not per document: every field coerces or falls back to its own default, so a
    value this engine cannot read costs that value and nothing else. One writer still builds the file
    by hand (`workflow/application.initialise_run`), and the seal hashes whatever Phase 0 wrote — so a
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


def normalised_resolution(resolution):
    """A host resolution with "nothing resolved" reduced to its one spelling, `{}`.

    Applied to what a run computes AND to what its launch document already records, because the two are
    compared and the document may have been written by an engine that spelled nothing-resolved as a
    mapping of empty values. Comparing the spellings directly reads an unchanged resolution as drift.

    A value that is not a mapping is returned unchanged, so it stays unequal to nothing-resolved: no
    producer writes one, and reducing it here would spend the only signal that the field was corrupted.
    """
    if isinstance(resolution, dict) and not any(resolution.values()):
        return {}
    return resolution
