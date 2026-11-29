"""Scenario extension contracts and shared value objects."""

from __future__ import annotations

import argparse
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Protocol, runtime_checkable

from pydantic import BaseModel

from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import PHASES, SurfaceCoverage

#: The key an admitted context carries a launch's scenario inputs under. Named here because the
#: workflow writes it and a scenario reads it, and a key each spells for itself reads as "no inputs
#: were supplied" on the reading side the moment the two disagree.
SCENARIO_INPUTS_KEY = "_scenario_inputs"


class GateTag(StrEnum):
    """The authority that may settle a gate."""

    OPERATOR_INPUT = "operator-input"
    ENGINE_ENFORCED = "engine-enforced"


@dataclass(frozen=True)
class ScenarioGate:
    """A scenario gate and the registered policy value that may settle it."""

    name: str
    tag: GateTag
    why: str
    policy_key: str = ""
    policy_field: str = ""
    degrades_to: str = ""
    # Value gates record an answer; other operator gates record a degradation.
    takes_value: bool = False
    # Blank means the concrete scenario step requests the gate when needed.
    before_phase: str = ""

    def __post_init__(self):
        object.__setattr__(self, "tag", GateTag(self.tag))
        if self.tag is not GateTag.OPERATOR_INPUT:
            if self.degrades_to:
                raise ValueError(f"gate {self.name!r} is {self.tag} and cannot degrade: only a person can decline")
            if self.policy_key or self.policy_field:
                raise ValueError(f"gate {self.name!r} is {self.tag}, so no operator answer is pre-authorised for it")
        elif not (self.policy_key and self.policy_field):
            raise ValueError(
                f"operator-input gate {self.name!r} names no autonomous_policy setting, so an unattended run of "
                "this scenario could neither ask it nor settle it"
            )
        if self.before_phase and self.before_phase not in PHASES:
            raise ValueError(f"gate {self.name!r} binds before phase {self.before_phase!r}, not one of {PHASES}")

    def qualified(self, scenario_type):
        """This gate under the id a run records and an operator answers, which carries its scenario.

        The one place that id is composed, so a caller holds the gate rather than spelling its name:
        a gate renamed in `gates()` then renames everywhere, instead of leaving a call site asking
        for an id its own scenario no longer declares. Composing twice is composing once.
        """
        if self.name.startswith(f"{scenario_type}:"):
            return self
        return replace(self, name=f"{scenario_type}:{self.name}")

    @property
    def policy_path(self) -> str:
        """The dotted `key.field` an unattended run reads, or blank for a gate the engine settles itself."""
        return f"{self.policy_key}.{self.policy_field}" if self.policy_key else ""


def gate_named(gates, name, scenario_type):
    """One of a scenario's declared gates, under the id a run records it by.

    A scenario asks for a gate instead of spelling its id, so a gate renamed in `gates()` fails at
    the request rather than leaving the run asking for an id its scenario no longer declares.
    """
    for row in gates:
        if row.name == name:
            return row.qualified(scenario_type)
    raise KeyError(f"{scenario_type} declares no gate {name!r}")


@dataclass(frozen=True)
class ScenarioPhase:
    """A scenario addition to a shared phase and its contract section."""

    adds_to: str
    name: str
    where: str

    def __post_init__(self):
        if self.adds_to not in PHASES:
            raise ValueError(f"phase addition {self.name!r} names phase {self.adds_to!r}, not one of {PHASES}")


@dataclass(frozen=True)
class TargetResolution:
    """Typed target facts resolved by a scenario before launch preparation."""

    hosts: tuple[str, ...] = ()
    hosts_file: str = ""
    scoped_assets_path: str = ""
    limit: int | None = None


class LaunchRequirement(StrEnum):
    """One prerequisite declared by a scenario."""

    #: A launch request must name its triggering repository.
    REPOSITORY_TRIGGER = "repository-trigger"
    #: The target must declare scan stands.
    DECLARED_STANDS = "declared-stands"
    #: A person selects the worklist, making the scenario attended-only.
    OPERATOR_SELECTS_WORKLIST = "operator-selects-worklist"


@dataclass(frozen=True)
class LaunchRequirements:
    """The complete prerequisite set declared by a scenario."""

    required: frozenset[LaunchRequirement] = field(default_factory=frozenset)

    def __post_init__(self):
        # Dataclass annotations do not enforce the closed vocabulary at runtime.
        object.__setattr__(self, "required", frozenset(LaunchRequirement(item) for item in self.required))

    @classmethod
    def of(cls, *required: LaunchRequirement) -> LaunchRequirements:
        """Build an explicit requirement set; no arguments means no prerequisites."""
        return cls(frozenset(required))

    def requires_repository(self) -> bool:
        """Whether a request must name the repository whose change caused this run."""
        return LaunchRequirement.REPOSITORY_TRIGGER in self.required

    def requires_declared_stands(self) -> bool:
        """Whether the target must declare the stands a run may be scanned on."""
        return LaunchRequirement.DECLARED_STANDS in self.required

    def operator_selects_worklist(self) -> bool:
        """Whether a person decides what this run tests, which is what makes a scenario attended-only."""
        return LaunchRequirement.OPERATOR_SELECTS_WORKLIST in self.required


class ScenarioTakesNoAssets(ValueError):
    """The scenario cannot build floor rows from discovered assets."""


class ScenarioLaunchRefused(ValueError):
    """A scenario-owned launch resolver could not produce admissible immutable facts."""


class GateRequest(Exception):
    """Work that cannot proceed until a named scenario gate is answered."""

    def __init__(self, gate_name, *, detail=""):
        super().__init__(f"{gate_name}: {detail}" if detail else gate_name)
        self.gate_name = gate_name
        self.detail = detail


# Keep the long-standing public exception path used by callers and serialized diagnostics.
GateRequest.__module__ = "dastlib.workflow.gates"


@dataclass(frozen=True)
class FloorRow:
    """A scenario-owned floor row before the core assigns run status."""

    id: str
    skill: str
    scope: str = ""
    origin: str = ""
    target: str = ""
    work_unit: str = ""


@dataclass(frozen=True)
class RecordedFinding:
    """Recorded target and check id used to place a prior finding on a scenario asset."""

    recorded_target: str = ""
    check_id: str = ""


@dataclass(frozen=True)
class AuditRequirements:
    """Audit requirements declared by a scenario."""

    prod_validation: bool
    evidence_backed_verdicts: bool = True
    #: Require each verdict to name its concrete asset.
    assets_named: bool = False
    #: Require tracker linkage for attended runs when a tracker is configured.
    tracker_record: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ScenarioRuntimeServices:
    """Host operations supplied by a composition root to scenario plugins."""

    describe_aws_stands: Callable
    aws_session_unavailable: type[Exception]
    answered_gates: Callable
    resolve_dynamic_stand: Callable
    repair_mirror_head: Callable
    default_branch: Callable
    assert_synced: Callable
    resolve_source_pin: Callable
    source_pin_error: type[Exception]
    collect_recon: Callable
    probe_prod_access: Callable
    hosts_claimed_by_autonomous_targets: Callable


@dataclass(frozen=True)
class ScenarioCommandContext:
    """Dependencies supplied to a scenario command by the core."""

    operator_workspace_dir: str
    org: Mapping
    load_spec: Callable
    open_db: Callable
    project_root: str = ""
    database_path: str = ""
    #: Root used for cross-target ownership checks; consumers that need it reject an empty value.
    target_specs_dir: str = ""
    repos: Mapping = field(default_factory=dict)
    runs_dir: str = ""
    run_id: str = ""
    integration_context: Mapping = field(default_factory=dict)
    event: Callable | None = None
    services: ScenarioRuntimeServices | None = None

    def runtime_services(self) -> ScenarioRuntimeServices:
        if self.services is None:
            raise RuntimeError("scenario runtime services were not supplied by the composition root")
        return self.services


@dataclass(frozen=True)
class LaunchPreparation:
    """Mechanical scenario facts prepared before ``snapshot`` arms a run."""

    hosts: tuple[str, ...] = ()
    scoped_assets_path: str = ""
    # The immutable authority pool may be wider than `hosts`: network selects a small seed/floor from
    # everything this run discovered, but an evidence-backed lead may still follow another owned endpoint
    # in that frozen pool.  Empty means the scenario's resolved hosts are the boundary.
    engagement_assets: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioSubcommand:
    """One CLI subcommand declared by a scenario."""

    name: str
    #: Process exit status, following ``cli.registry.Subcommand.run``.
    run: Callable[[argparse.Namespace, ScenarioCommandContext], object]
    configure: Callable[[argparse.ArgumentParser], None] | None = None
    #: Text shown beside the command in ``dast --help``.
    help: str = ""
    #: Integrator-facing milestone phrase, or blank for no milestone.
    milestone: str = ""


#: One label of a hostname, after IDNA: letters, digits and hyphens, and never empty.
_HOST_LABEL = re.compile(r"[a-z0-9-]+")


def normalised_host(value):
    """Return a validated lower-case host, or ``""`` for non-host input."""
    host = str(host_scope_mod.normalize_host(value) or "").strip().lower()
    if not host or any(character.isspace() for character in host):
        return ""
    if host_scope_mod.is_ip_or_cidr(host):
        return host
    # It keeps the host but not a hostname's shape rules: a comma or an underscore survives, and a lax
    # character set is what lets a foreign name END in an armed one (`evil.example,.qa.internal`).
    return host if all(_HOST_LABEL.fullmatch(label) for label in host.split(".")) else ""


def host_is_within(asset, hosts):
    """Return whether a parsed host equals or is below an armed host, plus the reason."""
    candidate = normalised_host(asset)
    if not candidate:
        return False, "not a host this check can read, so it is not inside any engagement"
    armed = {normalised_host(host) for host in hosts}
    armed.discard("")
    if candidate in armed:
        return True, "an armed host of this run"
    if any(candidate.endswith(f".{host}") for host in armed):
        return True, "below an armed host of this run"
    return False, "not an armed host of this run, so it belongs to another engagement"


def asset_is_within(asset, permitted):
    """Check a scoped host/path entry against the permitted host or exact-entry set."""
    text = str(asset)
    head = text.split()[0] if text.split() else ""
    accepted, because = host_is_within(head, permitted)
    if accepted or text in permitted:
        return True, because if accepted else "named verbatim in this run's permitted set"
    return False, because


@dataclass(frozen=True)
class ScenarioStep:
    """Executable scenario work with one executor, a completion fact, and optional gate/applicability."""

    id: str
    phase: str
    completion: str
    objective: str = ""
    #: Durable research inputs produced by mechanical prerequisites.
    inputs: tuple[str, ...] = ()
    handler_id: str = ""
    seed_agent_job: str = ""
    #: Required for an investigative step; selects a closed execution contract without interpreting purpose.
    agent_contract: str = ""
    requests_queue: str = ""
    #: Opaque scenario-owned mutual-exclusion key for target state this agent step can mutate or observe.
    concurrency_key: str = ""
    requires_gate: str = ""
    #: Fact enabling ``requires_gate``; blank requests the gate unconditionally.
    requires_gate_when: str = ""
    applies_when: str = "always"
    #: Core mechanical stages this scenario step consumes.
    requires_stages: tuple[str, ...] = ()

    def __post_init__(self):
        if self.phase not in PHASES:
            raise ValueError(f"scenario step {self.id!r} names phase {self.phase!r}, not one of {PHASES}")
        executors = tuple(filter(None, (self.handler_id, self.seed_agent_job, self.requests_queue)))
        if len(executors) != 1:
            raise ValueError(
                f"scenario step {self.id!r} declares exactly one of handler_id, seed_agent_job and requests_queue"
            )
        if self.requires_gate_when and not self.requires_gate:
            raise ValueError(f"scenario step {self.id!r} names a gate condition but no gate for it to decide")
        if self.seed_agent_job and not self.agent_contract:
            raise ValueError(f"scenario agent step {self.id!r} needs an explicit agent_contract")
        if not self.seed_agent_job and self.agent_contract:
            raise ValueError(f"scenario non-agent step {self.id!r} cannot declare agent_contract")


@runtime_checkable
class Scenario(Protocol):
    """Runtime-checkable scenario surface; presence checks do not validate signatures."""

    scenario_type: str
    contract: str

    def spec_model(self) -> type[BaseModel]: ...

    def resolve_targets(
        self, spec, *, recon_dir, invocation_scope="", scope_is_a_file=False, limit=0
    ) -> TargetResolution: ...

    def prepare_launch(
        self,
        spec,
        *,
        context: ScenarioCommandContext,
        target_host="",
        invocation_scope="",
        scope_is_a_file=False,
        limit=0,
    ) -> LaunchPreparation: ...

    def prepare_restored(
        self, spec, *, context: ScenarioCommandContext, launch: LaunchPreparation
    ) -> LaunchPreparation: ...

    def phases(self) -> tuple[ScenarioPhase, ...]: ...

    #: Workflow-executable additions not already represented by launch preparation hooks.
    def steps(self) -> tuple[ScenarioStep, ...]: ...

    #: Trusted mechanical callables keyed by ``ScenarioStep.handler_id``.
    def handlers(self) -> Mapping[str, Callable]: ...

    def gates(self) -> tuple[ScenarioGate, ...]: ...

    #: Scenario-owned spec paths included in launch-authority comparison.
    def authorization_spec_paths(self) -> tuple[str, ...]: ...

    def floor_rows(self, spec, *, assets=()) -> tuple[FloorRow, ...]: ...

    def audit_requirements(self) -> AuditRequirements: ...

    #: Decide whether a discovered asset is inside this scenario's armed engagement.
    def accepts_related_asset(self, spec, *, asset, discovered=(), workspace_dir="") -> tuple[bool, str]: ...

    #: Coverage of this run's verdicts over the scenario surface, or ``None`` when not enumerable.
    def coverage(self, spec, *, workspace_dir, check_ids=()) -> SurfaceCoverage | None: ...

    #: Place prior findings on scenario assets; blank entries remain eligible for re-test.
    def finding_assets(self, spec, *, workspace_dir, findings) -> tuple[str, ...]: ...

    #: Place command text on scenario assets, preserving input order.
    def command_assets(self, spec, *, workspace_dir, command_texts) -> tuple[tuple[str, ...], ...]: ...

    #: Absolute paths hidden from this scenario's sessions by the launcher.
    def read_boundary(self, layout) -> tuple[str, ...]: ...

    def launch_requirements(self, payload=None) -> LaunchRequirements: ...

    def subcommands(self) -> tuple[ScenarioSubcommand, ...]: ...
