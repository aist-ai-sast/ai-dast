"""Black-box scenario plugin."""

from __future__ import annotations

from dastlib.domain.plan_models import RunPhase
from dastlib.scenarios import fixed_host as fixed_host_mod
from dastlib.scenarios.base import (
    AuditRequirements,
    LaunchRequirement,
    LaunchRequirements,
    ScenarioPhase,
    gate_named,
)
from dastlib.scenarios.blackbox.spec_models import BlackboxTargetSpec

#: Agent contract registered for this scenario.
contract = ".claude/commands/scenario-blackbox.md"


scenario_type = "blackbox"

resolve_targets = fixed_host_mod.resolve_targets
prepare_launch = fixed_host_mod.prepare_launch
declared_floor = fixed_host_mod.declared_floor
declared_menu = fixed_host_mod.declared_menu


def describe_stands(spec, *, prepared, context):
    """A black-box AWS tier presents the same stand facts without acquiring source phases."""
    return fixed_host_mod.describe_stands(
        spec, prepared=prepared, context=context, gate=gate_named(gates(), "aws-sso-login", scenario_type),
    )


def spec_model():
    """The strict spec shape this scenario owns."""
    return BlackboxTargetSpec


def prepare_restored(spec, *, context, launch):
    """Black-box has no Phase 1 source mechanics."""
    del spec, context
    return launch


def phases():
    """This scenario's additions to the shared phases, each naming the phase it adds to and where it is stated."""
    return (
        ScenarioPhase(
            adds_to=RunPhase.SPEC,
            name="target resolution from the tier's fixed host",
            where=f"{contract} § Phase 0 addition — target resolution",
        ),
        ScenarioPhase(
            adds_to=RunPhase.SPEC,
            name="recon-fed attack surface",
            where=f"{contract} § Phase 0 addition — target resolution",
        ),
        ScenarioPhase(
            adds_to=RunPhase.DEPTH,
            name="depth without source",
            where=f"{contract} § Phase 6 note — depth without source",
        ),
        ScenarioPhase(
            adds_to=RunPhase.PROD_VALIDATION,
            name="prod cross-validation",
            where=f"{contract} § Phase 7b — prod cross-validation",
        ),
    )


def steps():
    """The investigative additions: recon first, then conditional production validation."""
    return (
        *fixed_host_mod.recon_steps(scenario_type, label="black-box"),
        *fixed_host_mod.prod_validation_steps(
            scenario_type, gate=gate_named(gates(), "prod-cross-validation-access", scenario_type).name,
        ),
    )


def handlers():
    """Return fixed-host deterministic handlers for this scenario."""
    return fixed_host_mod.handlers(scenario_type)


def authorization_spec_paths():
    """Return the deployed-product paths that bind a run's authority, which `fixed_host` states once."""
    return fixed_host_mod.authorization_spec_paths()


def gates():
    """Return conditional AWS-session and production-validation gates."""
    return (
        fixed_host_mod.aws_sso_login_gate(
            why="A tier that names an `aws_profile` needs a live AWS session to resolve, and whether one can be "
            "obtained without a person depends on how that profile gets its credentials — the gate contract "
            "branches on that. A tier with a fixed host and no profile never reaches this gate.",
        ),
        fixed_host_mod.prod_cross_validation_gate(
            why="Doctrine requires a production verdict for every confirmed finding when the spec declares a "
            "controlled-write prod tier distinct from the tested stand, and reaching prod needs credentials "
            "only a person can supply. Continuing records each missing verdict as not-tested with its reason.",
        ),
    )


def floor_rows(spec, *, assets=()):
    """Use the core-owned static floor and reject discovered asset rows."""
    return fixed_host_mod.floor_rows(scenario_type, spec, assets=assets)


accepts_related_asset = fixed_host_mod.accepts_related_asset


def audit_requirements():
    """Require evidence-backed verdicts and production validation when reachable."""
    return AuditRequirements(
        prod_validation=True,
        evidence_backed_verdicts=True,
        notes=(
            "Version identification is a fingerprint of the running service, so a CVE claim cites what the "
            "target answered rather than a revision the run pinned.",
            "A single-tier target has no separate prod stand, so the tested stand's verdict is final and no "
            "production verdict is owed.",
        ),
    )


finding_assets = fixed_host_mod.finding_assets
prior_finding_assets = fixed_host_mod.prior_finding_assets


def command_assets(spec, *, workspace_dir, command_texts):
    """The assets, by id, each command names."""
    return fixed_host_mod.command_assets(spec, workspace_dir=workspace_dir, command_texts=command_texts)


def coverage(spec, *, workspace_dir, check_ids=(), plan=None):
    """Coverage of the assets this run's plan addressed."""
    return fixed_host_mod.coverage(spec, workspace_dir=workspace_dir, check_ids=check_ids, plan=plan)


def read_boundary(layout):
    """Hide target source physically: black-box conclusions may use only the deployed target."""
    return layout.source_read_boundary


def launch_requirements(payload=None):
    """Declare the stands a black-box run is armed on; what it tests is the spec's assets and floor."""
    return LaunchRequirements.of(LaunchRequirement.DECLARED_STANDS)


def subcommands():
    """Return no scenario-specific CLI commands."""
    return ()
