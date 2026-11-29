"""Black-box scenario plugin."""

from __future__ import annotations

from dastlib import kernel as kernel_mod, run_folder, secret_scrub as secret_scrub_mod
from dastlib.domain.check_result_models import PRODVAL_PREFIX
from dastlib.domain.workflow_models import DerivedQueueName
from dastlib.scenarios import fixed_host as fixed_host_mod
from dastlib.scenarios.base import (
    AuditRequirements,
    GateRequest,
    GateTag,
    LaunchPreparation,
    LaunchRequirement,
    LaunchRequirements,
    ScenarioGate,
    ScenarioPhase,
    ScenarioStep,
    TargetResolution,
    gate_named,
)
from dastlib.scenarios.blackbox.spec_models import BlackboxTargetSpec

#: Agent contract registered for this scenario.
contract = ".claude/commands/scenario-blackbox.md"


scenario_type = "blackbox"


def describe_stands(spec, *, prepared, context):
    """A black-box AWS tier presents the same stand facts without acquiring source phases."""
    services = context.runtime_services()

    try:
        return services.describe_aws_stands(spec, prepared.get("stands") or ())
    except services.aws_session_unavailable as unavailable:
        gate_name = gate_named(gates(), "aws-sso-login", scenario_type).name
        if gate_name in services.answered_gates(context.runs_dir, context.run_id):
            return [
                {"stand": stand, "version": "unavailable", "deployed_at": "unavailable", "suggested": False}
                for stand in prepared.get("stands") or ()
            ]
        raise GateRequest(gate_name, detail=str(unavailable)) from unavailable


def spec_model():
    """The strict spec shape this scenario owns."""
    return BlackboxTargetSpec


def resolve_targets(spec, *, recon_dir, invocation_scope="", scope_is_a_file=False, limit=0):
    """Return an explicitly supplied host; fixed-tier resolution is completed by the caller."""
    del recon_dir, scope_is_a_file, limit
    return TargetResolution(hosts=(invocation_scope,) if invocation_scope else ())


def prepare_launch(spec, *, context, target_host="", invocation_scope="", scope_is_a_file=False, limit=0):
    """Return the fixed target host; black-box reconnaissance remains investigative agent work."""
    del spec, context, scope_is_a_file, limit
    host = invocation_scope or target_host
    return LaunchPreparation(hosts=(host,) if host else ())


def prepare_restored(spec, *, context, launch):
    """Black-box has no Phase 1 source mechanics."""
    del spec, context
    return launch


def phases():
    """This scenario's additions to the shared phases, each naming the phase it adds to and where it is stated."""
    return (
        ScenarioPhase(
            adds_to="0",
            name="target resolution from the tier's fixed host",
            where=f"{contract} § Phase 0 addition — target resolution",
        ),
        ScenarioPhase(
            adds_to="0",
            name="recon-fed attack surface",
            where=f"{contract} § Phase 0 addition — target resolution",
        ),
        ScenarioPhase(
            adds_to="6",
            name="depth without source",
            where=f"{contract} § Phase 6 note — depth without source",
        ),
        ScenarioPhase(
            adds_to="7b",
            name="prod cross-validation",
            where=f"{contract} § Phase 7b — prod cross-validation",
        ),
    )


def steps():
    """The investigative additions: recon first, then conditional production validation."""
    return (
        ScenarioStep(
            id="blackbox:recon-collect",
            phase="0",
            handler_id="collect-recon",
            completion="artifact:artifacts/recon-collection.json",
        ),
        ScenarioStep(
            id="blackbox:recon",
            phase="0",
            seed_agent_job="custom",
            agent_contract="recon",
            concurrency_key="target-recon",
            inputs=("artifacts/recon-collection.json",),
            objective="Judge the black-box Phase 0 passive collection in "
            "`artifacts/recon-collection.json`, add non-mechanical research and hypotheses, and "
            "return the typed recon result for host publication",
            completion="artifact:artifacts/recon.json",
        ),
        ScenarioStep(
            id="blackbox:prod-access-probe",
            phase="7b",
            handler_id="probe-prod-access",
            completion="artifact:artifacts/prod-access.json",
            applies_when="audit:prod_validation",
        ),
        ScenarioStep(
            id="blackbox:prod-validation",
            phase="7b",
            requests_queue=DerivedQueueName.PRODVAL,
            requires_gate=gate_named(gates(), "prod-cross-validation-access", scenario_type).name,
            requires_gate_when="prod_access_unproven",
            completion=f"verdicts:{PRODVAL_PREFIX}",
            applies_when="audit:prod_validation",
        ),
    )


def handlers():
    """Return fixed-host deterministic handlers for this scenario."""
    return fixed_host_mod.handlers(
        scenario_type=scenario_type,
        kernel=kernel_mod,
        run_folder=run_folder,
        secret_scrub=secret_scrub_mod,
    )


def authorization_spec_paths():
    """Return no scenario-specific launch-authority paths."""
    return ()


def gates():
    """Return conditional AWS-session and production-validation gates."""
    return (
        ScenarioGate(
            name="aws-sso-login",
            tag=GateTag.OPERATOR_INPUT,
            why="A tier that names an `aws_profile` needs a live AWS session to resolve, and whether one can be "
            "obtained without a person depends on how that profile gets its credentials — the gate contract "
            "branches on that. A tier with a fixed host and no profile never reaches this gate.",
            policy_key="aws_session",
            policy_field="on_unavailable",
            degrades_to="skip-aws",
        ),
        ScenarioGate(
            name="prod-cross-validation-access",
            tag=GateTag.OPERATOR_INPUT,
            why="Doctrine requires a production verdict for every confirmed finding when the spec declares a "
            "controlled-write prod tier distinct from the tested stand, and reaching prod needs credentials "
            "only a person can supply. Continuing records each missing verdict as not-tested with its reason.",
            policy_key="prod_validation",
            policy_field="on_unavailable",
            degrades_to="record-not-tested",
        ),
    )


def floor_rows(spec, *, assets=()):
    """Use the core-owned static floor and reject discovered asset rows."""
    return fixed_host_mod.floor_rows(scenario_type, spec, assets=assets)


def accepts_related_asset(spec, *, asset, discovered=(), workspace_dir=""):
    """Accept an asset only when it is within this run's armed host set."""
    return fixed_host_mod.accepts_related_asset(spec, asset=asset, discovered=discovered, workspace_dir=workspace_dir)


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


def finding_assets(spec, *, workspace_dir, findings):
    """Keep every finding in the target-wide regression set."""
    return fixed_host_mod.finding_assets(spec, workspace_dir=workspace_dir, findings=findings)


def command_assets(spec, *, workspace_dir, command_texts):
    """Associate target-wide commands with no narrower asset."""
    return fixed_host_mod.command_assets(spec, workspace_dir=workspace_dir, command_texts=command_texts)


def coverage(spec, *, workspace_dir, check_ids=()):
    """Return no coverage fraction for a non-enumerable surface."""
    return fixed_host_mod.coverage(spec, workspace_dir=workspace_dir, check_ids=check_ids)


def read_boundary(layout):
    """Hide target source physically: black-box conclusions may use only the deployed target."""
    return layout.source_read_boundary


def launch_requirements(payload=None):
    """Declare the stand and operator-selected worklist required by black-box scans."""
    return LaunchRequirements.of(
        LaunchRequirement.DECLARED_STANDS,
        LaunchRequirement.OPERATOR_SELECTS_WORKLIST,
    )


def subcommands():
    """Return no scenario-specific CLI commands."""
    return ()
