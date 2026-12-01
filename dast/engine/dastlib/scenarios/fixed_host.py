"""Shared mechanics for scenarios whose armed host set is their engagement boundary."""

from __future__ import annotations

from dastlib.domain.plan_models import RunPhase
from dastlib.domain.stand_models import StandOption
from dastlib.domain.workflow_models import AgentContractName, DerivedQueueName, JobPurpose, OutputKind
from dastlib.scenarios.base import (
    AuditRequirement,
    GateCondition,
    GateRequest,
    GateTag,
    LaunchPreparation,
    ScenarioGate,
    ScenarioStep,
    ScenarioTakesNoAssets,
    TargetResolution,
    host_is_within,
)


def aws_sso_login_gate(*, why):
    """The gate a fixed-host scenario raises when its tier's AWS session is unavailable."""
    return ScenarioGate(
        name="aws-sso-login",
        tag=GateTag.OPERATOR_INPUT,
        why=why,
        policy_key="aws_session",
        policy_field="on_unavailable",
        degrades_to="skip-aws",
    )


def prod_cross_validation_gate(*, why):
    """The gate a fixed-host scenario raises while production access for Phase 7b is unproven."""
    return ScenarioGate(
        name="prod-cross-validation-access",
        tag=GateTag.OPERATOR_INPUT,
        why=why,
        policy_key="prod_validation",
        policy_field="on_unavailable",
        degrades_to="record-not-tested",
    )


def describe_stands(spec, *, prepared, context, gate):
    """Every declared stand's deployed facts, read from AWS. Without an AWS session the run asks `gate`
    (the scenario's qualified `aws-sso-login` gate); once that gate is answered, the stands are offered
    as declared, without their AWS facts."""
    services = context.runtime_services()
    try:
        return services.describe_aws_stands(spec, prepared.get("stands") or ())
    except services.aws_session_unavailable as unavailable:
        if gate.name in services.answered_gates(context.runs_dir, context.run_id):
            return [StandOption.of(stand) for stand in prepared.get("stands") or ()]
        raise GateRequest(gate.name, detail=str(unavailable)) from unavailable


def resolve_targets(spec, *, recon_dir, invocation_scope="", scope_is_a_file=False, limit=0):
    """Return an explicitly supplied host; stand resolution is completed by the caller."""
    del spec, recon_dir, scope_is_a_file, limit
    return TargetResolution(hosts=(invocation_scope,) if invocation_scope else ())


def prepare_launch(spec, *, context, target_host="", invocation_scope="", scope_is_a_file=False, limit=0):
    """Return the fixed target host; recon and source work belong to later steps."""
    del spec, context, scope_is_a_file, limit
    host = invocation_scope or target_host
    return LaunchPreparation(hosts=(host,) if host else ())


def recon_steps(scenario_type, *, label):
    """Phase 0 recon of a fixed-host scenario: the mechanical collection, then the agent's judgement of it."""
    return (
        ScenarioStep(
            id=f"{scenario_type}:recon-collect",
            phase=RunPhase.SPEC,
            handler_id="collect-recon",
            completion=OutputKind.ARTIFACT.of("artifacts/recon-collection.json"),
        ),
        ScenarioStep(
            id=f"{scenario_type}:recon",
            phase=RunPhase.SPEC,
            seed_agent_job=JobPurpose.CUSTOM,
            agent_contract=AgentContractName.RECON,
            concurrency_key="target-recon",
            inputs=("artifacts/recon-collection.json",),
            objective=f"Judge the {label} Phase 0 passive collection in "
            "`artifacts/recon-collection.json`, add non-mechanical research and hypotheses, and "
            "return the typed recon result for host publication",
            completion=OutputKind.ARTIFACT.of("artifacts/recon.json"),
        ),
    )


def prod_validation_steps(scenario_type, *, gate):
    """Phase 7b of a fixed-host scenario: prove production access, then validate each confirmed finding.

    `gate` is the scenario's own production-access gate, raised only while that access is unproven.
    """
    return (
        ScenarioStep(
            id=f"{scenario_type}:prod-access-probe",
            phase=RunPhase.PROD_VALIDATION,
            handler_id="probe-prod-access",
            completion=OutputKind.ARTIFACT.of("artifacts/prod-access.json"),
            applies_when=AuditRequirement.PROD_VALIDATION,
        ),
        ScenarioStep(
            id=f"{scenario_type}:prod-validation",
            phase=RunPhase.PROD_VALIDATION,
            requests_queue=DerivedQueueName.PRODVAL,
            requires_gate=gate,
            requires_gate_when=GateCondition.PROD_ACCESS_UNPROVEN,
            applies_when=AuditRequirement.PROD_VALIDATION,
        ),
    )


def handlers(scenario_type):
    """Build the deterministic recon and production-access handlers."""

    def collect_recon(spec, *, context, run_id):
        return context.runtime_services().collect_recon(
            scenario_type, spec, context, run_id,
        )

    def probe_prod_access(spec, *, context, run_id):
        return context.runtime_services().probe_prod_access(
            spec, context=context, run_id=run_id,
        )

    return {
        "collect-recon": collect_recon,
        "probe-prod-access": probe_prod_access,
    }


def floor_rows(scenario_type, spec, *, assets=()):
    """Reject discovered assets because the shared static floor owns all rows."""
    del spec
    if assets:
        raise ScenarioTakesNoAssets(
            f"the {scenario_type} scenario builds its floor from the spec's required_checks and "
            "materialises no rows from a discovered asset list"
        )
    return ()


def accepts_related_asset(spec, *, asset, discovered=(), workspace_dir=""):
    """Accept only the armed hosts and their descendants."""
    del spec, workspace_dir
    return host_is_within(asset, discovered)


def finding_assets(spec, *, workspace_dir, findings):
    """Keep every finding in the target-wide regression set."""
    del spec, workspace_dir
    return tuple("" for _ in findings)


def command_assets(spec, *, workspace_dir, command_texts):
    """Return an empty asset set for each target-wide command."""
    del spec, workspace_dir
    return tuple(() for _ in command_texts)


def coverage(spec, *, workspace_dir, check_ids=()):
    """Return no coverage fraction because the scenario has no enumerable surface."""
    del spec, workspace_dir, check_ids
    return None
