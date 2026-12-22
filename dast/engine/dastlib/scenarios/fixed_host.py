"""Shared mechanics for scenarios whose armed host set is their engagement boundary."""

from __future__ import annotations

import re

from dastlib import kernel as kernel_mod
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.plan_models import SETTLED_PLAN_ROW_STATUSES, CoverageUnit, RunPhase, SurfaceCoverage
from dastlib.domain.stand_models import StandOption
from dastlib.domain.workflow_models import AgentContractName, DerivedQueueName, JobPurpose, OutputKind
from dastlib.scenarios.base import (
    AuditRequirement,
    GateCondition,
    GateRequest,
    GateTag,
    LaunchPreparation,
    PlannedCheck,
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


def prepare_launch(spec, *, context, prepared, invocation):
    """Arm the prepared assets and hosts, confined by `host_scope.narrowed` when the invocation names hosts.

    `prepared.addresses` and `prepared.extra_hosts` are what preparation resolved, already confined by the
    operator's hosts. An integration's scope parameter (`invocation.scope`) confines them by the same rule.
    Recon and source work belong to later steps.
    """
    del context
    addresses = dict(prepared.addresses)
    named = host_scope_mod.named_hosts(invocation.scope)
    spec.refuse_excluded_names(named, addresses)
    resolved, unserved = host_scope_mod.narrowed(addresses, named)
    hosts = (*resolved.values(), *(unserved if named else prepared.extra_hosts))
    return LaunchPreparation(hosts=tuple(hosts), addresses=resolved)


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


def authorization_spec_paths():
    """The deployed-product facts beyond the shared ones that bind a run's authority.

    Each asset's floor, as the target-level floor is; the asset id, which its addresses under
    `environments` are keyed by; and the exclusions, whose removal mid-run would widen where a run may go.
    """
    return ("assets[].id", "assets[].required_checks", "exclude")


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
    """Reject discovered assets: the spec's declared floor (`declared_floor`) owns every row."""
    del spec
    if assets:
        raise ScenarioTakesNoAssets(
            f"the {scenario_type} scenario builds its floor from the spec's declared checks and "
            "materialises no rows from a discovered asset list"
        )
    return ()


def declared_floor(spec, *, environment):
    """The floor a run of `environment` owes: the target-level rows, whose checks read an artifact rather
    than a host, then each resolved asset's rows on that asset's address."""
    return _planned(environment, spec.required_check_rows_at_target(), spec, lambda asset: asset.required_checks)


def declared_menu(spec, *, environment):
    """The exploration menu a run of `environment` draws from, in the same order as `declared_floor`."""
    return _planned(environment, spec.explore_rows_at_target(), spec, lambda asset: asset.explore)


def _planned(environment, target_rows, spec, rows_of):
    planned = [PlannedCheck(row=row) for row in target_rows]
    for asset in spec.asset_rows():
        address = environment.address(asset.id)
        if address:
            planned.extend(PlannedCheck(row=row, asset=asset.id, address=address) for row in rows_of(asset))
    return tuple(planned)


def accepts_related_asset(spec, *, asset, discovered=()):
    """Accept the armed hosts and their descendants; the engagement's exclusions are judged before this."""
    del spec
    return host_is_within(asset, discovered)


def finding_assets(spec, *, workspace_dir, findings):
    """Name no asset for any verdict, so each is backed by its own recording agent's probes.

    `run_insights.verdict_assets` credits a verdict naming an asset with any probe of that asset, by any
    agent. A fixed-host run's agents all probe the same few hosts, so that would let one agent's traffic
    back another's unprobed verdict. Where a prior finding is re-tested is answered by the spec's
    `asset_of`, not here.
    """
    del spec, workspace_dir
    return tuple("" for _ in findings)


def prior_finding_assets(spec, *, workspace_dir, findings):
    """The asset each prior finding is on (`TargetSpec.asset_of`), so it is re-tested at that asset's address on
    the tier a run tests, and settled out of scope where that tier gives it none. An asset id given as a
    finding's target names that asset."""
    del workspace_dir
    ids = {asset.id for asset in spec.asset_rows()}
    return tuple(
        finding.recorded_target if finding.recorded_target in ids else spec.asset_of(finding.recorded_target)
        for finding in findings
    )


#: A URL in a command: its authority and path, up to where shell syntax resumes.
_URL_IN_COMMAND = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"`<>|;&()]+")


def command_assets(spec, *, workspace_dir, command_texts):
    """The assets, by id, each command reaches: the owner of every URL and declared host it names, by the
    one ownership rule (`TargetSpec.asset_of`), so a command lands on the asset its findings would."""
    del workspace_dir
    matcher = host_scope_mod.asset_matcher(
        {host for _asset, address in spec.declared_addresses() if (host := host_scope_mod.normalize_host(address))})

    def named(text):
        text = str(text or "")
        return [*_URL_IN_COMMAND.findall(text), *host_scope_mod.matched_assets(_URL_IN_COMMAND.sub(" ", text), matcher)]

    return tuple(
        tuple(kernel_mod.dedup_keep_order(owner for token in named(text) if (owner := spec.asset_of(token))))
        for text in command_texts
    )


def coverage(spec, *, workspace_dir, check_ids=(), plan=None):
    """The run's assets as its plan addressed them: those it planned, and those its verdicts analysed.

    `None` for a run whose rows name no host — an artifact-only target has no enumerable surface.
    """
    del spec, workspace_dir
    # A row whose target is a host or URL; a lead scoped by a free-form description names no asset.
    rows = [] if plan is None else [
        row for row in (*plan.floor, *plan.explore) if host_scope_mod.normalize_host(row.target)
    ]
    declared = {row.target for row in rows}
    if not declared:
        return None
    planned = {row.target for row in rows if row.status not in SETTLED_PLAN_ROW_STATUSES}
    analysed = {row.target for row in rows if row.id in set(check_ids)}
    return SurfaceCoverage(
        unit=CoverageUnit.ASSET,
        discovered=len(declared),
        reachable=len(declared),
        analysed=len(analysed),
        planned=len(planned),
        analysed_names=sorted(analysed),
        beyond_plan_names=sorted(analysed - planned),
    )
