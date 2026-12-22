"""Network scenario plugin."""

from __future__ import annotations

import argparse
import os

from dastlib import kernel as kernel_mod
from dastlib.domain import host_scope as host_scope_mod, plan_models as plan_models_mod
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.workflow_models import WorkflowOperation
from dastlib.scenarios import base
from dastlib.scenarios.base import (
    AuditRequirements,
    FloorRow,
    GateTag,
    LaunchPreparation,
    LaunchRequirements,
    PlannedCheck,
    ScenarioGate,
    ScenarioPhase,
    TargetResolution,
)
from dastlib.scenarios.network import assets as assets_mod, commands as commands_mod
from dastlib.scenarios.network.spec_models import NetworkTargetSpec

#: Agent contract registered for this scenario.
contract = ".claude/commands/perimeter-pentest.md"


scenario_type = "network"

def spec_model():
    """The strict spec shape this scenario owns."""
    return NetworkTargetSpec


def resolve_targets(spec, *, recon_dir, invocation_scope="", scope_is_a_file=False, limit=0):
    """Normalize an explicit host list/file or derive paths for discovered-scope selection."""
    if invocation_scope:
        # A ready file passes through; ``prepare_launch`` materializes an inline host list.
        names_file = invocation_scope if scope_is_a_file else f"{recon_dir}/invocation-scope.txt"
        return TargetResolution(
            hosts=() if scope_is_a_file else host_scope_mod.named_hosts(invocation_scope),
            hosts_file=names_file,
            scoped_assets_path=f"{recon_dir}/assets-scoped.json",
            limit=limit or None,
        )
    return TargetResolution(
        scoped_assets_path=f"{recon_dir}/assets-scoped.json",
        limit=limit or None,
    )


def prepare_launch(spec, *, context, prepared, invocation):
    """Discover, externally measure, select, and freeze the perimeter scope in that order."""
    del prepared
    invocation_scope, scope_is_a_file, limit = invocation.scope, invocation.scope_is_file, invocation.limit
    recon_dir = assets_mod.recon_dir(context.operator_workspace_dir)
    resolution = resolve_targets(
        spec, recon_dir=recon_dir, invocation_scope=invocation_scope,
        scope_is_a_file=scope_is_a_file, limit=limit,
    )
    names_files = []
    if invocation_scope:
        if scope_is_a_file:
            names_files = [invocation_scope]
        else:
            os.makedirs(recon_dir, exist_ok=True)
            kernel_mod.atomic_write(
                resolution.hosts_file,
                "\n".join(resolution.hosts) + ("\n" if resolution.hosts else ""),
            )
            names_files = [resolution.hosts_file]
        # A host named for this run is armed, and an armed host outranks the target's exclusions: naming an
        # excluded one is refused, as every scenario refuses it, before anything is measured.
        spec.refuse_excluded_names(resolution.hosts or _read_names(names_files[0]), {})
    else:
        context.emit(WorkflowOperation.STAGE_STARTED, "Phase 0 · perimeter asset discovery started")
        commands_mod.cmd_perimeter_discover(argparse.Namespace(), context)
        pool = kernel_mod.jload(assets_mod.pool_file(context.operator_workspace_dir), {}) or {}
        context.emit(
            WorkflowOperation.STAGE_COMPLETED,
            f"Phase 0 · perimeter asset discovery completed: {len(pool.get('all') or [])} assets",
        )

    context.emit(WorkflowOperation.STAGE_STARTED, "Phase 0 · external exposure measurement started")
    commands_mod.cmd_perimeter_external_view(
        argparse.Namespace(names_file=names_files, workers=25, out=""), context)
    view = kernel_mod.jload(assets_mod.external_view_file(context.operator_workspace_dir), {}) or {}
    context.emit(
        WorkflowOperation.STAGE_COMPLETED,
        f"Phase 0 · external exposure measurement completed: {len(view.get('endpoints') or [])} endpoints",
    )
    if invocation_scope:
        scoped = assets_mod.merge_assets(resolution.hosts if resolution.hosts else _read_names(names_files[0]))
        kernel_mod.jdump(resolution.scoped_assets_path, scoped)
        engagement_assets = _hosts_of(scoped)
    else:
        context.emit(WorkflowOperation.STAGE_STARTED, "Phase 0 · coverage-aware asset selection started")
        commands_mod.cmd_perimeter_select(
            argparse.Namespace(target=spec.name, limit=limit or None, external_view="", out=""), context)
        scoped = kernel_mod.jload(resolution.scoped_assets_path, {}) or {}
        context.emit(
            WorkflowOperation.STAGE_COMPLETED,
            f"Phase 0 · run asset slice selected: {len(scoped.get('all') or [])} assets",
        )
        # The discovered pool is the engagement, less what the target excludes: the selection already left
        # those hosts out of the slice, and a related asset that is one of them is never accepted.
        engagement_assets = tuple(
            host for host in _hosts_of(kernel_mod.jload(assets_mod.pool_file(context.operator_workspace_dir), {}) or {})
            if not host_scope_mod.excluded(host, spec.exclude)
        )
    return LaunchPreparation(
        hosts=_hosts_of(scoped),
        scoped_assets_path=resolution.scoped_assets_path,
        engagement_assets=engagement_assets,
    )


def _hosts_of(inventory):
    return tuple(str(host) for host in inventory.get("all") or [] if str(host).strip())


def prepare_restored(spec, *, context, launch):
    """The perimeter has no Phase 1 source mechanics."""
    del spec, context
    return launch


def _read_names(path):
    with open(path, encoding="utf-8") as names_file:
        return tuple(line.strip() for line in names_file if line.strip())



def phases():
    """Return scenario additions with their authoritative contract sections."""
    return (
        ScenarioPhase(
            adds_to=RunPhase.SPEC,
            name="asset-list resolution",
            where=f"{contract} § Phase 0 addition — asset-list resolution",
        ),
        ScenarioPhase(
            adds_to=RunPhase.SPEC,
            name="external vantage",
            where=f"{contract} § Phase 0 addition — external vantage",
        ),
        ScenarioPhase(
            adds_to=RunPhase.SPEC,
            name="scope selection",
            where=f"{contract} § Phase 0 addition — scope selection",
        ),
        ScenarioPhase(
            adds_to=RunPhase.PLAN,
            name="recon fingerprint and floor materialisation",
            where=f"{contract} § Phase 4 addition — recon fingerprint + floor materialization",
        ),
        ScenarioPhase(
            adds_to=RunPhase.DEPTH,
            name="external-vantage rules every runner inherits",
            where=f"{contract} § Phase 6 addition — external-vantage rules every runner inherits",
        ),
        ScenarioPhase(
            adds_to=RunPhase.DEPTH,
            name="depth per-asset",
            where=f"{contract} § Phase 6 addition — depth per-asset",
        ),
        ScenarioPhase(
            adds_to=RunPhase.AUDIT,
            name="what this scenario's coverage counts",
            where=f"{contract} § Phase 8 addition — what this scenario's coverage counts",
        ),
    )



def steps():
    """Return no post-launch workflow steps; Phase 0 preparation and plan rows own the work."""
    return ()


def handlers():
    """Discovery/measurement/selection are the one Phase 0 preparation operation."""
    return {}

def authorization_spec_paths():
    """Protect the dynamic floor vocabulary and selection limits as launch authority."""
    return ("network_checks", "network_scope")


def gates():
    """This scenario's hard gates, each tagged so the launch mode can decide what to do without an operator."""
    return (
        ScenarioGate(
            name="route53-asset-source-login",
            tag=GateTag.OPERATOR_INPUT,
            why="Enumerating the organisation's own hosted zones needs a live AWS session, and whether one can be "
            "obtained without a person depends on how the profile gets its credentials — the gate contract "
            "branches on that. The gate stays operator-input because it also covers a session that is absent "
            "for any other reason. Whichever way, no session costs the Route53 asset source alone: the "
            "Confluence, subfinder and cluster-endpoint sources still build the asset list, so the run proceeds "
            "on a smaller pool rather than not at all. An unanswered gate is not a declined one — it halts and "
            "waits, which is doctrine's rule and not this scenario's to soften.",
            policy_key="aws_asset_source",
            policy_field="on_unavailable",
            degrades_to="skip-source",
        ),
        ScenarioGate(
            name="external-vantage-before-scoping",
            tag=GateTag.ENGINE_ENFORCED,
            why="A run scoped on the discovery output rather than on the external measurement would report "
            "internally-visible names as externally reachable surface.",
        ),
    )


def declared_floor(spec, *, environment):
    """The spec's own floor rows; the per-asset floor is `floor_rows`, built from the selected pool."""
    del environment
    return tuple(PlannedCheck(row=row) for row in spec.required_check_rows())


def declared_menu(spec, *, environment):
    """The spec's exploration menu, which names no asset of its own."""
    del environment
    return tuple(PlannedCheck(row=row) for row in spec.explore_rows())


def floor_rows(spec, *, assets=()):
    """Build one deterministic floor row per selected asset and declared network skill."""
    return tuple(
        FloorRow(
            id=row["id"],
            skill=row["skill"],
            scope=row["scope"],
            target=row["scope"],
            work_unit=row["scope"],
        )
        for row in assets_mod.network_floor_rows(assets, spec.network_check_skills())
    )



def accepts_related_asset(spec, *, asset, discovered=()):
    """Accept only normalized hosts in this run's full discovered pool."""
    del spec
    names = list(discovered)
    candidate = base.normalised_host(asset)
    if not candidate:
        return False, "not a host this check can read, so it is not inside any engagement"
    known = {base.normalised_host(name) for name in names}
    known.discard("")
    if candidate in known:
        return True, "in the pool this organisation's discovery found"
    return False, (
        "absent from the pool this run's discovery found, so it is outside the perimeter this run was "
        "armed with"
    )

def audit_requirements():
    """Require evidence, asset placement, and tracker linkage for the dynamic perimeter floor."""
    return AuditRequirements(
        prod_validation=False,
        evidence_backed_verdicts=True,
        assets_named=True,
        tracker_record=True,
        notes=(
            "The floor is every `NET-<asset>-<skill>` row the plan materialised from the scoped file.",
            "Reachability claims cite a worldwide-node report rather than the runner's own observation.",
        ),
    )


def prior_finding_assets(spec, *, workspace_dir, findings):
    """A prior finding is re-tested on the pool asset its verdict was placed on (`finding_assets`)."""
    return finding_assets(spec, workspace_dir=workspace_dir, findings=findings)


def finding_assets(spec, *, workspace_dir, findings):
    """Place findings by recorded target, then by an unambiguous network check-id asset."""
    pool = kernel_mod.jload(assets_mod.pool_file(workspace_dir), {}) or {}
    by_name = {str(name).lower() for name in pool.get("all") or [] if name}
    if not by_name:
        return tuple("" for _ in findings)
    by_slug = {}
    for name in by_name:
        by_slug.setdefault(assets_mod.asset_slug(name), set()).add(name)
    suffixes = assets_mod.skill_suffixes(spec.network_check_skills())

    def asset_of(finding):
        recorded = assets_mod.normalize_host(finding.recorded_target) or ""
        if recorded.lower() in by_name:
            return recorded.lower()
        named = by_slug.get(assets_mod.asset_slug_of_check_id(finding.check_id, suffixes) or "", set())
        return next(iter(named)) if len(named) == 1 else ""

    return tuple(asset_of(finding) for finding in findings)


def command_assets(spec, *, workspace_dir, command_texts):
    """Match pooled assets in each command using one boundary-aware matcher per batch."""
    pool = kernel_mod.jload(assets_mod.pool_file(workspace_dir), {}) or {}
    matcher = host_scope_mod.asset_matcher(pool.get("all") or [])
    return tuple(tuple(host_scope_mod.matched_assets(text, matcher)) for text in command_texts)


def coverage(spec, *, workspace_dir, check_ids=(), plan=None):
    """Project stored pool, view, ledger, and verdict ids into perimeter coverage; the plan adds nothing."""
    del plan
    pool = kernel_mod.jload(assets_mod.pool_file(workspace_dir), {}) or {}
    view = kernel_mod.jload(assets_mod.external_view_file(workspace_dir), {}) or {}
    ledger = kernel_mod.jload(assets_mod.coverage_ledger_file(workspace_dir), {}) or {}

    planned = {
        assets_mod.asset_slug(entry.get("name")) for entry in ledger.get("selected") or []
        if isinstance(entry, dict) and entry.get("name")
    }
    analysed = assets_mod.assets_from_check_ids(check_ids, spec.network_check_skills())

    return plan_models_mod.SurfaceCoverage(
        unit=plan_models_mod.CoverageUnit.ENDPOINT,
        discovered=len(pool.get("all") or []),
        reachable=len(view.get("endpoints") or []),
        analysed=len(analysed),
        # Slugs, not ledger entries, so `analysed of planned` compares two counts of the same thing.
        planned=len(planned),
        # Sorted here, where the names are produced: two runs that analysed the same set then write the
        # same bytes, and a diff between two run states is about what changed.
        analysed_names=sorted(analysed),
        beyond_plan_names=sorted(analysed - planned),
    )


def read_boundary(layout):
    """Hide target source from external-only scenario sessions."""
    return layout.source_read_boundary


def launch_requirements(payload=None):
    """Return no repository, stand, or attended-worklist launch prerequisites."""
    return LaunchRequirements.of()


def subcommands():
    """Return the scenario's perimeter CLI command declarations."""
    return commands_mod.SUBCOMMANDS
