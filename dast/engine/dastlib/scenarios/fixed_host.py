"""Shared mechanics for scenarios whose armed host set is their engagement boundary."""

from __future__ import annotations

from dastlib.scenarios.base import ScenarioTakesNoAssets, host_is_within


def handlers(*, scenario_type, kernel, run_folder, secret_scrub):
    """Build the deterministic recon and production-access handlers."""
    del kernel, run_folder, secret_scrub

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
