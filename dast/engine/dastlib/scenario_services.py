"""Composition adapters for host operations invoked by scenario plugins."""

from __future__ import annotations

from dastlib import (
    integration_contract as integration_contract_mod,
    kernel as kernel_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
    source_pin as source_pin_mod,
    stand_resolution as stand_resolution_mod,
    stand_selection as stand_selection_mod,
)
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import HostResolution
from dastlib.recon import collector as recon_collector_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod
from dastlib.scenarios import base as scenarios_base_mod
from dastlib.workflow import gates as workflow_gates_mod


def _resolve_dynamic_stand(spec, context, project_root, repos, stand=""):
    try:
        trigger = integration_contract_mod.DastTrigger.from_wire(context.trigger)
        selection = stand_resolution_mod.resolve_stand_for_trigger(
            spec,
            targets_mod.integration_dynamic_config(spec),
            targets_mod.integration_eligibility_policy(spec, stand=stand),
            trigger,
            project_root=project_root,
            repos=repos,
        )
    except stand_selection_mod.StandSelectionError as refusal:
        exclusions = "".join(
            f"; {row['stand_id']}: {row['code']} ({row['detail']})"
            for row in stand_selection_mod.exclusions_to_wire(refusal.exclusions)
        )
        raise scenarios_base_mod.ScenarioLaunchRefused(
            f"live stand resolution failed: {refusal}{exclusions}"
        ) from refusal
    except (
        integration_contract_mod.DastContractError,
        targets_mod.TargetCapabilityError,
    ) as refusal:
        raise scenarios_base_mod.ScenarioLaunchRefused(f"live stand resolution failed: {refusal}") from refusal
    return HostResolution(
        selected_stand=selection.to_wire(),
        trigger_resolution=selection.trigger_resolution.to_wire() if selection.trigger_resolution else None,
        source_commits=dict(selection.winner.source_commits),
        excluded_stands=stand_selection_mod.exclusions_to_wire(selection.exclusions),
    )


def _default_branch(repository, repository_path):
    return stand_selection_mod.LocalGitHistory({repository: repository_path}).default_branch(repository)


def _collect_recon(scenario_type, spec, context, run_id):
    launch = kernel_mod.jload(run_folder.workflow_launch_file(context.runs_dir, run_id), {})
    recon_collector_mod.collect(
        runs_dir=context.runs_dir,
        run_id=run_id,
        target=spec.name,
        scenario_type=scenario_type,
        hosts=launch.get("hosts") or (),
        redactor=secret_scrub_mod.project_redactor(context.project_root, context.database_path),
        event=context.event,
    )
    return 0


def _describe_aws_stands(*args, **kwargs):
    return snapshot_runtime_mod.describe_aws_stands(*args, **kwargs)


def _answered_gates(*args, **kwargs):
    return workflow_gates_mod.answered(*args, **kwargs)


def _repair_mirror_head(*args, **kwargs):
    return snapshot_runtime_mod.repair_mirror_head(*args, **kwargs)


def _assert_synced(*args, **kwargs):
    return snapshot_runtime_mod.assert_synced(*args, **kwargs)


def _resolve_source_pin(*args, **kwargs):
    return source_pin_mod.resolve_source_pin(*args, **kwargs)


def _hosts_claimed_by_autonomous_targets(*args, **kwargs):
    return targets_mod.hosts_claimed_by_autonomous_targets(*args, **kwargs)


def build() -> scenarios_base_mod.ScenarioRuntimeServices:
    return scenarios_base_mod.ScenarioRuntimeServices(
        describe_aws_stands=_describe_aws_stands,
        aws_session_unavailable=snapshot_runtime_mod.AwsSessionUnavailable,
        answered_gates=_answered_gates,
        resolve_dynamic_stand=_resolve_dynamic_stand,
        repair_mirror_head=_repair_mirror_head,
        default_branch=_default_branch,
        assert_synced=_assert_synced,
        resolve_source_pin=_resolve_source_pin,
        source_pin_error=source_pin_mod.SourcePinError,
        collect_recon=_collect_recon,
        hosts_claimed_by_autonomous_targets=_hosts_claimed_by_autonomous_targets,
    )


def command_context(runtime, *, run_id="", integration_context=None, scenario_inputs=None, event=None):
    """The record a scenario's own command or hook is handed, built from the composition root — the one
    place it is assembled, so the CLI and the workflow hand a scenario the same facts."""
    return scenarios_base_mod.ScenarioCommandContext(
        operator_workspace_dir=runtime.layout.operator_workspace_dir,
        org=runtime.settings.org,
        load_spec=runtime.load_spec,
        open_db=runtime.open_connection,
        project_root=runtime.layout.instance_root,
        database_path=runtime.layout.database_path,
        target_specs_dir=runtime.layout.target_specs_dir,
        repos=runtime.settings.repos,
        runs_dir=runtime.layout.runs_dir,
        run_id=run_id,
        integration_context=integration_context or IntegrationContext(),
        scenario_inputs=scenario_inputs or {},
        event=event,
        services=build(),
    )
