"""The launch document of a run: what its request admits, resolved once and kept unchanged after."""

from __future__ import annotations

import hashlib
import os
from dataclasses import replace

from dastlib import (
    kernel as kernel_mod,
    run_folder,
    scenario_services as scenario_services_mod,
)
from dastlib.domain import (
    stand_models as stand_models_mod,
)
from dastlib.domain.integration_context import IntegrationContext
from dastlib.domain.launch_models import HostResolution, RunPreparation, WorkflowLaunch
from dastlib.domain.workflow_models import LaunchMode
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    plan_state as plan_state_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry_mod
from dastlib.workflow import (
    launch_authority as launch_authority_mod,
    run_operations,
)
from dastlib.workflow.engine_models import BootstrapRefused


def load_launch(runtime, run_id):
    if not run_id:
        return {}
    payload = kernel_mod.json_file_or_default(run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id), None)
    return payload if isinstance(payload, dict) else {}


def validated_launch_spec(runtime, target, run_id):
    """The launch's target spec; one the registry does not hold, or holds invalid, refuses the launch."""
    try:
        spec = _frozen_launch_spec(runtime, target, run_id)
    except targets_mod.TargetSpecInvalid as invalid:
        raise BootstrapRefused(str(invalid), exit_code=3) from invalid
    if spec is None:
        raise BootstrapRefused(f"target {target!r} not found", exit_code=3)
    return spec


def _frozen_launch_spec(runtime, target, run_id):
    """The target model frozen for this launch, checked against the current registry but never replaced by it."""
    runtime = runtime.for_run(run_id)
    if not run_id:
        return runtime.load_valid_spec(target)
    try:
        frozen = targets_mod.launch_spec(runtime.layout.runs_dir, run_id)
    except targets_mod.LaunchSpecUnavailable:
        return runtime.load_valid_spec(target)
    payload = frozen.to_dict()
    current = runtime.load_valid_spec(target)
    try:
        launch_authority_mod.require_spec_authority(
            runtime.layout.runs_dir,
            run_id,
            target,
            load_spec=runtime.load_valid_spec,
            moment="after launch resolution",
            database_path=runtime.layout.database_path,
        )
    except launch_authority_mod.SpecAuthorityDrift as drift:
        raise BootstrapRefused(str(drift), exit_code=3) from drift
    try:
        model = scenarios_registry_mod.resolve_spec_model(scenarios_registry_mod.scenario_type_for(payload))
    except scenarios_registry_mod.UnknownScenario:
        # An extension scenario may own a model not registered in the three shipped packages. Returning
        # the current object is safe because its authorising facts match the frozen copy; what it may
        # carry beyond them is documentation a run is free to write.
        return current
    try:
        model.model_validate(payload)
    except ValueError as refusal:
        raise BootstrapRefused(f"immutable workflow target spec is invalid: {refusal}", exit_code=3) from refusal
    # Validated through the scenario's model, returned as the registry spec: every consumer of this
    # function calls `to_dict`, `resolve_environment`, `capabilities` or `scannable_stand_ids`, which
    # the model does not carry. Built from the frozen payload rather than from `current`, so the object
    # is the spec this launch was armed with.
    return replace(frozen, directory=current.directory, bundle=current.bundle)


def resolve_dynamic_stand(runtime, context, *, spec, recorded=None, stand="") -> HostResolution:
    """What this run resolved about its host; `recorded` is what its launch document already says."""
    if recorded is not None and recorded.selected_stand:
        return recorded
    context = context or IntegrationContext()
    selected = context.selected_stand
    if selected.get("mode") != targets_mod.StandInventorySource.DYNAMIC:
        return HostResolution(
            selected_stand=selected,
            trigger_resolution=context.trigger_resolution,
            source_commits=dict(context.source_commits),
        )
    try:
        scenario = scenarios_registry_mod.scenario_for(spec)
        resolver = getattr(scenario, "resolve_dynamic_stand", None)
        if not callable(resolver):
            raise scenarios_base.ScenarioLaunchRefused(
                f"scenario {scenario.scenario_type!r} does not accept dynamic stand selection"
            )
        return resolver(
            spec,
            context=context,
            project_root=runtime.layout.instance_root,
            repos=runtime.settings.repos,
            services=scenario_services_mod.build(),
            recorded=recorded,
            stand=stand,
        )
    except (scenarios_registry_mod.UnknownScenario, scenarios_base.ScenarioLaunchRefused) as refusal:
        raise BootstrapRefused(str(refusal)) from refusal


def initialise_run(
    runtime, run_id, prepared: RunPreparation, spec, *, mode, connection="", invocation=None, host_resolution=None
):
    """Create the run's launch document and Phase-0 artifacts, or read back the ones it already has."""
    store = run_operations.open_store(runtime, run_id)
    runs_dir = runtime.layout.runs_dir
    os.makedirs(os.path.dirname(run_folder.workflow_launch_spec_file(runs_dir, run_id)), exist_ok=True)
    if not os.path.exists(run_folder.workflow_launch_spec_file(runs_dir, run_id)):
        kernel_mod.jdump(run_folder.workflow_launch_spec_file(runs_dir, run_id), spec.to_dict())
    # Sealed here, where it is written, because from here on it is the baseline every authority gate
    # measures against and it lives where a run can edit it.
    launch_authority_mod.seal_spec(
        runs_dir, run_id, spec.to_dict(), database_path=runtime.layout.database_path,
        bundle=getattr(spec, "bundle", None),
    )
    launch = load_launch(runtime, run_id)
    if not launch:
        launch = {
            "version": 1,
            "run_id": run_id,
            "target": prepared.target,
            "scenario_type": prepared.scenario_type,
            "mode": mode,
            "prepared": prepared.model_dump(by_alias=True, exclude_unset=True),
            "connection": connection,
            # Values supplied before the first gate must survive the thin adapter resuming with only the
            # run id. In particular, losing an explicit perimeter scope would silently turn it into a
            # discovery run after the operator answered the connection gate.
            "invocation": dict(invocation or {}),
            "host_resolution": host_resolution.to_wire() if host_resolution else {},
            "note": str((invocation or {}).get("note") or ""),
            "hosts": [],
            "scoped_assets_path": "",
            "phase_0_prepared": False,
            "created_at": kernel_mod.now_iso(),
        }
        kernel_mod.jdump(run_folder.workflow_launch_file(runs_dir, run_id), launch)
    plan_state_mod.initialise_workflow_artifacts(
        runs_dir,
        run_id,
        target=prepared.target,
        run_type=prepared.run_type,
        tier=prepared.tier,
        target_host=prepared.target_host,
        env_rules=prepared.env_rules,
    )
    return store, WorkflowLaunch.model_validate(launch)


def admitted_value(name, incoming, recorded, *, empty=""):
    """One immutable invocation value, accepting a repeat only when it agrees."""
    incoming = empty if incoming is None else incoming
    recorded = empty if recorded is None else recorded
    if incoming != empty and recorded != empty and incoming != recorded:
        raise BootstrapRefused(
            f"{name} cannot change after run creation ({recorded!r} != {incoming!r})",
            exit_code=3,
        )
    return incoming if incoming != empty else recorded


def scenario_inputs(scenario, incoming, recorded):
    """Parse opaque plugin inputs while keeping their names out of the shared workflow."""
    accepted = set(getattr(scenario, "launch_inputs", lambda: ())())
    parsed = {}
    for item in incoming:
        key, separator, value = str(item).partition("=")
        if not separator or not key or key not in accepted:
            raise BootstrapRefused(
                f"scenario {scenario.scenario_type!r} does not accept launch input {key or item!r}",
                exit_code=3,
            )
        if key in parsed and parsed[key] != value:
            raise BootstrapRefused(f"scenario launch input {key!r} was supplied twice", exit_code=3)
        parsed[key] = value
    recorded = dict(recorded or {}) if isinstance(recorded, dict) else {}
    if parsed and recorded and parsed != recorded:
        raise BootstrapRefused("scenario launch inputs cannot change after run creation", exit_code=3)
    return parsed or recorded


def stand_options(scenario, spec, prepared, context):
    """One plugin-owned mechanical description of the attended stand menu."""
    describe = getattr(scenario, "describe_stands", None)
    if callable(describe):
        rows = describe(spec, prepared=prepared, context=context)
    else:
        rows = [stand_models_mod.StandOption.of(stand) for stand in prepared.stands]
    return [row for row in rows if row.stand]


def intent_row(prefix, objective):
    objective = str(objective or "").strip()
    if not objective:
        return None
    digest = hashlib.sha256(objective.encode("utf-8")).hexdigest()[:16]
    return {"id": f"{prefix}-{digest}", "objective": objective, "required": True}


def merge_operator_intent(runtime, request, run_id, launch, *, mode):
    """Persist attended free-form intent before a gate can make the adapter return.

    A resumed bootstrap therefore does not depend on the skill remembering prose across a human answer.
    The same text has the same id, so retries are additive and idempotent rather than duplicate work.
    """
    incoming_objectives = [
        row for row in (intent_row("operator-objective", value) for value in request.objectives) if row
    ]
    incoming_requirements = [
        row for row in (intent_row("operator-validation", value) for value in request.validation_requirements) if row
    ]
    if mode != LaunchMode.ATTENDED and (incoming_objectives or incoming_requirements):
        raise BootstrapRefused(
            "unattended requests cannot supply free-form agent objectives or validation instructions",
            exit_code=3,
        )
    changes = {}
    for field, incoming in (
        ("operator_objectives", incoming_objectives),
        ("operator_validation_requirements", incoming_requirements),
    ):
        stored = [row for row in getattr(launch, field) if isinstance(row, dict) and row.get("id")]
        known = {str(row["id"]) for row in stored}
        additions = list({row["id"]: row for row in incoming if row["id"] not in known}.values())
        if additions or field not in launch.model_fields_set:
            changes[field] = [*stored, *additions]
    if not changes:
        return launch
    launch = launch.model_copy(update=changes)
    write_launch(runtime, run_id, launch)
    return launch


def write_launch(runtime, run_id, launch: WorkflowLaunch):
    kernel_mod.jdump(
        run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id),
        launch.model_dump(by_alias=True, exclude_unset=True),
    )
