"""Stand selection and supervisor launch for an admitted gateway run."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from dastlib import observability, secret_scrub as secret_scrub_mod
from dastlib.gateway import integrators as integrators_mod, supervisor as supervisor_mod
from dastlib.integration_contract import (
    ContractErrorCode,
    DastContractError,
    DastRunState,
    RunEventCode,
    optional_trigger_wire,
)
from dastlib.registry import targets as targets_mod
from dastlib.stand_selection import (
    CandidateExclusionCode,
    StandSelection,
    StandSelectionError,
    filter_eligible_stands,
    select_declared_stand,
    select_nearest_eligible_stand,
)


@dataclass(frozen=True, slots=True)
class ExecutionOperations:
    resolution_type: object
    set_state: Callable
    stand_resolution_for: Callable
    standless_selection: Callable
    dynamic_selection: Callable
    history_for_spec: Callable
    run_snapshot: Callable
    record_stream_event: Callable
    terminal_callback: Callable
    fail_run: Callable


@dataclass(frozen=True, slots=True)
class _SelectedStand:
    """How a run's stand was chosen, as the SELECTING event and the started run record it.

    `selection` is what finalisation drift-checks: the ranked `StandSelection` of a declared inventory, or the
    record of a run that selects no stand (none declared, or one the session resolves live), which is also
    its wire form. `wire` and `trigger_resolution` are the stored JSON forms.
    """

    selection: StandSelection | dict[str, str]
    wire: dict
    trigger_resolution: dict | None
    code: RunEventCode
    message: str
    source_commits_before: dict[str, str]


def _select_stand(request, operations, stand_resolution) -> _SelectedStand:
    """Choose the run's stand the way its stand resolution says: none, live by the session, or ranked from
    the declared inventory."""
    command = request.command
    if stand_resolution is operations.resolution_type.NONE:
        selection = operations.standless_selection(request.environment)
        return _SelectedStand(
            selection, selection,
            {"resolution": str(operations.resolution_type.NONE), "trigger": optional_trigger_wire(command.trigger)},
            RunEventCode.STAND_SELECTION_NOT_APPLICABLE,
            selection["note"], {},
        )
    if stand_resolution is operations.resolution_type.RESOLVED_LIVE:
        selection = operations.dynamic_selection(targets_mod.integration_dynamic_config(request.spec))
        return _SelectedStand(
            selection, selection,
            {"resolution": targets_mod.StandInventorySource.DYNAMIC.value,
             "trigger": optional_trigger_wire(command.trigger)},
            RunEventCode.STAND_RESOLVED_LIVE,
            "stand resolved live by the scan session against the trigger ref", {},
        )
    return _select_declared_inventory(request, operations)


def _stand_resolution(request, operations):
    """How this run gets its stand. The inventory lists the stands of the default tier, so a re-test sent to
    another tier by name takes the environment its request was admitted with."""
    environment = request.environment
    if environment is not None and environment.tier not in ("", request.spec.default_tier()):
        return operations.resolution_type.NONE
    return operations.stand_resolution_for(request.spec)


def _select_declared_inventory(request, operations) -> _SelectedStand:
    """Rank the declared inventory's eligible stands, and refuse a winner that drifted before launch."""
    runtime, command, spec = request.runtime, request.command, request.spec
    eligibility = targets_mod.integration_eligibility_policy(
        spec, stand=request.environment.stand if request.environment else "")
    # Refused before anything else is read: a target with no eligible stand never reaches its git history,
    # which a stand that may not be tested gives no reason to fetch.
    candidates, exclusions = filter_eligible_stands(targets_mod.integration_stand_candidates(spec), eligibility)
    if not candidates:
        raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, exclusions)
    # Admission admits a trigger exactly when the scenario requires a repository, so its presence is that
    # one rule.
    selection = (
        select_nearest_eligible_stand(
            candidates=candidates,
            trigger=command.trigger,
            eligibility=eligibility,
            history=operations.history_for_spec(runtime, spec),
            resolved_at=runtime.now(),
        )
        if command.trigger is not None
        else select_declared_stand(candidates=candidates, eligibility=eligibility)
    )
    drift = selection.drift(
        targets_mod.integration_stand_candidates(runtime.load_spec(command.target_id)), moment="before launch",
    )
    if drift:
        raise DastContractError(ContractErrorCode.SOURCE_DRIFT, drift)
    return _SelectedStand(
        selection, selection.to_wire(),
        selection.trigger_resolution.to_wire() if selection.trigger_resolution else None,
        RunEventCode.STAND_SELECTED, "eligible stand selected", dict(selection.winner.source_commits),
    )


def execute(request, operations: ExecutionOperations):
    runtime = request.runtime
    integrator = request.integrator
    command = request.command
    parameters = request.parameters
    run_id = request.run_id
    observability.bind_run(run_id)
    handle = supervisor_mod.get_handle(run_id)
    if handle is not None:
        with handle.lock:
            handle.status = DastRunState.SELECTING
    operations.set_state(
        runtime,
        run_id,
        command.correlation_id,
        DastRunState.SELECTING,
        code=RunEventCode.STAND_SELECTION_STARTED,
        message="selecting an eligible stand",
    )
    try:
        stand_resolution = _stand_resolution(request, operations)
        selected = _select_stand(request, operations, stand_resolution)
        selection, selection_wire, trigger_resolution_wire = (
            selected.selection, selected.wire, selected.trigger_resolution)
        operations.set_state(
            runtime,
            run_id,
            command.correlation_id,
            DastRunState.SELECTING,
            code=selected.code,
            message=selected.message,
            selection_json=json.dumps(selection_wire, sort_keys=True),
            trigger_resolution_json=json.dumps(trigger_resolution_wire, sort_keys=True),
            source_commits_before_json=json.dumps(selected.source_commits_before, sort_keys=True),
        )
        if DastRunState(operations.run_snapshot(runtime, run_id)["status"]).terminal:
            return
        run_policy, assumed_policy_fields = integrators_mod.policy_for_run(integrator["autonomous_policy"])
        redactor = secret_scrub_mod.gateway_redactor(
            runtime.layout.database_path, project_root=runtime.layout.project_root,
        )
        supervisor_mod.start_reserved_v2_run(
            run_id,
            target=command.target_id,
            trigger=optional_trigger_wire(command.trigger),
            trigger_resolution=trigger_resolution_wire,
            parameters=parameters,
            retest=command.retest.to_wire() if command.retest else None,
            selection=selection_wire,
            integrator_name=integrator["name"],
            autonomous_policy=run_policy,
            autonomous_policy_assumed=assumed_policy_fields,
            created_at=runtime.now(),
            runs_dir=runtime.layout.runs_dir,
            reports_dir=runtime.layout.reports_dir,
            history_db=runtime.history_db,
            now=runtime.now,
            event_callback=lambda line: operations.record_stream_event(
                runtime,
                run_id,
                command.correlation_id,
                line,
                redactor,
            ),
            terminal_callback=lambda process_status: operations.terminal_callback(
                runtime,
                run_id,
                command.correlation_id,
                command.target_id,
                selection,
                process_status,
                stand_resolution=stand_resolution,
            ),
        )
        operations.set_state(
            runtime,
            run_id,
            command.correlation_id,
            DastRunState.RUNNING,
            code=RunEventCode.RUN_STARTED,
            message="scan process started",
        )
    except StandSelectionError:
        operations.fail_run(
            runtime,
            run_id,
            command.correlation_id,
            DastContractError(ContractErrorCode.NO_ELIGIBLE_STAND, "no eligible compatible stand"),
        )
    except Exception as error:
        operations.fail_run(runtime, run_id, command.correlation_id, error)
