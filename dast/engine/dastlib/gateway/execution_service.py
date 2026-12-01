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
    StandSelectionError,
    filter_eligible_stands,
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


def execute(request, operations: ExecutionOperations):
    runtime = request.runtime
    integrator = request.integrator
    command = request.command
    spec = request.spec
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
        stand_resolution = operations.stand_resolution_for(spec)
        if stand_resolution is operations.resolution_type.NONE:
            selection = operations.standless_selection()
            selection_wire = selection
            trigger_resolution_wire = {
                "resolution": str(operations.resolution_type.NONE),
                "trigger": optional_trigger_wire(command.trigger),
            }
            operations.set_state(
                runtime,
                run_id,
                command.correlation_id,
                DastRunState.SELECTING,
                code=RunEventCode.STAND_SELECTION_NOT_APPLICABLE,
                message="the scenario declares no stands, so no stand is selected",
                selection_json=json.dumps(selection_wire, sort_keys=True),
                trigger_resolution_json=json.dumps(trigger_resolution_wire, sort_keys=True),
                source_commits_before_json="{}",
            )
        elif stand_resolution is operations.resolution_type.RESOLVED_LIVE:
            selection = operations.dynamic_selection(targets_mod.integration_dynamic_config(spec))
            selection_wire = selection
            trigger_resolution_wire = {
                "resolution": targets_mod.StandInventorySource.DYNAMIC.value,
                "trigger": optional_trigger_wire(command.trigger),
            }
            operations.set_state(
                runtime,
                run_id,
                command.correlation_id,
                DastRunState.SELECTING,
                code=RunEventCode.STAND_RESOLVED_LIVE,
                message="stand resolved live by the scan session against the trigger ref",
                selection_json=json.dumps(selection_wire, sort_keys=True),
                trigger_resolution_json=json.dumps(trigger_resolution_wire, sort_keys=True),
                source_commits_before_json="{}",
            )
        else:
            candidates = targets_mod.integration_stand_candidates(spec)
            eligibility = targets_mod.integration_eligibility_policy(spec)
            safe_candidates, exclusions = filter_eligible_stands(candidates, eligibility)
            if not safe_candidates:
                raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, exclusions)
            selection = select_nearest_eligible_stand(
                candidates=safe_candidates,
                trigger=command.trigger,
                eligibility=eligibility,
                history=operations.history_for_spec(runtime, spec),
                resolved_at=runtime.now(),
            )
            refreshed = {
                candidate.stand_id: candidate
                for candidate in targets_mod.integration_stand_candidates(runtime.load_spec(command.target_id))
            }
            preflight = refreshed.get(selection.winner.stand_id)
            if preflight is None or preflight.source_commits != selection.winner.source_commits:
                raise DastContractError(ContractErrorCode.SOURCE_DRIFT, "stand source changed before launch")
            selection_wire = selection.to_wire()
            trigger_resolution_wire = selection.trigger_resolution.to_wire()
            operations.set_state(
                runtime,
                run_id,
                command.correlation_id,
                DastRunState.SELECTING,
                code=RunEventCode.STAND_SELECTED,
                message="eligible stand selected",
                selection_json=json.dumps(selection_wire, sort_keys=True),
                trigger_resolution_json=json.dumps(trigger_resolution_wire, sort_keys=True),
                source_commits_before_json=json.dumps(selection.winner.source_commits, sort_keys=True),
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
