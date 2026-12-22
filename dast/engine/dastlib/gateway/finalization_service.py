"""Validate engine terminal artifacts and project the gateway result."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from dastlib.domain import plan_models as plan_models_mod
from dastlib.gateway.supervisor_stream import ProcessExit
from dastlib.integration_contract import ContractErrorCode, DastContractError, DastRunState
from dastlib.run import plan_state as plan_state_mod


@dataclass(frozen=True, slots=True)
class FinalizationOperations:
    resolution_type: object
    projection_type: type
    read_report: Callable
    #: Why the selected stand drifted during the scan, or `""` (`StandSelection.drift`).
    stand_drift: Callable
    ranked_selection: Callable


def _terminal_outcome(runtime, run_id):
    try:
        state, terminal = plan_state_mod.read_terminal_outcome(runtime.layout.runs_dir, run_id)
    except (OSError, ValueError) as error:
        raise DastContractError(ContractErrorCode.INTERNAL_ERROR, str(error)) from error
    return state, terminal


def _terminal_report(request, state, outcome, *, expected_commits, operations):
    if outcome.report_ref:
        report = operations.read_report(
            request.runtime,
            request.run_id,
            expected_source_commits=expected_commits,
            terminal_status=state.value,
            source_verified=outcome.source_verified,
        )
        # Both halves read the group from its one declaration, so a field added to it is compared by
        # both sides. The envelope's half stays a mapping read: an older envelope would fail model
        # validation with a `ValidationError`, which `project` does not catch.
        metadata = report.get("dast_run_metadata") or {}
        published = tuple(metadata.get(field) for field in plan_models_mod.QUALITY_FIELDS)
        if published != outcome.quality():
            raise DastContractError(
                ContractErrorCode.INTERNAL_ERROR,
                "engine outcome and report quality metadata disagree",
            )
        return report
    # An importable outcome that names no report is refused by `TerminalOutcome.validate_for`, which
    # runs on the write as well as on this read, so such a record is never stored and never arrives
    # here. Refusing it a second time here would only restate that rule where it cannot fire.
    return {"findings": []}


def _source_projection(request, report, *, source_verified, fallback_commits, gateway_selection, operations):
    if request.stand_resolution is operations.resolution_type.NONE:
        return {}, gateway_selection
    if request.stand_resolution is not operations.resolution_type.RESOLVED_LIVE:
        return fallback_commits, gateway_selection
    metadata = report.get("dast_run_metadata") or {}
    reported = metadata.get("source_commits")
    if isinstance(reported, dict):
        final_commits = reported
    elif source_verified:
        raise DastContractError(
            ContractErrorCode.INTERNAL_ERROR,
            "verified live-source outcome has no source commits",
        )
    else:
        final_commits = fallback_commits
    ranked_stand = operations.ranked_selection(metadata.get("stand_selection"))
    selection_wire = {**gateway_selection, **ranked_stand} if ranked_stand else gateway_selection
    return final_commits, selection_wire


def project(request, operations: FinalizationOperations):
    runtime = request.runtime
    selection = request.selection
    preselected = request.stand_resolution is operations.resolution_type.GATEWAY_SELECTED
    fallback_commits = selection.winner.source_commits if preselected else {}
    gateway_selection = selection.to_wire() if preselected else selection
    selection_wire = gateway_selection
    trigger_resolution = selection.trigger_resolution if preselected else None
    failure = ""
    final_commits = fallback_commits
    source_verified = False
    error_code = None
    try:
        state, outcome = _terminal_outcome(runtime, request.run_id)
        source_verified = outcome.source_verified
        report = _terminal_report(
            request,
            state,
            outcome,
            expected_commits=fallback_commits if preselected else None,
            operations=operations,
        )
        final_commits, selection_wire = _source_projection(
            request,
            report,
            source_verified=source_verified,
            fallback_commits=fallback_commits,
            gateway_selection=gateway_selection,
            operations=operations,
        )
        drift = operations.stand_drift(runtime, request.target_id, selection) if preselected and source_verified else ""
        if drift:
            raise DastContractError(ContractErrorCode.SOURCE_DRIFT, drift)
        if request.process_status not in {ProcessExit.FINISHED, ProcessExit.STOPPED}:
            failure = f"process ended as {request.process_status}; engine finalized the run as {state.value}"
    except DastContractError as error:
        state = DastRunState.FAILED
        report = {"findings": []}
        final_commits = fallback_commits
        selection_wire = gateway_selection
        source_verified = False
        error_code = error.code
        failure = error.message
    return operations.projection_type(
        state=state,
        report=report,
        selection=selection_wire,
        source_commits=final_commits,
        trigger_resolution=trigger_resolution,
        source_verified=source_verified,
        error_code=error_code,
        failure=failure,
    )
