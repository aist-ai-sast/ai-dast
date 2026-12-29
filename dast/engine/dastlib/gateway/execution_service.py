"""Stand selection and supervisor launch for an admitted gateway run."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from dastlib import observability, secret_scrub as secret_scrub_mod
from dastlib.domain.integration_context import IntegrationContext
from dastlib.gateway import (
    integrators as integrators_mod,
    run_records as run_records_mod,
    source_mirrors as source_mirrors_mod,
    stand_resolution as stand_resolution_mod,
    supervisor as supervisor_mod,
)
from dastlib.gateway.finalization_service import RunFinalization
from dastlib.gateway.stand_resolution import DeferredTrigger, LiveStand, NoStand, StandResolution, UnselectedStand
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    ContractErrorCode,
    DastContractError,
    DastRunState,
    DastStartCommand,
    DastTriggerResolution,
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

if TYPE_CHECKING:
    from dastlib.gateway.admission import AdmissionRuntime
    from dastlib.run.retest_admission import RetestEnvironment


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """One admitted run, ready to be given a stand and started."""

    runtime: AdmissionRuntime
    integrator: integrators_mod.Integrator
    command: DastStartCommand
    spec: targets_mod.TargetSpec
    parameters: dict
    run_id: str
    #: What a run that re-tests findings prepares; None for a run that looks for defects.
    environment: RetestEnvironment | None = None


@dataclass(frozen=True, slots=True)
class _SelectedStand:
    """How a run's stand was chosen, as the SELECTING event and the started run record it."""

    selection: StandSelection | UnselectedStand
    trigger_resolution: DastTriggerResolution | DeferredTrigger | None
    code: RunEventCode
    message: str
    source_commits_before: dict[str, str]

    @classmethod
    def unselected(cls, selection: UnselectedStand, trigger, code, message) -> _SelectedStand:
        return cls(selection, DeferredTrigger(selection.MODE, trigger), code, message, {})

    @property
    def trigger_record(self) -> dict | None:
        return self.trigger_resolution.to_wire() if self.trigger_resolution else None


def _select_stand(request: ExecutionRequest) -> _SelectedStand:
    """Choose the run's stand the way its stand resolution says: none, live by the session, or ranked from
    the declared inventory."""
    resolution = _stand_resolution(request)
    if resolution is StandResolution.NONE:
        selection = NoStand.named_by(request.environment)
        return _SelectedStand.unselected(
            selection, request.command.trigger, RunEventCode.STAND_SELECTION_NOT_APPLICABLE, selection.note)
    if resolution is StandResolution.RESOLVED_LIVE:
        return _SelectedStand.unselected(
            LiveStand.declared(targets_mod.integration_dynamic_config(request.spec)),
            request.command.trigger, RunEventCode.STAND_RESOLVED_LIVE,
            "stand resolved live by the scan session against the trigger ref")
    return _select_declared_inventory(request)


def _stand_resolution(request: ExecutionRequest) -> StandResolution:
    """How this run gets its stand. The inventory lists the stands of the default tier, so a re-test sent to
    another tier by name takes the environment its request was admitted with."""
    environment = request.environment
    if environment is not None and environment.tier not in ("", request.spec.default_tier()):
        return StandResolution.NONE
    return stand_resolution_mod.stand_resolution_for(request.spec)


def _select_declared_inventory(request: ExecutionRequest) -> _SelectedStand:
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
            history=source_mirrors_mod.history_for_spec(runtime, spec),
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
        selection,
        selection.trigger_resolution,
        RunEventCode.STAND_SELECTED, "eligible stand selected", dict(selection.winner.source_commits),
    )


def _admitted_context(request: ExecutionRequest, selected: _SelectedStand, selection: dict) -> IntegrationContext:
    """What the run is admitted with, for the session that performs it."""
    command = request.command
    policy, assumed = integrators_mod.policy_for_run(request.integrator.autonomous_policy)
    return IntegrationContext(
        contract_version=CONTRACT_VERSION,
        run_id=request.run_id,
        target=command.target_id,
        selected_stand=selection,
        trigger=optional_trigger_wire(command.trigger),
        trigger_resolution=selected.trigger_record,
        parameters=request.parameters,
        retest=command.retest.to_wire() if command.retest else None,
        integrator_name=request.integrator.name,
        autonomous_policy=policy,
        autonomous_policy_assumed=list(assumed),
        # The gateway holds no credentials by design, so it cannot tell whether the operator's AWS SSO
        # session is live. The scan session on the host runs each published AWS gate against the profile
        # that gate names, and the `aws-sso-keepalive@` timer maintains the session.
        aws_session_state="deferred",
        created_at=request.runtime.now(),
    )


def execute(request: ExecutionRequest):
    """Give an admitted run its stand and hand it to the supervisor; a failure is recorded as the run's own."""
    runtime = request.runtime
    command = request.command
    run_id = request.run_id
    observability.bind_run(run_id)
    handle = supervisor_mod.get_handle(run_id)
    if handle is not None:
        with handle.lock:
            handle.status = DastRunState.SELECTING
    run_records_mod.set_state(
        runtime,
        run_id,
        command.correlation_id,
        DastRunState.SELECTING,
        code=RunEventCode.STAND_SELECTION_STARTED,
        message="selecting an eligible stand",
    )
    try:
        selected = _select_stand(request)
        selection_wire = selected.selection.to_wire()
        run_records_mod.set_state(
            runtime,
            run_id,
            command.correlation_id,
            DastRunState.SELECTING,
            code=selected.code,
            message=selected.message,
            selection_json=json.dumps(selection_wire, sort_keys=True),
            trigger_resolution_json=json.dumps(selected.trigger_record, sort_keys=True),
            source_commits_before_json=json.dumps(selected.source_commits_before, sort_keys=True),
        )
        if DastRunState(run_records_mod.stored_run(runtime, run_id).status).terminal:
            return
        redactor = secret_scrub_mod.gateway_redactor(
            runtime.layout.database_path, project_root=runtime.layout.project_root,
        )
        supervisor_mod.start_reserved_v2_run(
            run_id,
            context=_admitted_context(request, selected, selection_wire),
            runs_dir=runtime.layout.runs_dir,
            reports_dir=runtime.layout.reports_dir,
            history_db=runtime.history_db,
            now=runtime.now,
            event_callback=lambda line: run_records_mod.record_stream_event(
                runtime,
                run_id,
                command.correlation_id,
                line,
                redactor,
            ),
            terminal_callback=RunFinalization(
                runtime, run_id, command.correlation_id, command.target_id, selected.selection).settle,
        )
        run_records_mod.set_state(
            runtime,
            run_id,
            command.correlation_id,
            DastRunState.RUNNING,
            code=RunEventCode.RUN_STARTED,
            message="scan process started",
        )
    except StandSelectionError:
        _fail_start(request, DastContractError(ContractErrorCode.NO_ELIGIBLE_STAND, "no eligible compatible stand"))
    except Exception as error:
        _fail_start(request, error)


def _fail_start(request, error):
    """Record why the run never started, and give back the capacity admission reserved for it."""
    run_records_mod.fail_run(request.runtime, request.run_id, request.command.correlation_id, error)
    supervisor_mod.fail_reserved_v2_run(request.run_id)
