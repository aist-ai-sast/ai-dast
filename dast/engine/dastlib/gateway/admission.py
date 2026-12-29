"""Application service for v2 DAST admission, execution, polling, and final results."""

from __future__ import annotations

import functools
import hashlib
import json
import os
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import jsonschema

from dastlib import (
    aist_export as aist_export_mod,
    layout as layout_mod,
    observability,
    run_folder,
    secret_scrub as secret_scrub_mod,  # noqa: F401 -- compatibility facade for gateway callers
)
from dastlib.domain.plan_models import RunType
from dastlib.domain.workflow_models import EventLevel
from dastlib.findings import check_publication
from dastlib.gateway import (
    execution_service as execution_service_mod,
    finalization_service as finalization_service_mod,
    query_service as query_service_mod,
    stream_log as stream_log_mod,
    supervisor as supervisor_mod,
)
from dastlib.gateway.retest_service import RetestService
from dastlib.gateway.supervisor_stream import ProcessExit
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    IN_FLIGHT_STATES,
    ContractErrorCode,
    DastContractError,
    DastErrorEnvelope,
    DastRunState,
    DastStartAccepted,
    DastTerminalResult,
    DastTriggerResolution,
    RunEventCode,
    optional_trigger_wire,
)
from dastlib.layout import ProjectLayout
from dastlib.observability import metrics as metrics_mod
from dastlib.registry import targets as targets_mod
from dastlib.run.retest_admission import RetestEnvironment
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.stand_selection import (
    LocalGitHistory,
    StandSelection,
    ranked_selection,
)
from dastlib.store import history_store as history_store_mod

MAX_LOG_LIMIT = 500
MAX_REPORT_BYTES = 10 * 1024 * 1024
# The columns an update may set live with the table's owning writer (`history_store`), which validates
# them: a write shape belongs to the module that performs the write, not to one of its two callers.


@dataclass(frozen=True, slots=True)
class AdmissionRuntime:
    """Dependencies required by an admitted run."""

    layout: ProjectLayout
    history_db: history_store_mod.HistoryDatabase
    now: Callable[[], str]
    load_spec: Callable[[str], targets_mod.TargetSpec | None]
    load_valid_spec: Callable[[str], targets_mod.TargetSpec]
    max_concurrent_runs: int
    #: The organisation's own check budget, for a target that declares none.
    check_budget_default: int | None = None


@dataclass(frozen=True, slots=True)
class AdmissionResult:
    accepted: DastStartAccepted
    created: bool


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    runtime: AdmissionRuntime
    integrator: dict
    command: object
    spec: targets_mod.TargetSpec
    parameters: dict
    run_id: str
    #: What a run that re-tests findings prepares; None for a run that looks for defects.
    environment: RetestEnvironment | None = None


@dataclass(frozen=True, slots=True)
class FinalizationRequest:
    runtime: AdmissionRuntime
    run_id: str
    correlation_id: str
    target_id: str
    selection: object
    process_status: ProcessExit
    stand_resolution: StandResolution


@dataclass(frozen=True, slots=True)
class TerminalProjection:
    state: DastRunState
    report: dict
    selection: object
    source_commits: dict
    trigger_resolution: object
    source_verified: bool
    error_code: ContractErrorCode | None
    failure: str


def _request_digest(command):
    return hashlib.sha256(command.canonical_body().encode()).hexdigest()


def _event(conn, *, run_id, correlation_id, now, level, code, message):
    row = conn.execute(
        "SELECT COALESCE(MAX(event_id), -1) + 1 FROM integration_run_events WHERE run_id=?",
        (run_id,),
    ).fetchone()
    conn.execute(
        "INSERT INTO integration_run_events "
        "(run_id, event_id, ts, level, code, message, correlation_id) VALUES (?,?,?,?,?,?,?)",
        (run_id, int(row[0]), now, level, code, message, correlation_id),
    )


def _valid_spec(runtime, target_id):
    """The target's spec; unattended runs fail closed on an invalid one."""
    try:
        return runtime.load_valid_spec(target_id)
    except targets_mod.TargetSpecInvalid as error:
        raise DastContractError(
            ContractErrorCode.POLICY_DENIED,
            f"target spec is not valid ({len(error.problems)} problem(s)); "
            f"run `dast targets validate {target_id}`",
        ) from error


def preview_retest(runtime, *, target_id, request, parameters=None):
    """What a run asked to re-test these findings would do with each, launching nothing."""
    spec, _launch, capability = _ready_target(runtime, target_id)
    return RetestService(runtime, target_id, spec).preview(request, _admitted_parameters(capability, parameters))


def _ready_target(runtime, target_id):
    """A target's spec, launch requirements and capability, refused unless integrators may launch it."""
    spec = _valid_spec(runtime, target_id)
    # Scenario requirements determine the capability contract.
    launch = scenarios_registry_mod.launch_requirements_for(spec.to_dict())
    try:
        capability = targets_mod.target_capability(
            spec,
            requires_repository=launch.requires_repository(),
            requires_stands=launch.requires_declared_stands(),
        )
    except targets_mod.TargetCapabilityError as error:
        raise DastContractError(
            ContractErrorCode.POLICY_DENIED, f"target cannot serve an integration contract: {error}"
        ) from error
    if capability is None or not spec.allows_integration_scenario("autonomous"):
        raise DastContractError(ContractErrorCode.POLICY_DENIED, "target is not enabled for autonomous integration")
    if not capability.autonomous_ready:
        raise DastContractError(ContractErrorCode.POLICY_DENIED, "target autonomous safety policy is not ready")
    return spec, launch, capability


def _load_capability(runtime, command):
    spec, launch, capability = _ready_target(runtime, command.target_id)
    if command.capability_revision != capability.capability_revision:
        raise DastContractError(
            ContractErrorCode.CAPABILITY_REVISION_MISMATCH,
            "target capability revision changed; synchronize the catalog",
        )
    # A trigger names the commit that caused a run, so exactly a repository-triggered scenario owes one; a
    # stand pool of a scenario no commit causes is ranked on its declared priority instead.
    if not launch.requires_repository() and command.trigger is not None:
        raise DastContractError(
            ContractErrorCode.INVALID_REQUEST, "this target is caused by no commit and takes no trigger"
        )
    if launch.requires_repository() and command.trigger is None:
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, "trigger is required for this target")
    if launch.requires_repository() and command.trigger.repository_key not in capability.repository_keys:
        raise DastContractError(
            ContractErrorCode.INVALID_REQUEST,
            "trigger repository is not advertised by target",
        )
    return spec, capability, _admitted_parameters(capability, command.parameters)


def _admitted_parameters(capability, requested):
    """The run's parameters: the target's defaults under what the request states, checked against its schema."""
    parameters = {**capability.defaults, **(requested or {})}
    try:
        jsonschema.Draft202012Validator(capability.parameter_schema).validate(parameters)
    except jsonschema.ValidationError as exc:
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, "parameters do not match target schema") from exc
    return parameters


def _accepted_from_row(row):
    return DastStartAccepted(run_id=row[0], correlation_id=row[1])


def _start_background(target, args):
    threading.Thread(target=target, args=args, daemon=True).start()


def admit_run(runtime, *, integrator, command):
    # Admission row and event share one timestamp.
    now = runtime.now()
    spec, _capability, parameters = _load_capability(runtime, command)
    # Static inventory gets its tier from the selected stand.
    try:
        tier = targets_mod.integration_dynamic_config(spec).tier
    except targets_mod.TargetCapabilityError:
        tier = ""
    environment = (
        RetestService(runtime, command.target_id, spec).environment(command.retest, parameters)
        if command.retest else None
    )
    digest = _request_digest(command)
    run_id = secrets.token_hex(16)
    conn = runtime.history_db.connect()
    reservation = None
    try:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute(
            "SELECT run_id, correlation_id, request_digest FROM integration_runs "
            "WHERE integrator_id=? AND idempotency_key=?",
            (integrator["id"], command.idempotency_key),
        ).fetchone()
        if existing:
            conn.rollback()
            if existing[2] != digest:
                raise DastContractError(
                    ContractErrorCode.IDEMPOTENCY_CONFLICT,
                    "idempotency key was already used for a different request",
                )
            return AdmissionResult(_accepted_from_row(existing), created=False)
        active_count = conn.execute(
            f"SELECT COUNT(*) FROM integration_runs WHERE status IN ({','.join('?' * len(IN_FLIGHT_STATES))})",  # noqa: S608
            tuple(state.value for state in IN_FLIGHT_STATES),
        ).fetchone()[0]
        if active_count >= runtime.max_concurrent_runs:
            conn.rollback()
            raise DastContractError(ContractErrorCode.CAPACITY_BUSY, "DAST capacity is busy", retryable=True)
        try:
            reservation = supervisor_mod.reserve_v2_run(
                run_id,
                integrator_public_id=integrator["token_public_id"],
                target=command.target_id,
                history_dir=runtime.layout.history_dir,
                source_mirrors=_source_mirrors_for_spec(runtime, spec),
            )
        except supervisor_mod.RunLockHeld as exc:
            conn.rollback()
            raise DastContractError(ContractErrorCode.CAPACITY_BUSY, "DAST capacity is busy", retryable=True) from exc
        history_store_mod.insert_integration_run(
            conn,
            run_id,
            integrator_public_id=integrator["token_public_id"],
            integrator_id=integrator["id"],
            target=command.target_id,
            # Denormalized operator columns; JSON payloads remain authoritative.
            tier=environment.tier if environment else tier,
            depth=RunType.RETEST.value if environment else str(parameters.get("depth") or ""),
            status=DastRunState.ACCEPTED.value,
            contract_version=CONTRACT_VERSION,
            idempotency_key=command.idempotency_key,
            request_digest=digest,
            correlation_id=command.correlation_id,
            capability_revision=command.capability_revision,
            trigger_json=json.dumps(
                optional_trigger_wire(command.trigger),
                sort_keys=True,
            ),
            parameters_json=json.dumps(parameters, sort_keys=True),
            created_at=now,
            updated_at=now,
        )
        _event(
            conn,
            run_id=run_id,
            correlation_id=command.correlation_id,
            now=now,
            level=EventLevel.INFO,
            code=RunEventCode.RUN_ACCEPTED,
            message="run admitted and provider capacity reserved",
        )
        conn.commit()
        observability.get_logger().bind(run_id=run_id).info(
            f"run.{DastRunState.ACCEPTED.value}",
            code=RunEventCode.RUN_ACCEPTED.value,
            target=command.target_id,
            integrator=integrator["token_public_id"],
            correlation_id=command.correlation_id,
        )
    except Exception:
        if conn.in_transaction:
            conn.rollback()
        if reservation is not None:
            supervisor_mod.fail_reserved_v2_run(run_id)
        raise
    finally:
        conn.close()

    _start_background(_execute_admitted_run, (
        runtime, integrator, command, spec, parameters, run_id, environment))
    return AdmissionResult(DastStartAccepted(run_id=run_id, correlation_id=command.correlation_id), created=True)


def _resolved_mirrors(runtime, spec):
    """This spec's repository keys mapped to the mirror directories they resolve to, under the root."""
    root = Path(runtime.layout.instance_root).resolve()
    repositories = {}
    for key, relative in (spec.repos or {}).items():
        try:
            candidate = Path(layout_mod.target_repo_dir(str(root), {str(key): str(relative)}, str(key))).resolve()
        except layout_mod.SourceLocationRefused:
            # Out-of-root locations cannot participate in stand ranking.
            continue
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        repositories[str(key)] = candidate
    return repositories


def _source_mirrors_for_spec(runtime, spec):
    """Return distinct mirror directories claimed by a run of this spec."""
    return frozenset(str(path) for path in _resolved_mirrors(runtime, spec).values())


def _history_for_spec(runtime, spec):
    return LocalGitHistory(_resolved_mirrors(runtime, spec))


def _set_state(runtime, run_id, correlation_id, state, *, code, message, **fields):
    conn = runtime.history_db.connect()
    try:
        history_store_mod.update_integration_run(conn, run_id, status=state.value, now=runtime.now(), **fields)
        _event(
            conn,
            run_id=run_id,
            correlation_id=correlation_id,
            now=runtime.now(),
            level=EventLevel.ERROR if state == DastRunState.FAILED else EventLevel.INFO,
            code=code,
            message=message,
        )
        conn.commit()
    finally:
        conn.close()
    # Publish the operator view only after the integrator transaction commits.
    logger = observability.get_logger().bind(run_id=run_id)
    emit = logger.error if state == DastRunState.FAILED else logger.info
    emit(f"run.{state.value}", code=code, message=message, correlation_id=correlation_id)
    if state.terminal:
        metrics_mod.record_run_outcome(state.value)


def _record_stream_event(runtime, run_id, correlation_id, line, redactor):
    """Publish a bounded supervisor line with its declared level and minted tokens redacted."""
    level, text = stream_log_mod.parse_line(line)
    # Redacted before it is bounded: a token cut short of its end matches neither a stored digest nor an
    # exact value, so clipping first publishes the surviving fragment of a live secret.
    message = redactor(text)[:4096]
    conn = runtime.history_db.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        _event(
            conn,
            run_id=run_id,
            correlation_id=correlation_id,
            now=runtime.now(),
            level=level,
            code=RunEventCode.SUPERVISOR_LOG,
            message=message,
        )
        conn.commit()
    finally:
        conn.close()
    # Integrator-visible stream lines stay at debug in the host journal.
    observability.get_logger().bind(run_id=run_id).debug("run.supervisor.log", message=message)


def _run_snapshot(runtime, run_id):
    conn = runtime.history_db.connect()
    try:
        row = conn.execute(
            "SELECT status, selection_json, trigger_resolution_json, source_commits_before_json, "
            "error_code, integrator_id, integrator_public_id, target, trigger_json, "
            "parameters_json, correlation_id, stop_requested "
            "FROM integration_runs WHERE run_id=? AND contract_version=?",
            (run_id, CONTRACT_VERSION),
        ).fetchone()
        if row is None:
            return None
        keys = (
            "status",
            "selection_json",
            "trigger_resolution_json",
            "source_commits_before_json",
            "error_code",
            "integrator_id",
            "integrator_public_id",
            "target",
            "trigger_json",
            "parameters_json",
            "correlation_id",
            "stop_requested",
        )
        return dict(zip(keys, row, strict=True))
    finally:
        conn.close()


def _trigger_resolution_from_json(value):
    if not value:
        return None
    data = json.loads(value)
    # Dynamic runs store a marker ({"resolution": "dynamic", "trigger": {...}}) here, not a real
    # DastTriggerResolution — the stand is resolved live by the scan session, not gateway-side.
    # Treat anything without the resolution fields as "no gateway-side resolution" (None).
    if not isinstance(data, dict) or "type" not in data or "resolved_commit" not in data:
        return None
    return DastTriggerResolution(
        type=data["type"],
        ref=data["ref"],
        resolved_commit=data["resolved_commit"],
        resolved_at=data["resolved_at"],
    )


def _fail_run(runtime, run_id, correlation_id, error, *, release_capacity=True):
    code = error.code if isinstance(error, DastContractError) else ContractErrorCode.INTERNAL_ERROR
    message = error.message if isinstance(error, DastContractError) else "provider execution failed"
    row = _run_snapshot(runtime, run_id)
    selection = json.loads(row["selection_json"]) if row and row["selection_json"] else {}
    source_commits = json.loads(row["source_commits_before_json"]) if row and row["source_commits_before_json"] else {}
    trigger_resolution = _trigger_resolution_from_json(row["trigger_resolution_json"]) if row else None
    result = DastTerminalResult(
        run_id=run_id,
        status=DastRunState.FAILED,
        selection=selection,
        source_commits=source_commits,
        report={"findings": []},
        trigger_resolution=trigger_resolution,
        audit={"correlation_id": correlation_id, "source_verified": False, "error_code": code.value},
    )
    _set_state(
        runtime,
        run_id,
        correlation_id,
        DastRunState.FAILED,
        code=code.value,
        message=message,
        error_code=code.value,
        error_detail=message,
        terminal_result_json=json.dumps(result.to_wire(), sort_keys=True),
    )
    if release_capacity:
        supervisor_mod.fail_reserved_v2_run(run_id)


class StandResolution(StrEnum):
    """The selected stand and the authority that selected it."""

    #: Hand-listed inventory: the gateway picked the winner from the spec's own `stands`, so there is a
    #: pre-selection to drift-check against at finalize.
    GATEWAY_SELECTED = "gateway-selected"
    #: Dynamic inventory: the host-side scan session resolved the stand live against the trigger ref, so the
    #: commits come from the audited report.
    RESOLVED_LIVE = "resolved-live"
    #: The scenario declares no stands at all, so there is nothing to select and no commit to record. The
    #: perimeter scenario is the instance: what it tests is discovered per run and changes in DNS.
    NONE = "none"


def _stand_resolution_for(spec):
    """Return no selection, live resolution, or gateway selection from scenario requirements and inventory."""
    launch = scenarios_registry_mod.launch_requirements_for(spec.to_dict())
    if not targets_mod.enters_stand_selection(
        spec, requires_declared_stands=launch.requires_declared_stands()
    ):
        return StandResolution.NONE
    if targets_mod.integration_inventory_mode(spec) is targets_mod.StandInventorySource.DYNAMIC:
        return StandResolution.RESOLVED_LIVE
    return StandResolution.GATEWAY_SELECTED


def _standless_selection_record(environment=None):
    """Return an explicit terminal selection record for a run no stand is selected for."""
    named = environment is not None and environment.tier
    return {
        "mode": str(StandResolution.NONE),
        "note": f"the re-test was requested on {environment.tier}" if named else
        "this scenario declares no stands; what the run tests is resolved by the scenario itself",
    }


def _dynamic_selection_record(cfg):
    """Return the gateway placeholder for stand resolution delegated to the host session."""
    return {
        "mode": str(targets_mod.StandInventorySource.DYNAMIC),
        "resolver": str(cfg.resolver),
        "tier": cfg.tier,
        "commit_repo": cfg.commit_repo,
        "note": "stand + deployed commit resolved live by the scan session against the trigger ref",
    }


def _execute_admitted_run(runtime, integrator, command, spec, parameters, run_id, environment=None):
    return _execute_request(
        ExecutionRequest(
            runtime,
            integrator,
            command,
            spec,
            parameters,
            run_id,
            environment,
        )
    )


def _execute_request(request: ExecutionRequest):
    return execution_service_mod.execute(
        request,
        execution_service_mod.ExecutionOperations(
            StandResolution,
            _set_state,
            _stand_resolution_for,
            _standless_selection_record,
            _dynamic_selection_record,
            _history_for_spec,
            _run_snapshot,
            _record_stream_event,
            _terminal_callback,
            _fail_run,
        ),
    )


def _read_report(
    runtime,
    run_id,
    *,
    expected_source_commits=None,
    terminal_status="",
    source_verified=False,
):
    runs_dir = runtime.layout.runs_dir
    path = run_folder.run_file(runs_dir, run_id, aist_export_mod.REPORT_FILENAME)
    if not os.path.exists(path):
        raise DastContractError(ContractErrorCode.REPORT_MISSING, "validated report is missing")
    if os.path.getsize(path) > MAX_REPORT_BYTES:
        raise DastContractError(ContractErrorCode.RESPONSE_TOO_LARGE, "report exceeds size limit")
    try:
        with open(path, encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise DastContractError(ContractErrorCode.REPORT_INVALID, "report is not valid JSON") from exc
    if aist_export_mod.envelope_findings(report) is None:
        raise DastContractError(ContractErrorCode.REPORT_INVALID, "report envelope is invalid")
    metadata = report.get("dast_run_metadata")
    if not isinstance(metadata, dict):
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "report audit metadata is missing")
    source_commits = metadata.get("source_commits")
    # expected_source_commits is None for dynamic runs (no gateway-side pre-selection to compare
    # against — the scan session resolved the stand live and its own source-pin gate asserted it).
    if expected_source_commits is not None:
        # Both sides on the basis that travels. A report publishes the declared repository keys only,
        # so a stand pinning a repository the integration does not declare would mismatch on a
        # difference the report cannot express — failing a run whose selected commits never moved.
        declared = aist_export_mod.declared_repository_keys(runs_dir, run_id)
        expected = (
            aist_export_mod.RunMetadata(
                run_id=run_id, source_commits=expected_source_commits
            ).published_source_commits(declared)
            if declared
            else expected_source_commits
        )
        if source_commits != expected:
            raise DastContractError(
                ContractErrorCode.SOURCE_DRIFT, "report source commits do not match selected stand"
            )
    validation = aist_export_mod.validate_report(
        report, terminal_status=terminal_status, source_verified=source_verified
    )
    if not validation.valid:
        raise DastContractError(
            ContractErrorCode.REPORT_INVALID,
            "report quality is invalid: " + "; ".join(validation.errors),
        )
    state_path = run_folder.run_state_file(runs_dir, run_id)
    try:
        with open(state_path, encoding="utf-8") as handle:
            run_state = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "run audit state is missing") from exc
    if not terminal_status and run_state.get("audit_done") is not True:
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "run audit is incomplete")
    return report


def _terminal_message(runtime, run_id, state, report, failure):
    """Render terminal outcome, failure, verdict tally, and how many findings or re-test answers were delivered."""
    tally = check_publication.projected_recorded_results(runtime.layout.runs_dir, run_id).counts_by_status()
    parts = [f"run {state.value}"]
    if failure:
        parts.append(failure)
    if tally:
        parts.append("verdicts " + ", ".join(f"{count} {status}" for status, count in sorted(tally.items())))
    delivered = len(aist_export_mod.envelope_findings(report) or ())
    answered = report.get("retests")
    if answered is None:
        parts.append(f"{delivered} finding{'' if delivered == 1 else 's'} reported")
    else:
        parts.append(f"{len(answered)} re-test{'' if len(answered) == 1 else 's'} answered")
    return " — ".join(parts)


def _stand_drift(runtime, target_id, selection):
    """Why the selected stand drifted during the scan (`StandSelection.drift`), or `""`."""
    return selection.drift(targets_mod.integration_stand_candidates(runtime.load_spec(target_id)),
                           moment="during the scan")


def _finalize_run(
    runtime,
    run_id,
    correlation_id,
    target_id,
    selection,
    process_status,
    *,
    stand_resolution=StandResolution.GATEWAY_SELECTED,
):
    return _finalize_request(
        FinalizationRequest(
            runtime,
            run_id,
            correlation_id,
            target_id,
            selection,
            process_status,
            stand_resolution,
        )
    )


def _finalize_request(request: FinalizationRequest):
    """Persist one projected engine-owned terminal decision."""
    projection = _project_terminal_result(request)
    runtime = request.runtime
    run_id = request.run_id
    correlation_id = request.correlation_id
    result = DastTerminalResult(
        run_id=run_id,
        status=projection.state,
        selection=projection.selection,
        source_commits=projection.source_commits,
        report=projection.report,
        trigger_resolution=projection.trigger_resolution,
        audit={
            "correlation_id": correlation_id,
            "source_verified": projection.source_verified and projection.error_code is None,
        },
    )
    _set_state(
        runtime,
        run_id,
        correlation_id,
        projection.state,
        code=projection.error_code.value if projection.error_code else RunEventCode.RUN_TERMINAL.value,
        message=_terminal_message(
            runtime,
            run_id,
            projection.state,
            projection.report,
            projection.failure,
        ),
        source_commits_after_json=json.dumps(projection.source_commits, sort_keys=True),
        terminal_result_json=json.dumps(result.to_wire(), sort_keys=True),
        error_code=projection.error_code.value if projection.error_code else None,
        error_detail=projection.failure if projection.error_code else None,
    )
    return projection.state


def _project_terminal_result(request: FinalizationRequest) -> TerminalProjection:
    """Validate engine outcome and report data without publishing gateway state."""
    return finalization_service_mod.project(
        request,
        finalization_service_mod.FinalizationOperations(
            StandResolution,
            TerminalProjection,
            _read_report,
            _stand_drift,
            ranked_selection,
        ),
    )


def _terminal_callback(
    runtime,
    run_id,
    correlation_id,
    target_id,
    selection,
    process_status,
    *,
    stand_resolution=StandResolution.GATEWAY_SELECTED,
):
    """Finalize without raising to the supervisor; serialize unexpected failures through ``_fail_run``."""
    try:
        return _finalize_run(
            runtime,
            run_id,
            correlation_id,
            target_id,
            selection,
            process_status,
            stand_resolution=stand_resolution,
        )
    except Exception as error:
        _fail_run(runtime, run_id, correlation_id, error, release_capacity=False)
        return DastRunState.FAILED


def _stored_selection(row):
    """The selection a run was started with, rebuilt from its row, and the authority that made it."""
    record = json.loads(row["selection_json"]) if row["selection_json"] else {}
    if record.get("mode") == StandResolution.NONE:
        return StandResolution.NONE, record
    if record.get("mode") == targets_mod.StandInventorySource.DYNAMIC:
        return StandResolution.RESOLVED_LIVE, record
    return StandResolution.GATEWAY_SELECTED, StandSelection.from_wire(
        record,
        source_commits=json.loads(row["source_commits_before_json"]) if row["source_commits_before_json"] else {},
        trigger_resolution=_trigger_resolution_from_json(row["trigger_resolution_json"]),
    )


def _reconciled_terminal_callback(runtime, run_id):
    """The terminal callback a restarted gateway gives a run a previous worker started: the one that
    start installed, over the selection stored for it. None for a run with no stored selection to
    finalize against, which then settles to the lifecycle its engine recorded."""
    row = _run_snapshot(runtime, run_id)
    if row is None or not row["selection_json"]:
        return None
    resolution, selection = _stored_selection(row)
    return functools.partial(
        _terminal_callback, runtime, run_id, row["correlation_id"], row["target"], selection,
        stand_resolution=resolution,
    )


def _fail_unreconcilable(runtime, run_id, reason):
    """Fail a run a restarted gateway cannot carry on with, saying why."""
    row = _run_snapshot(runtime, run_id)
    _fail_run(
        runtime,
        run_id,
        row["correlation_id"] if row else "",
        DastContractError(ContractErrorCode.INTERNAL_ERROR, reason),
        release_capacity=False,
    )


def reconcile_on_startup(runtime):
    """Rebuild the run registry from every run a previous worker left in flight, each settled by the
    finalization its own start installed; a run never handed to the host runner is failed."""
    supervisor_mod.reconcile_on_startup(
        runs_dir=runtime.layout.runs_dir,
        history_dir=runtime.layout.history_dir,
        history_db=runtime.history_db,
        now=runtime.now,
        reports_dir=runtime.layout.reports_dir,
        terminal_callback_for=functools.partial(_reconciled_terminal_callback, runtime),
        fail_unreconcilable=functools.partial(_fail_unreconcilable, runtime),
    )


def _owned_row(history_db, *, integrator_id, run_id):
    return query_service_mod.owned_row(
        history_db,
        integrator_id=integrator_id,
        run_id=run_id,
    )


def get_run_status(history_db, *, integrator_id, run_id):
    return query_service_mod.get_run_status(
        history_db,
        integrator_id=integrator_id,
        run_id=run_id,
    )


def get_log_page(history_db, *, integrator_id, run_id, cursor, limit):
    return query_service_mod.get_log_page(
        history_db,
        integrator_id=integrator_id,
        run_id=run_id,
        cursor=cursor,
        limit=limit,
        max_limit=MAX_LOG_LIMIT,
    )


def get_terminal_result(history_db, *, integrator_id, run_id):
    return query_service_mod.get_terminal_result(
        history_db,
        integrator_id=integrator_id,
        run_id=run_id,
    )


def request_stop(runtime, *, integrator_id, run_id):
    return query_service_mod.request_stop(
        runtime,
        integrator_id=integrator_id,
        run_id=run_id,
        supervisor=supervisor_mod,
        set_state=_set_state,
    )


def error_envelope(error, *, correlation_id=None):
    if isinstance(error, DastContractError):
        return DastErrorEnvelope(
            error.code, error.message, error.retryable, correlation_id,
            field=error.field, allowed=error.allowed,
        )
    return DastErrorEnvelope(ContractErrorCode.INTERNAL_ERROR, "internal provider error", False, correlation_id)
