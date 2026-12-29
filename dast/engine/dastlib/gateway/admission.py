"""Admit a v2 run, and answer an integrator about the runs it owns."""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass

import jsonschema

from dastlib import observability
from dastlib.domain.plan_models import RunType
from dastlib.domain.workflow_models import EventLevel
from dastlib.gateway import (
    query_service as query_service_mod,
    run_records as run_records_mod,
    supervisor as supervisor_mod,
)
from dastlib.gateway.execution_service import ExecutionRequest, execute
from dastlib.gateway.retest_service import RetestService
from dastlib.gateway.stand_resolution import source_mirrors_for_spec
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    IN_FLIGHT_STATES,
    ContractErrorCode,
    DastContractError,
    DastErrorEnvelope,
    DastRunState,
    DastStartAccepted,
    RunEventCode,
    optional_trigger_wire,
)
from dastlib.layout import ProjectLayout
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.store import history_store as history_store_mod

MAX_LOG_LIMIT = 500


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


def _request_digest(command):
    return hashlib.sha256(command.canonical_body().encode()).hexdigest()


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
    if capability is None or not spec.allows_integration_scenario(targets_mod.IntegrationScenario.AUTONOMOUS):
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
                source_mirrors=source_mirrors_for_spec(runtime, spec),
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
        run_records_mod.record_event(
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

    _start_background(
        execute, (ExecutionRequest(runtime, integrator, command, spec, parameters, run_id, environment),))
    return AdmissionResult(DastStartAccepted(run_id=run_id, correlation_id=command.correlation_id), created=True)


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
        set_state=run_records_mod.set_state,
    )


def error_envelope(error, *, correlation_id=None):
    if isinstance(error, DastContractError):
        return DastErrorEnvelope(
            error.code, error.message, error.retryable, correlation_id,
            field=error.field, allowed=error.allowed,
        )
    return DastErrorEnvelope(ContractErrorCode.INTERNAL_ERROR, "internal provider error", False, correlation_id)
