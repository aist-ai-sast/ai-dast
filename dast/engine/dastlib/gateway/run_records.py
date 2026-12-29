"""The gateway's own record of a run: its state, its events and the result an integrator reads."""

from __future__ import annotations

import json

from dastlib import observability
from dastlib.domain.workflow_models import EventLevel
from dastlib.gateway import stream_log as stream_log_mod, supervisor as supervisor_mod
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    ContractErrorCode,
    DastContractError,
    DastRunState,
    DastTerminalResult,
    DastTriggerResolution,
    RunEventCode,
)
from dastlib.observability import metrics as metrics_mod
from dastlib.store import history_store as history_store_mod


def record_event(conn, *, run_id, correlation_id, now, level, code, message):
    row = conn.execute(
        "SELECT COALESCE(MAX(event_id), -1) + 1 FROM integration_run_events WHERE run_id=?",
        (run_id,),
    ).fetchone()
    conn.execute(
        "INSERT INTO integration_run_events "
        "(run_id, event_id, ts, level, code, message, correlation_id) VALUES (?,?,?,?,?,?,?)",
        (run_id, int(row[0]), now, level, code, message, correlation_id),
    )


def set_state(runtime, run_id, correlation_id, state, *, code, message, **fields):
    conn = runtime.history_db.connect()
    try:
        history_store_mod.update_integration_run(conn, run_id, status=state.value, now=runtime.now(), **fields)
        record_event(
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


def record_stream_event(runtime, run_id, correlation_id, line, redactor):
    """Publish a bounded supervisor line with its declared level and minted tokens redacted."""
    level, text = stream_log_mod.parse_line(line)
    # Redacted before it is bounded: a token cut short of its end matches neither a stored digest nor an
    # exact value, so clipping first publishes the surviving fragment of a live secret.
    message = redactor(text)[:4096]
    conn = runtime.history_db.connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        record_event(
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


def run_snapshot(runtime, run_id):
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


def trigger_resolution_from_json(value):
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


def fail_run(runtime, run_id, correlation_id, error, *, release_capacity=True):
    code = error.code if isinstance(error, DastContractError) else ContractErrorCode.INTERNAL_ERROR
    message = error.message if isinstance(error, DastContractError) else "provider execution failed"
    row = run_snapshot(runtime, run_id)
    selection = json.loads(row["selection_json"]) if row and row["selection_json"] else {}
    source_commits = json.loads(row["source_commits_before_json"]) if row and row["source_commits_before_json"] else {}
    trigger_resolution = trigger_resolution_from_json(row["trigger_resolution_json"]) if row else None
    result = DastTerminalResult(
        run_id=run_id,
        status=DastRunState.FAILED,
        selection=selection,
        source_commits=source_commits,
        report={"findings": []},
        trigger_resolution=trigger_resolution,
        audit={"correlation_id": correlation_id, "source_verified": False, "error_code": code.value},
    )
    set_state(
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
