"""The gateway's own record of a run: its state, its events and the result an integrator reads."""

from __future__ import annotations

import json
from dataclasses import dataclass, fields

from dastlib import observability
from dastlib.domain.workflow_models import EventLevel
from dastlib.gateway import stream_log as stream_log_mod
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    IN_FLIGHT_STATES,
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


def set_state(runtime, run_id, correlation_id, state, *, code, message, **fields) -> bool:
    """Move the run and announce it. False, and nothing announced, when an ended run would return to flight."""
    conn = runtime.history_db.connect()
    try:
        moved = history_store_mod.update_integration_run(
            conn, run_id, status=state.value, now=runtime.now(), **fields)
        if not moved and state in IN_FLIGHT_STATES:
            return False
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
    return True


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


@dataclass(frozen=True, slots=True)
class StoredRun:
    """The columns of a run's row that starting and settling it read."""

    status: str
    target: str
    correlation_id: str
    error_code: str | None
    selection_json: str | None
    source_commits_before_json: str | None
    trigger_resolution_json: str | None

    @property
    def selection(self) -> dict:
        return json.loads(self.selection_json) if self.selection_json else {}

    @property
    def source_commits_before(self) -> dict:
        return json.loads(self.source_commits_before_json) if self.source_commits_before_json else {}

    @property
    def trigger_resolution(self) -> DastTriggerResolution | None:
        """The commit the gateway resolved, or `None` where the host's scan session resolves it and the column
        holds only a marker naming the trigger."""
        data = json.loads(self.trigger_resolution_json) if self.trigger_resolution_json else None
        if not isinstance(data, dict) or "type" not in data or "resolved_commit" not in data:
            return None
        return DastTriggerResolution(
            type=data["type"],
            ref=data["ref"],
            resolved_commit=data["resolved_commit"],
            resolved_at=data["resolved_at"],
        )


def stored_run(runtime, run_id) -> StoredRun | None:
    columns = ", ".join(field.name for field in fields(StoredRun))
    conn = runtime.history_db.connect()
    try:
        row = conn.execute(
            f"SELECT {columns} FROM integration_runs WHERE run_id=? AND contract_version=?",  # noqa: S608
            (run_id, CONTRACT_VERSION),
        ).fetchone()
    finally:
        conn.close()
    return StoredRun(*row) if row is not None else None


def fail_run(runtime, run_id, correlation_id, error):
    code = error.code if isinstance(error, DastContractError) else ContractErrorCode.INTERNAL_ERROR
    message = error.message if isinstance(error, DastContractError) else "provider execution failed"
    run = stored_run(runtime, run_id)
    result = DastTerminalResult(
        run_id=run_id,
        status=DastRunState.FAILED,
        selection=run.selection if run else {},
        source_commits=run.source_commits_before if run else {},
        report={"findings": []},
        trigger_resolution=run.trigger_resolution if run else None,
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
