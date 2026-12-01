"""Owned integration-run status, log, result, and stop queries."""

from __future__ import annotations

import json

from dastlib.integration_contract import (
    ContractErrorCode,
    DastContractError,
    DastLogEvent,
    DastLogPage,
    DastRunState,
    DastRunStatus,
    RunEventCode,
)


def owned_row(history_db, *, integrator_id, run_id):
    conn = history_db.connect()
    try:
        return conn.execute(
            "SELECT run_id, correlation_id, status, selection_json, error_code, terminal_result_json, target "
            "FROM integration_runs WHERE run_id=? AND integrator_id=?",
            (run_id, integrator_id),
        ).fetchone()
    finally:
        conn.close()


def get_run_status(history_db, *, integrator_id, run_id):
    row = owned_row(history_db, integrator_id=integrator_id, run_id=run_id)
    if not row:
        raise DastContractError(ContractErrorCode.UNKNOWN_RUN, "unknown run")
    selection = json.loads(row[3]) if row[3] else None
    error_code = ContractErrorCode(row[4]) if row[4] else None
    state = DastRunState(row[2])
    return DastRunStatus(
        run_id=row[0],
        correlation_id=row[1],
        status=state,
        selection=selection,
        error_code=error_code,
        result_ready=bool(row[5]) and state.terminal,
    )


def get_log_page(history_db, *, integrator_id, run_id, cursor, limit, max_limit):
    if cursor < 0 or limit < 1 or limit > max_limit:
        raise DastContractError(ContractErrorCode.INVALID_REQUEST, "invalid log cursor or limit")
    if owned_row(history_db, integrator_id=integrator_id, run_id=run_id) is None:
        raise DastContractError(ContractErrorCode.UNKNOWN_RUN, "unknown run")
    conn = history_db.connect()
    try:
        rows = conn.execute(
            "SELECT event_id, level, message, ts FROM integration_run_events "
            "WHERE run_id=? AND event_id>=? ORDER BY event_id LIMIT ?",
            (run_id, cursor, limit + 1),
        ).fetchall()
    finally:
        conn.close()
    has_more = len(rows) > limit
    rows = rows[:limit]
    events = tuple(DastLogEvent(event_id=row[0], level=row[1], message=row[2], timestamp=row[3]) for row in rows)
    next_cursor = rows[-1][0] + 1 if rows else cursor
    return DastLogPage(events=events, next_cursor=next_cursor, has_more=has_more)


def get_terminal_result(history_db, *, integrator_id, run_id):
    row = owned_row(history_db, integrator_id=integrator_id, run_id=run_id)
    if not row:
        raise DastContractError(ContractErrorCode.UNKNOWN_RUN, "unknown run")
    state = DastRunState(row[2])
    if not state.terminal or not row[5]:
        raise DastContractError(ContractErrorCode.RUN_NOT_TERMINAL, "run is not terminal", retryable=True)
    return json.loads(row[5])


def request_stop(runtime, *, integrator_id, run_id, supervisor, set_state):
    status = get_run_status(runtime.history_db, integrator_id=integrator_id, run_id=run_id)
    if status.status.terminal:
        return status, False
    supervisor.request_stop(run_id, runs_dir=runtime.layout.runs_dir)
    set_state(
        runtime,
        run_id,
        status.correlation_id,
        DastRunState.STOP_REQUESTED,
        code=RunEventCode.STOP_REQUESTED,
        message="cooperative stop requested",
        stop_requested=1,
    )
    handle = supervisor.get_handle(run_id)
    if handle is not None:
        with handle.lock:
            handle.status = DastRunState.STOP_REQUESTED
    return get_run_status(runtime.history_db, integrator_id=integrator_id, run_id=run_id), True
