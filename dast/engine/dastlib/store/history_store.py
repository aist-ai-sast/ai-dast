"""Persistence operations for run history."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass

from dastlib.integration_contract import IN_FLIGHT_STATES


@dataclass(frozen=True)
class HistoryDatabase:
    """Database path and matching connection factory."""

    path: str
    open_connection: Callable

    def exists(self):
        return os.path.exists(self.path)

    def connect(self):
        return self.open_connection()


# table -> the only module allowed to write it.
TABLE_OWNERS = {
    # Rebuilt projections owned by indexing.
    "activity": "store.indexing",
    "artifact_records": "store.indexing",
    "check_results": "store.indexing",
    "code_changes": "store.indexing",
    "decision_traces": "store.indexing",
    "endpoint_changes": "store.indexing",
    "endpoints": "store.indexing",
    "finding_status": "store.indexing",
    "findings": "store.indexing",
    "mitigation_changes": "store.indexing",
    "mitigations": "store.indexing",
    "plan_rows": "store.indexing",
    "run_context": "store.indexing",
    "run_queue_items": "store.indexing",
    "run_source_heads": "store.indexing",
    "run_state_index": "store.indexing",
    "runs": "store.indexing",
    "test_plan": "store.indexing",
    "workflow_launch_authority": "workflow.launch_authority",
    # Board state.
    "triage": "triage.board",
    "triage_findings": "triage.board",
    "triage_statuses": "triage.status_store",
    "triage_migrations": "triage.status_store",
    "triage_users": "triage.accounts",
    # Gateway state.
    "integrators": "gateway.integrators",
    "integration_run_events": "gateway.admission",
    "integration_queue_reads": "gateway.queue_reads",
    "integration_runs": "store.history_store",
    "retracted_findings": "findings.mutation_runtime",
    "perimeter_assets": "scenarios.network.selection",
    "check_backlog": "run.check_backlog",
    "schema_migrations": "store.db_schema",
}

# Optional columns accepted by ``insert_integration_run``, in SQL write order.
INSERTABLE_RUN_COLUMNS = (
    "integrator_public_id",
    "integrator_id",
    "target",
    "tier",
    "depth",
    "status",
    "contract_version",
    "idempotency_key",
    "request_digest",
    "correlation_id",
    "capability_revision",
    "trigger_json",
    "parameters_json",
    "created_at",
    "updated_at",
)

# Allowlist for dynamically assembled update columns.
UPDATABLE_RUN_COLUMNS = frozenset(
    {
        "error_code",
        "error_detail",
        "selection_json",
        "source_commits_after_json",
        "source_commits_before_json",
        "stop_requested",
        "terminal_result_json",
        "trigger_resolution_json",
    }
)


def insert_integration_run(conn, run_id, **columns):
    """Record an admitted integration run. Raises on a column this table does not have."""
    unknown_columns = set(columns) - set(INSERTABLE_RUN_COLUMNS)
    if unknown_columns:
        raise ValueError(f"unsupported integration run columns: {sorted(unknown_columns)}")
    names = ["run_id"] + [name for name in INSERTABLE_RUN_COLUMNS if name in columns]
    values = [run_id] + [columns[name] for name in names[1:]]
    conn.execute(
        f"INSERT INTO integration_runs ({', '.join(names)}) VALUES ({', '.join('?' * len(names))})",  # noqa: S608
        values,
    )


def update_integration_run(conn, run_id, *, status, now, **fields):
    """Move a run to `status` at `now`, setting any further columns given. Raises on an unlisted field.

    Returns whether it moved: a run that ended is never returned to a state in flight.
    """
    unknown_fields = set(fields) - UPDATABLE_RUN_COLUMNS
    if unknown_fields:
        raise ValueError(f"unsupported integration run fields: {sorted(unknown_fields)}")
    assignments = ["status=?", "updated_at=?"]
    values = [status, now]
    for name, value in fields.items():
        assignments.append(f"{name}=?")
        values.append(value)
    values.append(run_id)
    condition = "run_id=?"
    if status in IN_FLIGHT_STATES:
        condition += f" AND status IN ({', '.join('?' for _ in IN_FLIGHT_STATES)})"
        values.extend(IN_FLIGHT_STATES)
    return conn.execute(
        f"UPDATE integration_runs SET {', '.join(assignments)} WHERE {condition}", values).rowcount > 0  # noqa: S608
