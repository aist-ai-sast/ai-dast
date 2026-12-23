"""Results an earlier engine accepted and had not yet published, read as the current contracts state them.

A result is accepted before it is published, so an engine updated in between publishes one written to the
earlier schema. Only that replay reads these shapes; a session is always held to the current one.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from dastlib.domain import runbook_legacy
from dastlib.domain.resource_vocabulary import ResourceKind, ResourceStatus
from dastlib.domain.workflow_models import AgentContractName, AgentOutcome

#: Host facts a closer once had to copy onto the record and onto each of its rows.
_CLEANUP_ENVELOPE = {"version", "run_id", "job_id", "attempt"}
_CLEANUP_COPIES = {"resource_id", "kind", "created_this_run"}


def current_result(contract_name: str, result: Any, *, unrecorded_dependencies: Iterable[str] = ()) -> Any:
    """`result` as the current contract states it.

    `unrecorded_dependencies` are the declared ones the run's stored record does not hold. A finished
    preparation that names one neither there nor here gets a `degraded` row for it."""
    payload = result.get("payload") if isinstance(result, Mapping) else None
    if not isinstance(payload, Mapping):
        return result
    if contract_name == AgentContractName.ACCOUNT_PROVISION and "accounts" in payload:
        return {**result, "payload": _account_payload(payload)}
    if contract_name == AgentContractName.ENVIRONMENT_PREPARATION and result.get("outcome") == AgentOutcome.COMPLETED:
        return {**result, "payload": {
            **payload, "runbook": _with_dependencies(payload.get("runbook"), unrecorded_dependencies)}}
    if contract_name == AgentContractName.CLOSE and isinstance(payload.get("cleanup"), Mapping):
        return {**result, "payload": {**payload, "cleanup": _cleanup(payload["cleanup"])}}
    return result


def _account_payload(payload):
    """One row per account: its availability was once stated in a list beside the runbook."""
    runbook = dict(runbook_legacy.current_shape(payload.get("runbook") or {}))
    rows = [dict(row) for row in runbook.get("resources") or [] if isinstance(row, Mapping)]
    by_name = {row.get("resource"): row for row in rows}
    for account in payload["accounts"] or []:
        ref = account["ref"]
        if ref not in by_name:
            by_name[ref] = {"resource": ref}
            rows.append(by_name[ref])
        available = account.get("status") == "available"
        by_name[ref].update(
            kind=ResourceKind.ACCOUNT,
            status=ResourceStatus.READY if available else ResourceStatus.UNAVAILABLE,
            # The row's own detail may state why it was unavailable, which this list then overruled.
            detail=account.get("detail") or ("" if available else by_name[ref].get("detail") or ""),
            evidence_seqs=account.get("evidence_seqs") or [],
        )
    return {"runbook": {**runbook, "resources": rows}}


def _with_dependencies(runbook, names):
    runbook = dict(runbook_legacy.current_shape(runbook or {}))
    rows = [dict(row) if isinstance(row, Mapping) else row for row in runbook.get("resources") or []]
    by_name = {str(row.get("resource")): row for row in rows if isinstance(row, dict)}
    for name in names:
        if name in by_name:
            by_name[name]["kind"] = ResourceKind.DEPENDENCY
        else:
            rows.append({
                "resource": name, "kind": ResourceKind.DEPENDENCY, "status": ResourceStatus.DEGRADED,
                "detail": "the accepted preparation recorded nothing under this name",
            })
    return {**runbook, "resources": rows}


def _cleanup(cleanup):
    kept = {name: value for name, value in cleanup.items() if name not in _CLEANUP_ENVELOPE}
    rows = kept.get("resources")
    if isinstance(rows, list):
        kept["resources"] = [
            {name: value for name, value in row.items() if name not in _CLEANUP_COPIES}
            if isinstance(row, Mapping) else row
            for row in rows
        ]
    return kept
