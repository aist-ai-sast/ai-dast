"""The runbook shapes earlier engines wrote, read into the current one.

They kept one resource in up to two tables under unrelated keys: `created_resources` for the closer, and
`accounts_created`, `fixture_ids` or `dependency_ids` for the checks. Stored runs still hold them, and an
accepted result may be replayed in them. Nothing writes them, and no other module knows their names.
"""

from __future__ import annotations

import json
from typing import Any

from dastlib.domain.resource_vocabulary import ResourceKind, ResourceStatus

FIELDS = ("created_resources", "accounts_created", "fixture_ids", "dependency_ids", "note_records", "summary_note")
_RECORD_KEYS = {"record_key", "payload", "ref"}
#: The words earlier agents wrote for a status of their own choosing. Any other is kept in `detail`.
_STATUSES = {
    **{status.value: status for status in ResourceStatus},
    **dict.fromkeys(
        ("available", "running", "created", "online", "ok", "prepared", "reachable", "reused", "reused-preexisting",
         "satisfied"),
        ResourceStatus.READY,
    ),
    **dict.fromkeys(("failed", "blocked", "absent", "missing", "not-found"), ResourceStatus.UNAVAILABLE),
}


def as_text(value: Any) -> str:
    """A recorded value as text: a string as itself, a structure as JSON."""
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)


def current_shape(payload: Any) -> Any:
    """`payload` in the current shape; anything already in it is returned as it is."""
    if not isinstance(payload, dict):
        return payload
    structured_notes = any(
        isinstance(payload.get(name), list) and any(isinstance(row, dict) for row in payload[name])
        for name in ("notes", "spec_edits")
    )
    if not structured_notes and not any(name in payload for name in FIELDS):
        return payload
    # Rows already in the current shape pass through as written, a repeated key included: refusing it is the
    # reader's job, and collapsing it here would hide a resource.
    current = _dicts(payload.get("resources"))
    named = {str(row.get("resource")) for row in current}
    rows: dict[str, dict] = {}
    for row in _dicts(payload.get("created_resources")):
        if row.get("resource"):
            rows.setdefault(str(row["resource"]), _owned(row))
    values = dict(payload["values"]) if isinstance(payload.get("values"), dict) else {}
    for key, record in _records(payload.get("accounts_created")):
        _describe(rows, key, ResourceKind.ACCOUNT, record)
    for key, record in _records(payload.get("dependency_ids")):
        _describe(rows, key, ResourceKind.DEPENDENCY, record)
    for key, record in _records(payload.get("fixture_ids")):
        # A plain value, or the path of a built file, was what an argument bound; the rest described an object.
        if isinstance(record, dict):
            _describe(rows, key, ResourceKind.OBJECT, record)
            record = record.get("path")
        if record not in (None, ""):
            values.setdefault(key, as_text(record))
    kept = {name: value for name, value in payload.items() if name not in FIELDS}
    return {
        **kept,
        "resources": [*current, *(row for name, row in rows.items() if name not in named)],
        "values": values,
        "spec_edits": _sentences(payload.get("spec_edits")),
        "notes": [*_sentences(payload.get("summary_note")), *_sentences(payload.get("notes")),
                  *_sentences(payload.get("note_records"))],
    }


def _dicts(value):
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _owned(row):
    kind = str(row.get("kind") or "")
    created = bool(row.get("created_this_run"))
    observed = created or bool(row.get("resource_id"))
    return {
        "resource": str(row["resource"]),
        "kind": kind if kind in (ResourceKind.ACCOUNT, ResourceKind.DEPENDENCY) else ResourceKind.OBJECT,
        "status": ResourceStatus.READY if observed else ResourceStatus.UNAVAILABLE,
        "resource_id": row.get("resource_id"),
        "detail": "" if observed else "recorded without an id",
        "details": {"type": kind} if kind else {},
        "created_this_run": created,
        "ownership_marker": row.get("ownership_marker"),
        "cleanup_runbook": row.get("cleanup_runbook"),
    }


def _describe(rows, key, kind, record):
    """Add what a second table said about a resource; only `created_resources` ever granted ownership."""
    details = record if isinstance(record, dict) else ({"note": as_text(record)} if record not in (None, "") else {})
    row = rows.setdefault(key, {"resource": key, "status": ResourceStatus.READY})
    row["kind"] = kind
    stated = as_text(details.get("status")).strip()
    if stated:
        # The word written beside the resource outranks what the ownership table implies by holding an id.
        row["status"] = _STATUSES.get(stated.lower(), ResourceStatus.DEGRADED)
        row["detail"] = "" if row["status"] == ResourceStatus.READY else f"recorded as {stated!r}"
    recorded_id = details.get("id") if isinstance(details.get("id"), (str, int)) else None
    if recorded_id is not None and not row.get("resource_id"):
        row["resource_id"] = str(recorded_id)
    # Each fact in one place: a second status or id beside the row's own would leave a reader two answers.
    settled = {"status"} if stated else set()
    if recorded_id is not None:
        settled.add("id")
        if str(recorded_id) != str(row["resource_id"]):
            details = {**details, "also_recorded_as": recorded_id}
    row["details"] = {
        **(row.get("details") or {}), **{name: value for name, value in details.items() if name not in settled}}


def _records(value):
    """`(key, record)` for a table written as a mapping, as a list, or as normalized rows."""
    if isinstance(value, dict):
        return [(str(key), _record(entry)) for key, entry in value.items()]
    if not isinstance(value, list):
        return []
    found = []
    for index, entry in enumerate(value, 1):
        key = str((entry.get("record_key") or entry.get("ref") or "") if isinstance(entry, dict) else "")
        found.append((key or f"item-{index:02d}", _record(entry)))
    return found


def _record(entry):
    if not isinstance(entry, dict):
        return entry
    if entry.get("payload") is not None:
        return entry["payload"]
    record = {name: value for name, value in entry.items()
              if name not in _RECORD_KEYS and value not in (None, "", {}, [])}
    extra = record.pop("extra", None)
    return {**record, **extra} if isinstance(extra, dict) else record


def _sentences(value):
    if isinstance(value, list):
        return [text for entry in value if (text := as_text(_record(entry)))]
    return [value.strip()] if isinstance(value, str) and value.strip() else []
