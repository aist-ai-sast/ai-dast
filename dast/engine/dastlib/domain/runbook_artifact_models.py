"""Domain models for runbook artifacts."""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import BeforeValidator, Field

from dastlib.domain.domain_base import ArtifactModel, Mapping, Rows, Text


def _record_key_for(payload: Any, index: int) -> str:
    """The key a record is filed under: its own `ref` when it has one, otherwise its position."""
    if isinstance(payload, dict) and payload.get("ref"):
        return str(payload.get("ref") or f"item-{index:02d}")
    return f"item-{index:02d}"


def _records_from_mapping_or_sequence(value: Any, keyed_by_ref: bool) -> list:
    """Rows for a field the agent may have written as a mapping or as a list.

    A mapping's keys ARE the record keys — that is how a runbook names a dependency it stood up. A list has none, so
    the key is the payload's `ref` where the field carries one and its position otherwise. `keyed_by_ref` is what
    distinguishes the two: a fixture list is positional, a dependency list is not.
    """
    if isinstance(value, dict):
        return [{"record_key": str(key), "payload": payload} for key, payload in value.items()]
    # Neither shape: no records. Iterating it would make one phantom record per character of a string, or per key
    # of a mapping this branch has already ruled out.
    if not isinstance(value, list):
        return []
    rows = []
    for index, payload in enumerate(value, 1):
        # The canonical writer emits the normalized row shape. Accepting it on the next read makes
        # A dumped RunbookArtifact validates directly instead of wrapping a record inside another.
        if isinstance(payload, dict) and "record_key" in payload:
            rows.append(payload)
            continue
        rows.append(
            {
                "record_key": _record_key_for(payload, index) if keyed_by_ref else f"item-{index:02d}",
                "payload": payload,
            }
        )
    return rows


def _positional_records(value: Any) -> list:
    return _records_from_mapping_or_sequence(value, keyed_by_ref=False)


def _ref_keyed_records(value: Any) -> list:
    return _records_from_mapping_or_sequence(value, keyed_by_ref=True)


def _note_records(value: Any) -> list:
    """Notes as records — only when the agent wrote a list. A single summary string is `summary_note` instead."""
    return _positional_records(value) if isinstance(value, list) else []


def _summary_note(value: Any) -> str:
    """The one summary sentence, when the agent wrote notes as a string rather than as records."""
    return value.strip() if isinstance(value, str) else ""


class RunbookRecord(ArtifactModel):
    """One thing the runbook did, under the key the index files it by."""

    record_key: Text = ""
    #: Whatever the agent recorded, kept whole: the index renders it as JSON text and nothing branches on its shape.
    payload: Any = None


class RunbookDependencyRecord(ArtifactModel):
    """A stood-up dependency. Fixed keys downstream consumes: `host`/`endpoint`, `status`, `notes`; anything else the
    runbook produced lives under `extra` — never a sibling top-level key, so downstream never guesses where to look.
    """

    record_key: Text = ""
    #: These are typed text because downstream job packets consume them directly from this owner.
    host: Text = ""
    endpoint: Text = ""
    status: Text = ""
    notes: Text = ""
    #: `Mapping` rather than a bare `dict`: a dependency whose `extra` an agent wrote as a sentence would otherwise
    #: raise while indexing or preparing a downstream packet.
    extra: Mapping = {}
    #: Only a non-object source value needs this escape hatch. Object-shaped dependency data is represented
    #: once by the typed fields plus ``extra``; retaining the complete object here would duplicate every value
    #: in the canonical artifact and every downstream agent packet.
    payload: Any = None


class RunbookCreatedResource(ArtifactModel):
    """A resource the preparation agent can prove belongs to this run."""

    resource: Text = ""
    resource_id: Text = ""
    kind: Text = ""
    created_this_run: bool = False
    ownership_marker: Text = ""
    cleanup_runbook: Text = Field(
        default="", description="Exact path to an existing reviewed Markdown cleanup procedure, as listed "
        "in the prepared documents. Use the absolute path for an external target bundle or the "
        "project-relative path for a repository target. No prose, commands or heading suffix. "
        "Required for resources created by this run on full tiers; empty for resources it must not delete.",
    )


def _dependency_records(value: Any) -> list:
    """Normalize dependency rows from a runbook artifact."""
    rows = []
    for row in _ref_keyed_records(value):
        payload = row.get("payload")
        if not isinstance(payload, dict) and not any(
            key in row for key in ("host", "endpoint", "status", "notes", "extra")
        ):
            rows.append({"record_key": row["record_key"], "payload": payload})
            continue
        source = payload if isinstance(payload, dict) else row
        fixed = {"host", "endpoint", "status", "notes", "extra"}
        declared_extra = row.get("extra") if isinstance(row.get("extra"), dict) else None
        source_extra = source.get("extra") if isinstance(source.get("extra"), dict) else None
        rows.append(
            {
                "record_key": row["record_key"],
                "host": row.get("host") or source.get("host", ""),
                "endpoint": row.get("endpoint") or source.get("endpoint", ""),
                "status": row.get("status") or source.get("status", ""),
                "notes": row.get("notes") or source.get("notes", ""),
                "extra": declared_extra
                or source_extra
                or {
                    key: item
                    for key, item in source.items()
                    if key not in fixed and key not in {"record_key", "payload", "ref"}
                },
            }
        )
    return rows


class RunbookArtifact(ArtifactModel):
    accounts_created: Annotated[Rows[RunbookRecord], BeforeValidator(_ref_keyed_records)] = Field(
        default_factory=list
    )
    fixture_ids: Annotated[Rows[RunbookRecord], BeforeValidator(_positional_records)] = Field(
        default_factory=list
    )
    dependency_ids: Annotated[Rows[RunbookDependencyRecord], BeforeValidator(_dependency_records)] = Field(
        default_factory=list
    )
    created_resources: Rows[RunbookCreatedResource] = []
    spec_edits: Annotated[Rows[RunbookRecord], BeforeValidator(_positional_records)] = Field(default_factory=list)
    #: `notes` is one key with two shapes, so it feeds two fields: a string is the summary, a list is records.
    #: `validation_alias`, not `alias`: both read the one `notes` key, so neither may claim it on the write side.
    summary_note: Annotated[Text, BeforeValidator(_summary_note)] = Field(default="", validation_alias="notes")
    note_records: Annotated[Rows[RunbookRecord], BeforeValidator(_note_records)] = Field(
        default_factory=list, validation_alias="notes"
    )
