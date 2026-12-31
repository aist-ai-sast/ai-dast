"""The JSON schema an agent's session is given for its answer, shaped from the answer's model and its assignment."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from typing import Any

from pydantic import BaseModel

from dastlib.domain.agent_execution_models import AgentAssignment, ValidationOutcome


def closed_json_schema(
    model: type[BaseModel], withhold: Iterable[str] = (), withhold_payload: Iterable[str] = (),
    *, outcomes: Iterable[str] = (), withhold_models: Iterable[type[BaseModel]] = (),
    assignment: AgentAssignment | None = None, stated: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the generation schema with every model-shaped object closed recursively.

    Persisted artifact models deliberately accept forward-compatible fields. Agent transport does not:
    the model must not be invited to invent fields which the applicator will ignore. Mapping-valued fields
    without declared properties remain mappings; every object backed by declared model fields is closed.

    `withhold` drops top-level envelope fields the caller's contract refuses. `withhold_payload` drops
    them wherever they are declared below the envelope, for a payload model shared with a stored artifact
    that legitimately still reads the field. `outcomes` narrows the outcomes the schema offers.
    `withhold_models` drops one alternative of a union wherever it is offered. `assignment` is what the packet
    tells the agent it owes: the schema demands a row for each requirement and each verdict in it, and the
    result model checks that none repeats. `stated` is what the host states in this job's payload: a field of a
    nested object the host fills is not offered. A field or outcome the contract refuses cannot be composed at all.
    """
    schema = model.model_json_schema()
    _withhold_envelope(schema, withhold, outcomes)
    requirements, slots = (assignment.validation_requirements, assignment.result_slots) if assignment else ((), ())
    _demand_requirements(schema, tuple(row.id for row in requirements))
    _demand_verdicts(schema, slots)
    definitions = schema.get("$defs", {})
    withheld_names = {withheld.__name__ for withheld in withhold_models}
    withheld_refs = {f"#/$defs/{name}" for name in withheld_names}
    for name in withheld_names:
        definitions.pop(name, None)
    filled = (value for value in (stated or {}).values() if isinstance(value, Mapping))
    payload_fields = (*withhold_payload, *(name for part in filled for name in part))

    _close(schema, frozenset(payload_fields), withheld_refs)
    return schema


def _close(value, payload_fields, withheld_refs) -> None:
    """Close every object below `value` and drop what is not offered, in place."""
    if isinstance(value, Mapping):
        _drop_alternatives(value, withheld_refs)
        _close_object(value, payload_fields)
    if isinstance(value, Mapping | list):
        for child in value.values() if isinstance(value, Mapping) else value:
            _close(child, payload_fields, withheld_refs)


def _close_object(value, payload_fields) -> None:
    if isinstance(value.get("properties"), Mapping):
        if value.get("type") == "object":
            value["additionalProperties"] = False
        for field in payload_fields:
            value["properties"].pop(field, None)
        if isinstance(value.get("required"), list):
            value["required"] = [name for name in value["required"] if name not in payload_fields]
    if isinstance(value.get("allOf"), list):
        # A rule about nothing but fields the author is not offered.
        value["allOf"] = [rule for rule in value["allOf"] if not _asks_nothing(rule, payload_fields)]


def _asks_nothing(rule, payload_fields) -> bool:
    asked = set(rule.get("required", ())) | set(rule.get("properties", ()))
    return bool(asked) and asked <= payload_fields


def _withhold_envelope(schema, withhold, outcomes) -> None:
    """Drop the envelope fields a contract refuses and narrow the outcomes it offers, in place."""
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return
    for field in withhold:
        properties.pop(field, None)
    outcome = properties.get("outcome")
    if outcomes and isinstance(outcome, dict):
        outcome.pop("allOf", None)
        outcome.pop("$ref", None)
        outcome["enum"] = [str(value) for value in outcomes]


def _demand_requirements(schema, requirement_ids) -> None:
    """Require one row per assigned id and offer no other id, in place.

    A schema that leaves the field optional lets the agent omit a row the host then refuses, which spends a
    correction turn, and the whole attempt when the correction misses it as well.
    """
    rows = schema.get("properties", {}).get("validation_requirements")
    if rows is None:  # a payload schema read on its own has no envelope
        return
    rows.update(minItems=len(requirement_ids), maxItems=len(requirement_ids))
    if not requirement_ids:
        return
    row = copy.deepcopy(schema["$defs"][ValidationOutcome.__name__])
    row["properties"]["id"]["enum"] = list(requirement_ids)
    rows["items"] = row
    rows.pop("default", None)
    schema["required"] = [*schema["required"], "validation_requirements"]


def _demand_verdicts(schema, slots) -> None:
    """Require one verdict per assigned slot and offer no other id or target, in place."""
    definitions = schema.get("$defs", {})
    for payload in [part for part in definitions.values() if "results" in part.get("properties", {})] if slots else ():
        results = payload["properties"]["results"]
        results.update(minItems=len(slots), maxItems=len(slots))
        verdict = _definition(definitions, _definition(definitions, results["items"])["properties"]["verdict"])
        for name in ("check_id", "target"):
            verdict["properties"][name]["enum"] = list(dict.fromkeys(getattr(slot, name) for slot in slots))


def _definition(definitions, node):
    return {f"#/$defs/{name}": definition for name, definition in definitions.items()}[node["$ref"]]


def _drop_alternatives(value, withheld_refs) -> None:
    """Remove the withheld models from any union this schema node offers, in place."""
    if isinstance(value.get("anyOf"), list):
        value["anyOf"] = [option for option in value["anyOf"]
                          if not (isinstance(option, Mapping) and option.get("$ref") in withheld_refs)]
