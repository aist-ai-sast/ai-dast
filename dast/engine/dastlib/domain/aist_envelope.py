"""How a finding's own fields are published into the Generic Findings Import envelope.

The platform stores most envelope fields in fixed-width string columns and refuses a whole report
that carries a value wider than its column, so the width is part of the field's contract rather than
a check somewhere downstream. Declared here, beside the field that holds the value, one answer serves
all three directions a finding field is used in: the schema an agent is handed advertises the width
and what belongs in the field, the authoring gate refuses a value that does not fit while its author
is still in session, and the export validates what it publishes. Reading stays tolerant, because the
same models parse findings written before a width was declared and `finding_sidecar.read`'s contract
is that one bad field costs its own row rather than the whole page.

`PublishedAs` also carries the envelope name, so which authored field feeds which envelope field is a
local property of the field instead of a mapping table that a new field can be added without.

Each width is a column on the consuming platform's `Finding` model, except the per-row CVE width, which
is `Vulnerability_Id.vulnerability_id`. A width recorded too narrow refuses a value the platform would
have stored; one recorded too wide lets a value through and the platform refuses the whole report,
which is the failure this module exists to prevent. The platform revises its own schema, so a width
that stops matching is found by the refusal it causes, and `dast report-format` prints what is declared
here for a person to compare.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any, get_args, get_origin

from pydantic import BaseModel, Field

from dastlib.domain import domain_base as domain_base_mod


@dataclass(frozen=True, slots=True)
class PublishedAs:
    """Marker on a field's type: the envelope field this value is published as, and its column width.

    `max_chars` of None means the platform stores the value in a TEXT column, which bounds nothing.
    """

    name: str
    max_chars: int | None = None
    guidance: str = ""


def _is_free_text(annotation: Any) -> bool:
    """Whether this field's schema is a bare string, which is the only shape a width bounds."""
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    return annotation is str


def published(annotation: Any, *, name: str, max_chars: int | None = None, guidance: str = "") -> Any:
    """Declare a finding field together with how it reaches the envelope.

    The envelope name and the column width live on the `PublishedAs` marker, which the engine reads.
    `extra` reaches the agent CLI's strict-mode validator, which refuses an unknown keyword and objects
    to one bounding nothing — so it carries standard keywords only, and a width only for a free-text
    field. A closed vocabulary is bounded by the vocabulary, and a `maxLength` beside its `anyOf`
    attaches to no type.
    """
    extra: dict[str, Any] = {}
    if max_chars is not None and _is_free_text(annotation):
        extra["maxLength"] = max_chars
    return Annotated[
        annotation,
        PublishedAs(name, max_chars, guidance),
        Field(description=guidance or None, json_schema_extra=extra or None),
    ]


def _marker(field) -> PublishedAs | None:
    return next((mark for mark in field.metadata if isinstance(mark, PublishedAs)), None)


def _nested_model(field) -> type[BaseModel] | None:
    """The part model this field IS, if it is one, read from the annotation rather than the value.

    A field whose annotation is itself a model holds one part of the finding, and its envelope fields
    are declared on that model. A field holding a LIST of models is a collection the envelope carries
    whole, such as the endpoints, so it is not a part in this sense. Keyed on the annotation because an
    optional part is absent on the findings that omit it, and a check keyed on the value would refuse a
    declaration only sometimes — passing review on whichever finding happened to carry it.
    """
    annotation = field.annotation
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    return None


def declarations(model: type[BaseModel], prefix: str = "") -> list[tuple[str, PublishedAs]]:
    """Every published declaration this model carries, its own and its parts', in declaration order.

    The one walk over a finding's declarations. A part model is reached through the field that holds it,
    so a field published from a part is named `severity.label` — and a part added later is found here
    rather than in a list each reader keeps for itself. Keeping one of those lists is how a published
    field reaches the envelope with its width declared nowhere, which is the whole-report refusal this
    module exists to prevent.
    """
    found = []
    for name, field in model.model_fields.items():
        nested = _nested_model(field)
        if nested is not None:
            found.extend(declarations(nested, f"{prefix}{name}."))
            continue
        mark = _marker(field)
        if mark is not None:
            found.append((f"{prefix}{name}", mark))
    return found


def published_sources(model: type[BaseModel]) -> dict[str, tuple[str, ...]]:
    """Envelope field -> the field names feeding it, in declaration order.

    Several authored fields may feed one envelope field — an inconclusive finding's setup and
    reproduction tiers are one `steps_to_reproduce` — and declaration order is the order they join in.
    """
    sources: dict[str, list[str]] = {}
    for name, mark in declarations(model):
        sources.setdefault(mark.name, []).append(name)
    return {envelope: tuple(names) for envelope, names in sources.items()}


def declared_widths(*models: type[BaseModel]) -> dict[str, int]:
    """Envelope field -> column width, for every bounded field the given models declare."""
    widths: dict[str, int] = {}
    for model in models:
        for _name, mark in declarations(model):
            if mark.max_chars is not None:
                widths[mark.name] = mark.max_chars
    return widths


#: Envelope fields the engine authors from verdict identity rather than from a finding's own fields,
#: recorded with the platform's column widths. A finding has no field that feeds them, so they are
#: declared here rather than on a field. These two are recorded rather than enforced: the values are
#: assigned after the width check runs, and both forms are bounded by construction — a minted id caps
#: its slug well under the column, and a verdict's `finding_key` is a fixed-length digest. A future
#: minted field whose length is not bounded that way needs the check moved after the assignment.
ENGINE_WIDTHS = {
    "unique_id_from_tool": 500,
    "vuln_id_from_tool": 500,
}

#: Each entry of `vulnerability_ids` is stored as one `cve` row.
CVE_WIDTH = 50


def _blank(value: Any, field: Any) -> bool:
    """Whether this value is absent, by the field's own declaration of what blank means.

    A field declared `OmitWhenBlank` treats every falsy value as absent — a `cwe` of zero means the
    finding names no CWE, and publishing it would assert CWE-0. A field without that declaration
    carries a measured zero, so for it only an empty value is absent.
    """
    if domain_base_mod.omitted_when_blank(field):
        return not value
    return value is None or (isinstance(value, (str, list, dict, tuple)) and not value)


def _carry(projected: dict, envelope: str, value: Any) -> None:
    """Add one value to the envelope field it feeds, joining the lists that share it.

    One merge policy for every source, so which authored field a collision came from cannot change how
    it resolves: lists join in declaration order, and the first non-list answer stands.
    """
    existing = projected.get(envelope)
    if isinstance(existing, list) and isinstance(value, list):
        projected[envelope] = existing + value
    elif envelope not in projected:
        projected[envelope] = value


def _projected(value: Any) -> Any:
    """One authored value in the shape the envelope carries it."""
    if isinstance(value, list):
        return [
            row.model_dump(by_alias=True, exclude_unset=True, exclude_none=True) if isinstance(row, BaseModel) else row
            for row in value
        ]
    return value


def project(finding: BaseModel) -> dict[str, Any]:
    """The finding's own contribution to the envelope, keyed by envelope field.

    Which authored field feeds which envelope field is read from the fields themselves, so a field
    added to a finding reaches the envelope by being declared rather than by an edit here. Several
    authored fields feeding one envelope field join in declaration order. Blank values are omitted,
    which is what makes an optional envelope field absent rather than empty.
    """
    projected: dict[str, Any] = {}
    for name, field in type(finding).model_fields.items():
        value = getattr(finding, name, None)
        mark = _marker(field)
        if _nested_model(field) is not None:
            if mark is not None:
                raise TypeError(
                    f"{type(finding).__name__}.{name} publishes a model: declare the envelope field on that "
                    "model's own fields, which is where a width and its guidance can be stated"
                )
            if isinstance(value, BaseModel):
                for envelope, nested in project(value).items():
                    _carry(projected, envelope, nested)
            continue
        if mark is None or _blank(value, field):
            continue
        _carry(projected, mark.name, _projected(value))
    return projected


class ExclusionCode(StrEnum):
    """Why the delivery left a finding out, as the integration declares it."""

    CHECK_PROVENANCE_INVALID = "CHECK_PROVENANCE_INVALID"
    CURATED_REPORT_AMBIGUOUS = "CURATED_REPORT_AMBIGUOUS"
    CURATED_REPORT_INVALID = "CURATED_REPORT_INVALID"
    CURATED_REPORT_MISSING = "CURATED_REPORT_MISSING"
    INVALID_FIELD_VALUE = "INVALID_FIELD_VALUE"
    MISSING_REQUIRED_FIELD = "MISSING_REQUIRED_FIELD"
    UNDECLARED_FIELD = "UNDECLARED_FIELD"


class Refusal(str):
    """What is wrong with a finding, in words its author can act on, with the code it is excluded under."""

    code: ExclusionCode

    def __new__(cls, detail: str, code: ExclusionCode):
        refusal = super().__new__(cls, detail)
        refusal.code = code
        return refusal


def authored_width_errors(finding: BaseModel) -> list[str]:
    """Every authored value wider than the column its envelope field is stored in.

    Walks the finding's own nested models too, because a grade and a CVSS vector are published from
    `severity` rather than from a field of the finding itself. Reported against the authored field
    name, which is the name its author can act on.
    """
    errors = []
    for name, field in type(finding).model_fields.items():
        value = getattr(finding, name, None)
        if isinstance(value, BaseModel):
            errors.extend(authored_width_errors(value))
            continue
        mark = _marker(field)
        if mark is None:
            continue
        if mark.name == "vulnerability_ids":
            errors.extend(
                f"{name}[{index}] is {len(identifier)} characters, and the platform stores at most "
                f"{CVE_WIDTH} per row"
                for index, identifier in enumerate(value or ())
                if isinstance(identifier, str) and len(identifier) > CVE_WIDTH
            )
            continue
        if mark.max_chars is None or not isinstance(value, str):
            continue
        if len(value) > mark.max_chars:
            errors.append(
                f"{name} is {len(value)} characters, and the platform stores at most {mark.max_chars} "
                f"in {mark.name} — shorten it to the value itself; the explanation stays in the verdict"
            )
    return errors


def contract(shapes: dict[str, type[BaseModel]]) -> dict:
    """The published field contract, read from the declarations that the export applies.

    `shapes` names each finding shape; the part models they hold are found by the same walk the
    projection and the width table use, so a new published part needs no list here. Guidance and width
    stay inside each shape's entry, because both are declared per shape — a confirmed finding's severity
    and an estimate are told different things, and flattening them hands one shape the other's
    instructions.
    """
    fields: dict[str, dict] = {}
    for kind, model in shapes.items():
        for name, mark in declarations(model):
            entry = fields.setdefault(mark.name, {}).setdefault(kind, {"authored_by": []})
            entry["authored_by"].append(name)
            entry["max_chars"] = mark.max_chars
            if mark.guidance:
                entry.setdefault("guidance", mark.guidance)
    for envelope, width in ENGINE_WIDTHS.items():
        fields.setdefault(envelope, {})["engine"] = {
            "authored_by": [],
            "max_chars": width,
            "guidance": "Minted by the engine from verdict identity; no finding field feeds it.",
        }
    return dict(sorted(fields.items()))


def nul_errors(payload: dict) -> list[Refusal]:
    """Every string in `payload` carrying a NUL, which no column on the consuming platform stores.

    Walks nested lists and mappings, because the fields that quote a raw response byte are the
    list-valued ones — an impact bullet, a reproduction step's request, a reference, an endpoint path —
    and they are flattened into the published strings only after this runs. A check over top-level
    values alone would pass exactly the findings this exists to catch.

    Unbounded TEXT columns are no exception. One such character refuses the whole report, so a single
    finding that captured a raw byte would cost the run every other finding with it.
    """
    errors = []

    def walk(value, path):
        if isinstance(value, str):
            if "\x00" in value:
                errors.append(Refusal(f"field holds a NUL: {path}, which the platform stores in no column; "
                                      "write it visibly, as ^@", ExclusionCode.CURATED_REPORT_INVALID))
        elif isinstance(value, dict):
            for key in sorted(value):
                walk(value[key], f"{path}.{key}" if path else str(key))
        elif isinstance(value, (list, tuple)):
            for index, row in enumerate(value):
                walk(row, f"{path}[{index}]")

    walk(payload, "")
    return errors


def width_errors(payload: dict, widths: dict[str, int]) -> list[Refusal]:
    """Every value in `payload` the platform could not store, named with its field and both lengths."""
    errors = []
    for name, limit in sorted(widths.items()):
        value = payload.get(name)
        if isinstance(value, str) and len(value) > limit:
            errors.append(
                Refusal(f"field too long: {name} is {len(value)} characters, and at most {limit} are stored",
                        ExclusionCode.INVALID_FIELD_VALUE))
    for index, identifier in enumerate(payload.get("vulnerability_ids") or ()):
        if isinstance(identifier, str) and len(identifier) > CVE_WIDTH:
            errors.append(Refusal(
                f"field too long: vulnerability_ids[{index}] is {len(identifier)} characters, "
                f"and at most {CVE_WIDTH} are stored",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    return errors
