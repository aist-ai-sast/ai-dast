"""Shared conversion and validation primitives for domain models."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, TypeVar, get_args, get_origin

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    ValidationError,
    model_serializer,
    model_validator,
)


def comma_values(value: Any) -> tuple[str, ...]:
    """The nonblank entries of a comma-separated value, trimmed.

    One reading for every comma-separated string an operator writes — a host scope, an integrator's
    CIDRs and targets, the seqs a finding cites — because four readings of it is four chances for one
    of them to keep a blank entry or a trailing space and name something nothing matches.
    """
    return tuple(entry.strip() for entry in str(value or "").split(",") if entry.strip())


def field_constraint(model: Any, name: str, attribute: str) -> Any:
    """One constraint a model field declares, read off the field that enforces it.

    What a contract advertises as a limit and what the model refuses past have to be one value, so
    a published ceiling is read from here rather than written a second time beside it.
    """
    for rule in model.model_fields[name].metadata:
        declared = getattr(rule, attribute, None)
        if declared is not None:
            return declared
    raise ValueError(f"{model.__name__}.{name} declares no {attribute} to publish")


def _as_text(value: Any) -> str:
    """Coerce a scalar artifact value to text; containers and falsy values mean absent."""
    if value is None or isinstance(value, (dict, list)) or not value:
        return ""
    return str(value)


def _as_count(value: Any) -> int:
    """Coerce a tolerant artifact count, using zero for malformed values."""
    if isinstance(value, bool) or value is None or isinstance(value, (dict, list)):
        return 0
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _candidate_entries(value: Any) -> list:
    """Keep mapping/model entries from a list-shaped artifact field."""
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, (dict, BaseModel))]


def _strings_only(value: Any) -> list[str]:
    """Coerce a list-shaped artifact field to tolerant text entries."""
    if not isinstance(value, list):
        return []
    return [_as_text(item) for item in value]


def _entries_that_say_something(rows: list) -> list:
    """Drop sequence entries that carry no fields."""
    return [row for row in rows if getattr(row, "model_fields_set", None)]


def _rows_entry_types(annotation: Any, metadata: Any = ()) -> list:
    """Return every `Rows[...]` entry type nested in an annotation."""
    found = []
    if any(isinstance(entry, BeforeValidator) and entry.func is _candidate_entries for entry in metadata):
        entry_types = get_args(annotation)
        found.append(entry_types[0] if entry_types else None)
        return found
    args = get_args(annotation)
    if get_origin(annotation) is Annotated and args:
        inner, *inner_metadata = args
        if any(isinstance(entry, BeforeValidator) and entry.func is _candidate_entries for entry in inner_metadata):
            entry_types = get_args(inner)
            found.append(entry_types[0] if entry_types else None)
            return found
    for arg in args:
        found.extend(_rows_entry_types(arg))
    return found


class TraitsEnum(StrEnum):
    """A vocabulary whose members each carry what the engine asks about them, declared as `NAME = "value", traits`."""

    traits: Any

    def __new__(cls, value, traits):
        member = str.__new__(cls, value)
        member._value_ = value
        member.traits = traits
        return member


def model_types(annotation: Any, base: type[BaseModel]) -> list:
    """The models derived from `base` that an annotation names, through its unions, collections and metadata."""
    if isinstance(annotation, type) and issubclass(annotation, base):
        return [annotation]
    found = []
    for arg in get_args(annotation):
        found.extend(model_types(arg, base))
    return found


def redacted_value(value: Any, redact, model: Any = None) -> Any:
    """One JSON value with `redact` applied to its strings; `model`, when given, types the mappings inside it."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        if model is not None:
            return model._redacted_mapping(value, redact)
        return {key: redacted_value(entry, redact) for key, entry in value.items()}
    if isinstance(value, list):
        return [redacted_value(entry, redact, model) for entry in value]
    return value


_Entry = TypeVar("_Entry")
_Field = TypeVar("_Field")


def vocabulary_value(value: Any, vocabulary: tuple[str, ...], spelling: Any) -> Any:
    """One vocabulary value in the vocabulary's own spelling, or the value exactly as it was written.

    Rewriting what the vocabulary does not recognise would edit stored text, so an unrecognised value is
    returned exactly as written and the field that holds it decides whether to refuse it.
    """
    if not isinstance(value, str):
        return value
    candidate = spelling(value.strip())
    return candidate if candidate in vocabulary else value

#: A tolerant artifact scalar represented as text.
Text = Annotated[str, BeforeValidator(_as_text)]
#: A tolerant truthy/falsy artifact value.
Flag = Annotated[bool, BeforeValidator(bool)]
#: A tolerant artifact count.
Count = Annotated[int, BeforeValidator(_as_count)]
#: A tolerant list of non-empty model rows; the subclass hook enforces a model entry type.
Rows = Annotated[
    list[_Entry],
    BeforeValidator(_candidate_entries),
    AfterValidator(_entries_that_say_something),
]
#: A tolerant list of strings. Blank preservation is left to each field's contract.
Texts = Annotated[list[str], BeforeValidator(_strings_only)]


def _counts_only(value: Any) -> list[int]:
    """The entries of a list-of-numbers field as whole numbers. Not a list means no entries."""
    if not isinstance(value, list):
        return []
    return [_as_count(entry) for entry in value]


#: A list-of-numbers field, for the artifacts that record port numbers.
Counts = Annotated[list[int], BeforeValidator(_counts_only)]


def _seqs(value: Any) -> Any:
    """Normalize list, comma-separated and scalar activity sequence spellings."""
    if isinstance(value, str):
        return list(comma_values(value))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [value]
    return value


#: Activity sequence numbers cited as evidence.
EvidenceSeqs = Annotated[Counts, BeforeValidator(_seqs)]
#: A text list that also accepts one bare string.
Bullets = Annotated[Texts, BeforeValidator(lambda value: [value] if isinstance(value, str) else value)]
#: A mapping that degrades malformed historical values to an empty mapping.
Mapping = Annotated[dict, BeforeValidator(lambda value: value if isinstance(value, dict) else {})]
#: An open list that treats a nonblank scalar as one entry.
Loose = Annotated[
    list[Any],
    BeforeValidator(lambda value: value if isinstance(value, list) else ([] if value in (None, "") else [value])),
]


class _WrittenOnlyWhenItSaysSomething:
    """Marker on a field's type: drop this key from the written mapping when its value is blank."""


class _AddressRatherThanEvidence:
    """Marker on a field's type: this value is an address this engine mints and reads back."""


#: A stable address/identity that `redacted_dump` must preserve for later equality or path lookup.
Identifier = Annotated[_Field, _AddressRatherThanEvidence()]


#: A field omitted from serialization when its value is blank.
OmitWhenBlank = Annotated[_Field, _WrittenOnlyWhenItSaysSomething()]


def omitted_when_blank(field: Any) -> bool:
    """Whether this field's declaration says a blank value is written as an absent key.

    One reader of the marker, so a projection and the serializer answer "is this blank" the same way:
    a count whose zero means "none" is absent, while a count whose zero is a measurement is written.
    """
    return any(isinstance(mark, _WrittenOnlyWhenItSaysSomething) for mark in field.metadata)


class ArtifactModel(BaseModel):
    """Tolerant base for persisted artifact models."""

    model_config = ConfigDict(frozen=True, extra="allow", populate_by_name=True)

    @classmethod
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        """Reject `Rows[...]` declarations whose entry type is not a Pydantic model."""
        for name, field in cls.model_fields.items():
            for entry_type in _rows_entry_types(field.annotation, field.metadata):
                if isinstance(entry_type, type) and issubclass(entry_type, BaseModel):
                    continue
                raise TypeError(
                    f"{cls.__name__}.{name} is Rows[{entry_type if entry_type is not None else '?'}], which "
                    "drops every entry: Rows is for lists of models. A list of strings is Texts. If the entry "
                    "type is a forward reference, declare the row model above the field instead."
                )

    @model_validator(mode="before")
    @classmethod
    def _a_payload_that_is_not_a_mapping_is_an_empty_model(cls, payload: Any) -> Any:
        """Two rules about the whole payload rather than about any one field."""
        if not isinstance(payload, dict):
            return {}
        return cls._with_choice_groups_resolved(payload)

    @classmethod
    def _with_choice_groups_resolved(cls, payload: dict) -> dict:
        """Resolve alias choices by the first nonblank value, not merely the first present key."""
        resolved = None
        for field in cls.model_fields.values():
            choices = getattr(field.validation_alias, "choices", None)
            if not choices:
                continue
            keys = [choice for choice in choices if isinstance(choice, str)]
            if not any(key in payload for key in keys):
                continue
            said_something = next((key for key in keys if payload.get(key) not in (None, "", [], {})), None)
            if said_something is None:
                # Every choice is present and blank: drop them all so the field's own default answers.
                resolved = resolved if resolved is not None else dict(payload)
                for key in keys:
                    resolved.pop(key, None)
                continue
            if payload.get(keys[0]) in (None, "", [], {}):
                resolved = resolved if resolved is not None else dict(payload)
                resolved[keys[0]] = payload[said_something]
        return resolved if resolved is not None else payload

    @model_serializer(mode="wrap")
    def _without_the_keys_declared_omit_when_blank(self, write: Any) -> dict:
        """Drop blank `OmitWhenBlank` fields, including fields on nested models."""
        written = write(self)
        for name, field in self.__class__.model_fields.items():
            if not omitted_when_blank(field):
                continue
            # The field name only. No field in this layer is both aliased and `OmitWhenBlank`, and handling the
            # alias here would have to resolve it the way pydantic does (`serialization_alias` first) and skip a
            # blank same-named key the file carried in `extra` — two conditions with nothing to test them
            # against. The first such field adds the arm together with the case that proves it.
            if name in written and not written[name]:
                del written[name]
        return written

    def says_anything(self):
        """Whether the payload carried a declared or unknown key."""
        return bool(self.model_fields_set or self.__pydantic_extra__)

    def redacted_dump(self, redact, **options) -> dict:
        """This model as a mapping, with `redact` applied to every string but the declared `Identifier`s.

        A file an agent authored is redacted leaf by leaf, because no field in one may legitimately carry a
        credential. A file this engine both writes and reads back has addresses in it, and replacing a
        string inside one makes its owner unfindable — so the redaction skips exactly the fields declared
        as addresses, and everything else, including a field added later, is still redacted.

        `options` are `model_dump`'s: which keys the file carries is the writer's decision, not this one's.
        """
        return self._redacted_mapping(self.model_dump(**options), redact)

    @classmethod
    def _redacted_mapping(cls, written: dict, redact) -> dict:
        """A mapping dumped from `cls`, redacted field by field against this model's declarations."""
        by_written_key = {
            (field.serialization_alias or field.alias or name): field for name, field in cls.model_fields.items()
        }
        redacted = {}
        for key, value in written.items():
            field = cls.model_fields.get(key) or by_written_key.get(key)
            if field is None:
                # A key this model does not declare — `extra` — is evidence until something says otherwise.
                redacted[key] = redacted_value(value, redact)
                continue
            if any(isinstance(mark, _AddressRatherThanEvidence) for mark in field.metadata):
                redacted[key] = value
                continue
            nested = model_types(field.annotation, ArtifactModel)
            redacted[key] = redacted_value(value, redact, nested[0] if nested else None)
        return redacted


def refused_fields(error: ValidationError, whole: str) -> str:
    """Each field a model refused, with the message of the rule it broke; `whole` names the model itself.

    The input is not added, though a validator's own message may quote it.
    """
    return "; ".join(
        f"{'.'.join(str(part) for part in row['loc'] if part != '') or whole}: "
        f"{row.get('ctx', {}).get('error') or row['msg']}" for row in error.errors())
