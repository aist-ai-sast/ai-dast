"""Which of a queue row's own fields its card shows, and how: declared on each field, collected from the models."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict


class CardPlace(StrEnum):
    """Where on a card the row's own fields are shown."""

    ATTEMPTS = "attempts"
    ASSIGNMENT = "assignment"
    LEAD = "lead"
    PAUSE = "pause"


class FieldKind(StrEnum):
    """What a consumer draws a row field as; one it does not know is shown as text."""

    TEXT = "text"
    #: An id worded by the vocabulary the field names.
    TERM = "term"
    TOKENS = "tokens"
    SESSIONS = "sessions"


class CardField(BaseModel):
    """One field of a queue row as a card shows it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    label: str
    kind: FieldKind = FieldKind.TEXT
    #: The descriptor vocabulary a `term` is worded by.
    vocabulary: str = ""


@dataclass(frozen=True)
class _OnCard:
    place: CardPlace
    label: str
    kind: FieldKind
    vocabulary: str


def on_card(annotation: Any, place: CardPlace, label: str, *, kind=FieldKind.TEXT, vocabulary="") -> Any:
    """Declare a field of a queue row together with where and how a card shows it."""
    return Annotated[annotation, _OnCard(place, label, kind, vocabulary)]


def card_fields(*models: type[BaseModel]) -> dict[CardPlace, list[CardField]]:
    """What each place of a card shows of the rows these models build, in declaration order."""
    places: dict[CardPlace, list[CardField]] = {place: [] for place in CardPlace}
    for model in models:
        for name, field in model.model_fields.items():
            for mark in field.metadata:
                if isinstance(mark, _OnCard):
                    places[mark.place].append(CardField(
                        name=name, label=mark.label, kind=mark.kind, vocabulary=mark.vocabulary))
    return places
