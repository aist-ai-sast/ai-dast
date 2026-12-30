"""Presentation facts projected by DAST; clients render selections without workflow rules."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from dastlib.domain.queue_card_fields import CardPlace
from dastlib.domain.queue_descriptor_models import VocabularyEntry
from dastlib.domain.spend_models import TokenSplit


class QueueMeasure(VocabularyEntry):
    """A count and the literal row facets selecting the work it counts."""

    value: int
    selection: dict[str, str] = {}


class QueueTokenSplit(TokenSplit):
    """A row's, a phase's or the run's tokens as the queue publishes them: the collector's `TokenSplit`, held
    to the wire's strictness."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class QueueSpend(QueueTokenSplit):
    """What a phase or the run spent, as the token collector attributes it, and the jobs worth a look."""

    unit: str = "tokens"
    #: When the token collector took the sample these figures are summed from.
    sampled_at: str = ""
    #: Jobs the ledger handed out more than once.
    retried_jobs: int = 0
    #: Jobs that spent and that the ledger shows with neither an accepted attempt nor one still running.
    unaccepted_jobs: int = 0
    measures: list[QueueMeasure] = []


class QueueMetricValue(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    label: str
    value: int | None


class QueueMetric(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    label: str
    unit: str = "tokens"
    values: list[QueueMetricValue]


class QueueSample(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    label: str
    help: str


class CardLink(BaseModel):
    """Another row of this queue, named as a reader sees it; one without a name of its own goes by its id."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    label: str


class CardFact(BaseModel):
    """One labelled fact: a short text, rows it points at, or both."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    label: str
    text: str = ""
    links: list[CardLink] = []


class CardEntry(BaseModel):
    """The facts about one thing. Without a `title` they are about the row itself."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Unique within its section, and the same in every page that shows the entry.
    id: str
    title: str = ""
    facts: list[CardFact]


class CardDisplay(StrEnum):
    """How a card first shows a group."""

    OPEN = "open"
    CLOSED = "closed"
    #: Set apart from the rest of the card, for what a person has to act on.
    NOTE = "note"


class CardGroup(BaseModel):
    """Entries that share a heading, which no other group of the section has; without one they stand directly
    under the section's title."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    heading: VocabularyEntry | None = None
    total: int | None = None
    entries: list[CardEntry] = []
    display: CardDisplay = CardDisplay.OPEN
    #: Shows the row's own fields declared for this place, which the descriptor lists once for every row.
    row_fields: CardPlace | None = None


class CardSection(BaseModel):
    """One block of a row's card, laid out as given."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    title: str = ""
    #: A line under the title.
    subtitle: str = ""
    tags: list[VocabularyEntry] = []
    groups: list[CardGroup]


class QueueRowPresentation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    facets: dict[str, list[str]] = {}
    results: list[VocabularyEntry] = []
    sections: list[CardSection] = []


class QueuePhasePresentation(VocabularyEntry):
    active: bool
    indicators: list[QueueMeasure]
    remaining: QueueMeasure
    #: Work a terminal run never did. None on a live run, and on a phase the run left nothing undone in.
    not_run: QueueMeasure | None = None
    total_label: str
    counts: list[QueueMeasure]
    results: list[QueueMeasure]
    default_collection_id: str
    collections: list[QueueMeasure]
    groups: list[QueueMeasure]
    metrics: list[QueueMetric] = []
    sample: QueueSample | None = None
    metrics_help: str = ""
    #: The collector's split for this phase; None when nothing was spent in it.
    spend: QueueSpend | None = None


class QueuePresentation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: int = 1
    default_phase_id: str
    default_collection_id: str
    active_item_ids: list[str]
    control_item_ids: list[str]
    collections: list[QueueMeasure]
    phases: list[QueuePhasePresentation]
    counts: list[QueueMeasure] = []
    groups: list[QueueMeasure] = []
    #: The collector's split for the run; None when nothing was spent.
    spend: QueueSpend | None = None
