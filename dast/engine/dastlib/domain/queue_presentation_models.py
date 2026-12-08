"""Presentation facts projected by DAST; clients render selections without workflow rules."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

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


class QueueRowPresentation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    facets: dict[str, list[str]] = {}
    results: list[VocabularyEntry] = []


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
