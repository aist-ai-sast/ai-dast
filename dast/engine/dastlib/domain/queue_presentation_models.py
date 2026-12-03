"""Presentation facts projected by DAST; clients render selections without workflow rules."""

from pydantic import BaseModel, ConfigDict

from dastlib.domain.queue_descriptor_models import VocabularyEntry


class QueueMeasure(VocabularyEntry):
    """A count and the literal row facets selecting the work it counts."""

    value: int
    selection: dict[str, str] = {}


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
    total_label: str
    counts: list[QueueMeasure]
    results: list[QueueMeasure]
    default_collection_id: str
    collections: list[QueueMeasure]
    groups: list[QueueMeasure]
    metrics: list[QueueMetric] = []
    sample: QueueSample | None = None
    metrics_help: str = ""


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
