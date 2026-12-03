"""Queue summaries and literal filters over the projection's complete, unsliced rows."""

from collections import Counter
from enum import StrEnum

from dastlib.domain.queue_control_models import QueueRowKind, SubjectRole
from dastlib.domain.queue_descriptor_models import VocabularyEntry
from dastlib.domain.queue_presentation_models import (
    QueueMeasure,
    QueueMetric,
    QueueMetricValue,
    QueuePhasePresentation,
    QueuePresentation,
    QueueRowPresentation,
    QueueSample,
)
from dastlib.domain.workflow_models import HELD_JOB_STATUSES, JobExecutor, JobStatus
from dastlib.workflow import queue_descriptor


class Collection(StrEnum):
    ALL = "all"
    WORK = "work"
    TECHNICAL = "technical"


class Facet(StrEnum):
    KIND = "kind"
    COLLECTION = "collection"
    STATUS = "status"
    RESULT = "result"
    CONTRACT = "contract"
    REMAINING = "remaining"


def job_presentation(job, subjects, vocabulary):
    """Classify actual work with its executor, retry policy and recorded outcomes."""
    outcomes = {subject.status for subject in subjects if subject.role == SubjectRole.OUTCOME and subject.status}
    return QueueRowPresentation(
        facets={
            Facet.COLLECTION: [Collection.ALL, Collection.TECHNICAL if job.executor == JobExecutor.ENGINE
                               else Collection.WORK],
            Facet.STATUS: [job.status],
            Facet.CONTRACT: [job.agent_contract] if job.agent_contract else [],
            Facet.RESULT: sorted(outcomes),
            Facet.REMAINING: [queue_descriptor.OPEN] if job.handed_out_again else [],
        },
        results=[entry for entry in vocabulary.verdict_status if entry.id in outcomes],
    )


def _measure(entry, count, facet):
    return QueueMeasure(**entry.model_dump(), value=count, selection={facet: entry.id})


def _counts(rows, entries, facet):
    counts = Counter(value for row in rows for value in row.presentation.facets.get(facet, ()))
    return [_measure(entry, counts[entry.id], facet) for entry in entries if counts[entry.id]]


def _collections(rows):
    definitions = (
        VocabularyEntry(id=Collection.WORK, label="Analysis and checks", icon="bulb",
                        help="Technical work is hidden here; active jobs remain visible above."),
        VocabularyEntry(id=Collection.TECHNICAL, label="Technical work", icon="note",
                        help="Engine-executed setup, gates and cleanup."),
        VocabularyEntry(id=Collection.ALL, label="All work", icon="note",
                        help="All declared and planned jobs in this phase."),
    )
    counts = Counter(value for row in rows for value in row.presentation.facets.get(Facet.COLLECTION, ()))
    return [_measure(entry, counts[entry.id], Facet.COLLECTION) for entry in definitions]


def _phase(entry, rows, current, vocabulary):
    counts = _counts(rows, vocabulary.status, Facet.STATUS)
    remaining = QueueMeasure(
        id=queue_descriptor.OPEN, label="Remaining in phase", icon="clock",
        help="Unfinished work, including retries the dispatcher still owes. New work may be discovered.",
        value=sum(queue_descriptor.OPEN in row.presentation.facets.get(Facet.REMAINING, ()) for row in rows),
        selection={Facet.REMAINING: queue_descriptor.OPEN},
    )
    completed = _measure(
        next(entry for entry in vocabulary.status if entry.id == JobStatus.COMPLETED),
        sum(row.status == JobStatus.COMPLETED for row in rows), Facet.STATUS,
    )
    collections = _collections(rows)
    technical = next(count.value for count in collections if count.id == Collection.TECHNICAL)
    return QueuePhasePresentation(
        **entry.model_dump(exclude={"help"}),
        help="Counts cover all known jobs, including technical and planned work, before pagination. "
             "Cancelled and deferred work is not completed. Discovery can add work during the run.",
        active=entry.id == current,
        indicators=[completed, remaining] if rows else [],
        remaining=remaining,
        total_label=f"{len(rows)} jobs · {technical} technical",
        counts=counts,
        results=_counts(rows, vocabulary.verdict_status, Facet.RESULT),
        default_collection_id=Collection.WORK,
        collections=collections,
        groups=_counts(rows, vocabulary.contract, Facet.CONTRACT),
    )


def build(rows, *, current, terminal, vocabulary):
    """The entire run, regardless of pagination or an individual-item read."""
    kind_entries = [
        VocabularyEntry(id=Collection.WORK, label="Jobs", icon="play",
                        help="Declared jobs and work the run has planned but not declared yet."),
        *(entry for entry in vocabulary.kind if entry.id not in (QueueRowKind.JOB, QueueRowKind.PLANNED)),
        VocabularyEntry(id=Collection.ALL, label="All items", icon="note", help="The complete run queue."),
    ]
    phases = list(vocabulary.phase)
    known = {entry.id for entry in phases}
    for row in rows:
        if row.phase and row.phase not in known:
            phases.append(VocabularyEntry(id=row.phase, label=row.phase, icon="forward", help="Recorded phase"))
            known.add(row.phase)
    return QueuePresentation(
        default_phase_id=current,
        default_collection_id=Collection.WORK,
        active_item_ids=[row.item_id for row in rows if row.status in HELD_JOB_STATUSES],
        control_item_ids=[row.item_id for row in rows if row.type == QueueRowKind.HOLD and row.actions],
        collections=_counts(rows, kind_entries, Facet.KIND),
        counts=_counts(rows, vocabulary.status, Facet.STATUS),
        groups=_counts(rows, vocabulary.contract, Facet.CONTRACT),
        phases=[_phase(entry, [row for row in rows if row.phase == entry.id],
                       "" if terminal else current, vocabulary) for entry in phases],
    )


def with_usage(presentation, report):
    """Show the collector's current phase buckets without counting transcripts a second way."""
    phases = []
    for phase in presentation.phases:
        usage = report.by_phase.get(phase.id)
        phases.append(phase.model_copy(update={
            "metrics": [
                QueueMetric(id=key, label=label, values=[
                    QueueMetricValue(id=field, label=title, value=getattr(usage, field) if usage else None)
                    for field, title in fields
                ])
                for key, label, fields in (
                    ("io", "Input / output", (("input", "Input"), ("output", "Output"))),
                    ("cache", "Cache", (("cache_creation", "Cache write"), ("cache_read", "Cache read"))),
                )
            ],
            "sample": QueueSample(
                label="Observed usage" if usage else "Not observed",
                help=f"Host sample: {report.sampled_at or 'not yet published'}. "
                     "Registered-session usage, including active sessions. "
                     "Unreported calls are not estimated; an absent phase measurement is not zero.",
            ),
            "metrics_help": "Input and output exclude cached input. Cache write and cache read are separate. "
                            "Thinking is included in output. Values can grow before a phase completes.",
        }))
    return presentation.model_copy(update={"phases": phases})
