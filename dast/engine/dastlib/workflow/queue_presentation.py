"""Queue summaries and literal filters over the projection's complete, unsliced rows."""

import dataclasses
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
    QueueSpend,
    QueueTokenSplit,
)
from dastlib.domain.workflow_models import HELD_JOB_STATUSES, AttemptOutcome, JobExecutor, JobStatus
from dastlib.workflow import queue_descriptor


class Collection(StrEnum):
    ALL = "all"
    WORK = "work"
    TECHNICAL = "technical"


#: The rows that are the run's work: a job, and one planned but not declared yet.
WORK_KINDS = (QueueRowKind.JOB, QueueRowKind.PLANNED)


class Facet(StrEnum):
    KIND = "kind"
    COLLECTION = "collection"
    STATUS = "status"
    RESULT = "result"
    CONTRACT = "contract"
    #: `open`: the run will still do this work. Only on a live run.
    REMAINING = "remaining"
    #: `run_ended`: the run is over and this work is unfinished. Only on a terminal run.
    NOT_RUN = "not_run"
    #: What the job ledger says of a job's attempts, for a job worth a look at its spend: `retried`,
    #: `unaccepted`.
    SPEND = "spend"


RUN_ENDED = "run_ended"


class SpendFlag(StrEnum):
    RETRIED = "retried"
    UNACCEPTED = "unaccepted"


_SPEND_FLAGS = (
    VocabularyEntry(id=SpendFlag.RETRIED, label="Retried jobs", icon="forward", severity=queue_descriptor.ATTENTION,
                    help="Jobs that took more than one attempt."),
    VocabularyEntry(id=SpendFlag.UNACCEPTED, label="Jobs without an accepted attempt", icon="x",
                    severity=queue_descriptor.BAD,
                    help="Jobs that spent tokens and have no accepted attempt, other than one still running."),
)

#: The wording of each `QueueTokenSplit` field as a measure; a field added without one raises on import.
_SPEND_TOKENS = {
    "total": VocabularyEntry(label="Tokens", icon="note",
                             help="Input, output, cache read and cache write over every session, the "
                                  "orchestrator's own turns included."),
    "accepted": VocabularyEntry(label="Accepted", icon="check", severity=queue_descriptor.GOOD,
                                help="Spent by attempts the jobs completed on."),
    "discarded": VocabularyEntry(label="Discarded", icon="x", severity=queue_descriptor.ATTENTION,
                                 help="Spent by attempts that ended without an accepted result."),
    "running": VocabularyEntry(label="Running", icon="play", severity=queue_descriptor.INFO,
                               help="Spent so far by attempts the jobs still hold."),
    "outside_jobs": VocabularyEntry(label="Outside jobs", icon="note",
                                    help="Spent by sessions that serve no job: the orchestrator's own turns."),
}
if set(_SPEND_TOKENS) != set(QueueTokenSplit.model_fields):
    raise RuntimeError(
        f"token measures need wording for {sorted(set(QueueTokenSplit.model_fields) ^ set(_SPEND_TOKENS))}"
    )


def _spend_flags(job, spend, *, terminal):
    """Flag a job the ledger handed out more than once, or one that spent and that the ledger shows with no
    accepted attempt and none still running. Attempts are the ledger's; the collector's sample only says the
    job spent, which stays true once it is."""
    running = job.attempt_outcome(job.attempt, run_over=terminal) == AttemptOutcome.RUNNING
    return [
        *([SpendFlag.RETRIED] if job.attempt > 1 else []),
        *([SpendFlag.UNACCEPTED] if spend is not None and not job.latest_accepted_attempt() and not running else []),
    ]


def job_presentation(job, subjects, vocabulary, *, terminal, spend=None, sections=()):
    """Classify actual work with its executor, retry policy and recorded outcomes.

    `spend` is the token collector's `JobSpend` for this job, or None when it charged none.

    `handed_out_again` alone decides whether the work is unfinished; `terminal`, the run's
    `mutations_frozen` answer, decides whether unfinished work is still remaining or was left unfinished.
    """
    unfinished = job.handed_out_again
    outcomes = {subject.status for subject in subjects if subject.role == SubjectRole.OUTCOME and subject.status}
    return QueueRowPresentation(
        facets={
            Facet.COLLECTION: [Collection.ALL, Collection.TECHNICAL if job.executor == JobExecutor.ENGINE
                               else Collection.WORK],
            Facet.STATUS: [job.status],
            Facet.CONTRACT: [job.agent_contract] if job.agent_contract else [],
            Facet.RESULT: sorted(outcomes),
            Facet.REMAINING: [queue_descriptor.OPEN] if unfinished and not terminal else [],
            Facet.NOT_RUN: [RUN_ENDED] if unfinished and terminal else [],
            Facet.SPEND: _spend_flags(job, spend, terminal=terminal),
        },
        results=[entry for entry in vocabulary.verdict_status if entry.id in outcomes],
        sections=list(sections),
    )


def proposal_presentation(status, sections):
    """Classify a check that is not a job yet: its collection is its row kind, and its status is one to filter by."""
    return QueueRowPresentation(facets={Facet.STATUS: [status]}, sections=sections)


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


def _flagged(rows, facet, value):
    return sum(value in row.presentation.facets.get(facet, ()) for row in rows)


def _spend(rows, tokens, sampled_at):
    """What the collector attributes to these rows' phase, or the run, with the rows worth a look; None when
    nothing was spent there."""
    if tokens is None or not tokens.total:
        return None
    flagged = _counts(rows, _SPEND_FLAGS, Facet.SPEND)
    flags = {measure.id: measure.value for measure in flagged}
    return QueueSpend(
        **tokens.model_dump(exclude={"total"}), sampled_at=sampled_at,
        retried_jobs=flags.get(SpendFlag.RETRIED, 0), unaccepted_jobs=flags.get(SpendFlag.UNACCEPTED, 0),
        measures=[*(QueueMeasure(**entry.model_dump(exclude={"id"}), id=field, value=getattr(tokens, field))
                    for field, entry in _SPEND_TOKENS.items()),
                  *flagged],
    )


def _phase(entry, rows, current, vocabulary, report):
    counts = _counts(rows, vocabulary.status, Facet.STATUS)
    remaining = QueueMeasure(
        id=queue_descriptor.OPEN, label="Remaining in phase", icon="clock",
        help="Unfinished work, including retries the dispatcher still owes. New work may be discovered.",
        value=_flagged(rows, Facet.REMAINING, queue_descriptor.OPEN),
        selection={Facet.REMAINING: queue_descriptor.OPEN},
    )
    not_run = QueueMeasure(
        id=Facet.NOT_RUN, label="Unfinished — run ended", icon="ban", severity=queue_descriptor.ATTENTION,
        help="The run is over and left this work unfinished: never started, owed a retry, or interrupted "
             "while it ran.",
        value=_flagged(rows, Facet.NOT_RUN, RUN_ENDED),
        selection={Facet.NOT_RUN: RUN_ENDED},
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
        indicators=[completed, remaining, *([not_run] if not_run.value else [])] if rows else [],
        remaining=remaining,
        not_run=not_run if not_run.value else None,
        total_label=f"{len(rows)} jobs · {technical} technical",
        counts=counts,
        results=_counts(rows, vocabulary.verdict_status, Facet.RESULT),
        default_collection_id=Collection.WORK,
        collections=collections,
        groups=_counts(rows, vocabulary.contract, Facet.CONTRACT),
        spend=_spend(rows, report.by_phase_tokens.get(entry.id), report.sampled_at),
    )


@dataclasses.dataclass(frozen=True)
class RunPosition:
    """Where the run stands among the shown phases."""

    #: The phase the run is in.
    current: str
    #: Whether the run is over.
    terminal: bool
    #: The phases where work can still arise that no row holds yet.
    arising: frozenset[str] = frozenset()


def collections_of(kind):
    """The kind collections a row belongs to: its own, all, and the run's work when it is a job or will be one."""
    return [kind, Collection.ALL, *([Collection.WORK] if kind in WORK_KINDS else [])]


def _listed_phases(rows, position, vocabulary):
    """The phases to show, in order: those holding recorded or planned work, those where work can still arise,
    and the one the run stands in; then any a row records that the vocabulary does not know."""
    held = dict.fromkeys(row.phase for row in rows if row.phase)
    known = [entry for entry in vocabulary.phase if entry.id in {position.current, *position.arising, *held}]
    unknown = held.keys() - {entry.id for entry in known}
    return known + [VocabularyEntry(id=phase, label=phase, icon="forward", help="Recorded phase")
                    for phase in held if phase in unknown]


def build(rows, *, position, vocabulary, report):
    """The entire run, regardless of pagination or an individual-item read."""
    kind_entries = [
        VocabularyEntry(id=Collection.WORK, label="Jobs", icon="play",
                        help="Declared jobs and work the run has planned but not declared yet."),
        *(entry for entry in vocabulary.kind if entry.id not in WORK_KINDS),
        VocabularyEntry(id=Collection.ALL, label="All items", icon="note", help="The complete run queue."),
    ]
    return _with_usage(QueuePresentation(
        default_phase_id=position.current,
        default_collection_id=Collection.WORK,
        active_item_ids=[row.item_id for row in rows if row.status in HELD_JOB_STATUSES],
        control_item_ids=[row.item_id for row in rows if row.type == QueueRowKind.HOLD and row.actions],
        collections=_counts(rows, kind_entries, Facet.KIND),
        counts=_counts(rows, vocabulary.status, Facet.STATUS),
        groups=_counts(rows, vocabulary.contract, Facet.CONTRACT),
        spend=_spend(rows, report.run_tokens(), report.sampled_at),
        # A phase sums up its jobs; a check that is not one yet is listed under its kind.
        phases=[_phase(entry, [row for row in rows if row.phase == entry.id and row.type != QueueRowKind.PROPOSAL],
                       "" if position.terminal else position.current, vocabulary, report)
                for entry in _listed_phases(rows, position, vocabulary)],
    ), report)


def _with_usage(presentation, report):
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
