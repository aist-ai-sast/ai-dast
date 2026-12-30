"""The card of a queue row: what it found, what it lacked, and how it was worked, in that order."""

from __future__ import annotations

from dastlib.domain.queue_card_fields import CardPlace
from dastlib.domain.queue_control_models import SubjectRole
from dastlib.domain.queue_presentation_models import (
    CardDisplay,
    CardEntry,
    CardFact,
    CardGroup,
    CardSection,
)
from dastlib.workflow import queue_descriptor


def job_sections(job, subjects, vocabulary, *, decisions=()) -> list[CardSection]:
    """What a reader steers by comes first; how the work went is closed once a verdict answers it."""
    answered = any(subject.role == SubjectRole.OUTCOME and subject.status for subject in subjects)
    work = CardDisplay.CLOSED if answered else CardDisplay.OPEN
    return [
        *(_result(subject, vocabulary) for subject in subjects),
        *decisions,
        CardSection(groups=[
            CardGroup(
                heading=queue_descriptor.CARD_ATTEMPTS, total=job.attempt, display=work, row_fields=CardPlace.ATTEMPTS,
            ),
            _assignment(work),
        ]),
    ]


def proposal_sections(decisions) -> list[CardSection]:
    """A proposed check: what a review decided about it, why it has no place, and what it would check."""
    return [
        *decisions, CardSection(groups=[CardGroup(row_fields=CardPlace.LEAD), _assignment(CardDisplay.OPEN)]),
    ]


def pause_sections() -> list[CardSection]:
    return [CardSection(groups=[CardGroup(row_fields=CardPlace.PAUSE)])]


def _assignment(display) -> CardGroup:
    return CardGroup(heading=queue_descriptor.CARD_ASSIGNMENT, display=display, row_fields=CardPlace.ASSIGNMENT)


def _result(subject, vocabulary) -> CardSection:
    missing = [line for line in subject.blocking_precondition if line.strip()]
    groups = []
    if missing:
        groups.append(CardGroup(
            heading=queue_descriptor.CARD_MISSING, display=CardDisplay.NOTE,
            entries=[_entry(f"missing-{number}", "", line) for number, line in enumerate(missing)],
        ))
    if subject.status:
        groups.append(CardGroup(
            heading=queue_descriptor.CARD_CONCLUSION, display=CardDisplay.CLOSED if missing else CardDisplay.OPEN,
            entries=[
                *([_entry("conclusion", "", subject.conclusion)] if subject.conclusion else []),
                _entry("verdict", "Verdict id", subject.verdict_id),
            ],
        ))
    return CardSection(
        title=subject.item, subtitle=subject.target, groups=groups,
        # A recorded answer is named by its status alone; any other verdict also says what it is to this work.
        tags=[*(entry for entry in vocabulary.verdict_status if entry.id == subject.status),
              *(entry for entry in vocabulary.subject_role
                if entry.id == subject.role and not (subject.status and subject.role == SubjectRole.OUTCOME))],
    )


def _entry(name, label, text) -> CardEntry:
    return CardEntry(id=name, facts=[CardFact(label=label, text=text)])
