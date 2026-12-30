"""What the queue review decided, as the card sections of a queue row: what became of each subject and why.

Nothing here is stored. A question's decision is its own `QuestionReview`; a relation's is the `ceded` subject
the review recorded on a verdict. Headings, groups and links are all stated here, so a consumer lays a section
out without knowing what a review is.
"""

from __future__ import annotations

from dastlib.domain.queue_control_models import SubjectRole
from dastlib.domain.queue_presentation_models import (
    CardEntry,
    CardFact,
    CardGroup,
    CardLink,
    CardSection,
)
from dastlib.domain.queue_review_models import QuestionDecision, ReviewOutcome
from dastlib.domain.workflow_models import AgentContractName, JobStatus
from dastlib.workflow import queue_descriptor


class ReviewDecisions:
    """One run's review decisions, read once for a whole queue page.

    `objectives` names every row a decision may link to, and `subjects_by_job` the verdicts those rows recorded.
    A proposed check is named by its review's title: its objective is the whole question, which its own row holds.
    """

    def __init__(self, ledger, results, objectives, subjects_by_job):
        self._ledger, self._results = ledger, results
        titles = {
            name: row.review.title if row.review else ""
            for row in ledger.rejected_proposals for name in (row.proposal.job_id, row.admitted_job_id)
        }
        self._rows = {
            name: CardLink(item_id=name, label=titles.get(name, objective)) for name, objective in objectives.items()
        }
        self._rows |= {
            subject.verdict_id: self._rows[name]
            for name, subjects in subjects_by_job.items() for subject in subjects
            if subject.role == SubjectRole.OUTCOME and subject.verdict_id
        }

    def for_question(self, row) -> list[CardSection]:
        """Why a review gave one proposed check the place it has; none until a review covered it."""
        if row.review is None:
            return []
        _outcome, entry = self._question(row, card=row.admitted_job_id or row.proposal.job_id)
        return [
            CardSection(title="Why this check",
                        groups=[CardGroup(total=1, entries=[entry.model_copy(update={"title": ""})])])
        ]

    def for_job(self, job) -> list[CardSection]:
        """The decisions a finished review made, or the one that admitted a check."""
        if job.agent_contract != AgentContractName.QUEUE_REVIEW:
            question = self._ledger.question_behind(job.job_id)
            return self.for_question(question) if question is not None else []
        if job.status != JobStatus.COMPLETED:
            return []
        decided = [
            *(self._question(row, card=job.job_id) for row in self._ledger.rejected_proposals
              if row.review is not None and row.proposal.job_id in job.inputs),
            *(self._relation(row, subject, card=job.job_id)
              for row in self._results.rows for subject in row.ceded
              if subject.related_by == job.job_id),
        ]
        groups = [
            CardGroup(heading=heading, total=len(entries), entries=entries, display=outcome.traits)
            for outcome, heading in queue_descriptor.review_outcomes().items()
            if (entries := [entry for decision, entry in decided if decision == outcome])
        ]
        return [CardSection(title="Decisions", groups=groups)] if groups else []

    def _question(self, row, *, card):
        review = row.review
        if review.decision != QuestionDecision.NEW:
            outcome, facts = ReviewOutcome.NOT_NEEDED, {"Reason": review.reason, "Answer": review.settled_by}
        else:
            outcome = (
                ReviewOutcome.ADDED if row.admitted_job_id
                else ReviewOutcome.WAITING if row.is_waiting else ReviewOutcome.REFUSED
            )
            facts = {
                "Seen so far": queue_descriptor.GROUNDS_LABEL[review.grounds], "Reason": review.reason,
                "Missing": review.obstacle, "Refused": row.reason if outcome == ReviewOutcome.REFUSED else "",
            }
        own = row.admitted_job_id or row.proposal.job_id
        if own not in self._rows:
            facts = {"Question": row.proposal.objective, **facts}
        return outcome, _entry(row.proposal.job_id, review.title, facts, self._links([own, *review.refs], card))

    def _relation(self, row, subject, *, card):
        held = any(ceded == subject for ceded, _holder in self._results.held_elsewhere(row))
        outcome = (
            ReviewOutcome.DISPUTED if subject.refuted
            else ReviewOutcome.MERGED if held else ReviewOutcome.SEPARATE
        )
        return outcome, _entry(
            f"{row.identity}:{row.ceded.index(subject)}", subject.subject, {"Reason": subject.shown_by},
            self._links([row.identity, subject.owner_verdict_id], card),
        )

    def _links(self, names, card):
        """One link per row these ids name, without the row whose card this is."""
        found = {link.item_id: link for name in names if (link := self._rows.get(name)) is not None}
        return [link for name, link in found.items() if name != card]


def _entry(name, title, facts, related):
    return CardEntry(id=name, title=title, facts=[
        *(CardFact(label=label, text=text) for label, text in facts.items() if text.strip()),
        *([CardFact(label="Related", links=related)] if related else []),
    ])
