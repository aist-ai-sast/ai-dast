"""What the queue review states about a run's open questions and recorded verdicts."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field

from dastlib.domain.check_result_models import VERDICT_STATUSES, CededSubject, RecordedCheckResults, VerdictStatus
from dastlib.domain.domain_base import ArtifactModel, Count, Rows, Text, Texts, TraitsEnum
from dastlib.domain.queue_presentation_models import CardDisplay


class QuestionDecision(StrEnum):
    """Whether a proposed question still needs its own check."""

    NEW = "new"
    DUPLICATE = "duplicate"
    ANSWERED = "answered"


class QuestionGrounds(StrEnum):
    """What the run had observed when the question was asked, strongest first: the order checks are admitted in."""

    DEFECT = "defect"
    LEAD = "lead"
    COVERAGE = "coverage"


class ReviewOutcome(TraitsEnum):
    """What became of one subject a review decided, in the order a reader is shown them, each with how its group on
    the review's card opens. The checks a review added are read first; the rest is opened on demand."""

    traits: CardDisplay

    ADDED = "added", CardDisplay.OPEN
    WAITING = "waiting", CardDisplay.CLOSED
    REFUSED = "refused", CardDisplay.CLOSED
    NOT_NEEDED = "not-needed", CardDisplay.CLOSED
    MERGED = "merged", CardDisplay.CLOSED
    SEPARATE = "separate", CardDisplay.CLOSED
    DISPUTED = "disputed", CardDisplay.CLOSED


class QuestionReview(ArtifactModel):
    """The review's answer about one question: whether to ask it, and the facts its place in the queue rests on."""

    title: Text = Field(description="The question in a few plain words a reader recognises, with the place it is "
                        "about. It names the question wherever a row or a link has no room for its text.")
    #: Members rather than the enum here and in `grounds`, so the result schema states the values inline.
    decision: Literal[*QuestionDecision] = Field(
        description="`new`: nothing recorded answers it and no other question asks it. `duplicate`: the question "
        "in `refs` asks the same thing of the same `asset` and is the one kept: each part of the target has its own "
        "code, so one question about two of them is two questions. `answered`: the `vuln` or `safe` verdict in `refs` "
        "settles it.",
    )
    refs: Texts = Field(
        default=[], description="The one question or verdict the decision names. For `new`, the recorded verdicts "
        "its check should know about, on whatever host: the same defect, mechanism or code path.",
    )
    settled_by: Text = Field(
        default="", description="For `answered`: the sentence of that verdict which settles this exact question.",
    )
    grounds: Literal[*QuestionGrounds] = Field(
        description="By what the run already observed, not by how serious it would be. `defect`: the defective "
        "behaviour was seen, and its extent, reach or proof is open. `lead`: something specific was seen that a "
        "defect would explain. `coverage`: nothing points to a defect.",
    )
    obstacle: Text = Field(
        default="", description="What would stop the check from settling it in this run: the account, role, balance, "
        "file or service the run was shown not to have. Empty when nothing recorded says so, or when the question "
        "brings the missing thing itself.",
    )
    reason: Text = Field(description="One or two plain sentences a reader of the queue understands without opening "
                         "anything, naming the observation behind `grounds`.")

    @property
    def admission_order(self) -> tuple[bool, int]:
        """Where the question stands among the others: what can be settled now first, then by its grounds."""
        return bool(self.obstacle.strip()), tuple(QuestionGrounds).index(self.grounds)


class QuestionHistory(ArtifactModel):
    """What is known of a proposed question beside the check it asks for; it goes with it to a later run."""

    #: What the queue review answered about it; none until a review covers it.
    review: QuestionReview | None = None
    recorded_at: Text = ""
    #: How many runs left it to a later one.
    carried: Count = 0


class QuestionRuling(QuestionReview):
    question: Text = Field(description="The question's id, exactly as the packet gives it.")


class SubjectRelation(ArtifactModel):
    """One defect or lead of another verdict that the reviewed verdict answers."""

    verdict_id: Text = Field(description="The other verdict, whose subject this is.")
    subject: Text = Field(description="That one defect or lead, in a few plain words a reader recognises.")
    refuted: bool = Field(
        description="False: the reviewed verdict examined it further, or at another place of the same cause, so its "
        "report states it. True: the reviewed verdict's evidence shows the defect does not hold there.",
    )
    remaining: Text = Field(
        default="", description="The other proven defects and unsettled leads that verdict still has to report once "
        "every subject you name of it, and every one its `ceded` already leaves elsewhere, is gone. Cleared points "
        "and untested coverage are not listed. Empty when nothing is left. The same in every relation to that verdict.",
    )
    reason: Text = Field(description="The shared cause and place, or the evidence against the subject.")


class VerdictRuling(ArtifactModel):
    verdict_id: Text = Field(description="The reviewed verdict, exactly as the packet gives it.")
    relations: Rows[SubjectRelation] = Field(
        default=[], description="One row for each subject of another verdict this one answers; empty when none.",
    )


def reviewable(results):
    """The checks' own verdicts that claim something, which are the ones a review may relate."""
    return tuple(row for row in results.source_verdicts().rows if row.status in VERDICT_STATUSES and row.check_id)


def _earlier_relations(results, job_id):
    """The pairs of a verdict and the one it left a subject to that a review before `job_id` recorded."""
    return {
        (row.identity, ceded.owner_verdict_id) for row in results.rows for ceded in row.ceded
        if ceded.related_by and ceded.related_by != job_id
    }


def review_faults(payload, results, *, questions, verdicts, job_id):
    """What makes one answer unusable, each stated so the same session can correct it.

    What it owes is `questions` and `verdicts`, the ids its packet held: an operator may have admitted a
    question since. What an earlier review left from one verdict to another stays as it stated it: the same subject
    in other words would have the work on both done again.
    """
    related = _earlier_relations(results, job_id)
    recorded = {row.identity: row for row in reviewable(results)}
    owed_verdicts = [name for name in verdicts if name in recorded]
    found = [
        *_coverage_faults("question", [row.question for row in payload.questions], questions, questions),
        *_coverage_faults("verdict", [row.verdict_id for row in payload.verdicts], owed_verdicts, recorded),
    ]
    kept = {row.question for row in payload.questions if row.decision == QuestionDecision.NEW}
    for row in payload.questions:
        found.extend(_question_faults(row, kept, recorded))
    left = {}
    for row in payload.verdicts:
        for relation in row.relations:
            other = recorded.get(relation.verdict_id)
            if other is None or relation.verdict_id == row.verdict_id:
                found.append(f"{row.verdict_id} relates to {relation.verdict_id!r}, which is no other recorded verdict")
            if (relation.verdict_id, row.verdict_id) in related:
                found.append(
                    f"an earlier review already left subjects of {relation.verdict_id} to {row.verdict_id}: leave this "
                    "relation out, and let `remaining` name whatever its `ceded` does not leave elsewhere")
            left.setdefault(relation.verdict_id, set()).add(not relation.remaining.strip())
    found.extend(
        f"the relations to {name} disagree on whether anything remains of it" for name, said in left.items()
        if len(said) > 1
    )
    ceded = ceded_verdicts(payload, results, job_id=job_id)
    after = RecordedCheckResults(list(results.rows))
    for verdict in ceded:
        after.replace(verdict)
    found.extend(f"verdict {verdict.identity} {fault}" for verdict in ceded for fault in after.cede_faults(verdict))
    return tuple(found)


def _coverage_faults(kind, answered, owed, accepted):
    """Each of `owed` is answered once, and nothing outside `accepted` at all."""
    return [
        *(f"{kind} {name} is answered {answered.count(name)} times, not once"
          for name in dict.fromkeys([*owed, *(name for name in answered if name in accepted)])
          if answered.count(name) != 1),
        *(f"{kind} {name!r} is not one this review was given"
          for name in dict.fromkeys(answered) if name not in accepted),
    ]


def _question_faults(row, kept, recorded):
    if not row.title.strip():
        yield f"{row.question} has no `title`"
    if row.decision == QuestionDecision.DUPLICATE and (
        len(row.refs) != 1 or row.refs[0] not in kept or row.refs[0] == row.question
    ):
        yield f"{row.question} is a duplicate, so `refs` names the one other question kept as `new`"
    if row.decision == QuestionDecision.ANSWERED and (
        len(row.refs) != 1 or row.refs[0] not in recorded or not row.settled_by.strip()
        or recorded[row.refs[0]].status == VerdictStatus.INCONCLUSIVE
    ):
        yield (f"{row.question} is answered, so `refs` names the one `vuln` or `safe` verdict that settles it and "
               "`settled_by` its sentence")
    if row.decision == QuestionDecision.NEW and any(name not in recorded for name in row.refs):
        yield f"{row.question} is new, so `refs` names recorded verdicts only"


def ceded_verdicts(payload, results, *, job_id):
    """The verdicts whose subjects the review `job_id` found answered elsewhere, as they are to be recorded."""
    subjects, left = {}, {}
    for row in payload.verdicts:
        for relation in row.relations:
            subjects.setdefault(relation.verdict_id, []).append(CededSubject(
                subject=relation.subject, owner_verdict_id=row.verdict_id, refuted=relation.refuted,
                shown_by=relation.reason, related_by=job_id,
            ))
            left[relation.verdict_id] = relation.remaining.strip()
    return tuple(
        # One already recorded is kept as it is, so publishing the same answer again changes nothing.
        verdict.model_copy(update={
            "ceded": [*verdict.ceded, *(row for row in ceded if row not in verdict.ceded)],
            "left_to_report": left[name],
        })
        for name, ceded in subjects.items()
        # A verdict that states no finding has nothing to leave to another report.
        if (verdict := results.select(verdict_id=name)) is not None and verdict.states_a_finding
    )
