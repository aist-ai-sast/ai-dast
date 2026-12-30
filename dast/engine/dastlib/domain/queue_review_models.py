"""What the queue review states about a run's open questions and recorded verdicts."""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field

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
        "in `refs` asks the same thing and is the one kept. `answered`: the `vuln` or `safe` verdict in `refs` "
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
