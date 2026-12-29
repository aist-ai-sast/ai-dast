"""One check's growth: the versions written for a lesson, their rulings, and whose turn is next.

Each check a run grows has one record, moved only by the turn that holds it, so checks grow side by side.
A turn is decided from the record alone: an interrupted growth continues where it stopped.
"""

from __future__ import annotations

import enum
import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from dastlib import authored_files, kernel as kernel_mod, run_folder
from dastlib.domain.agent_execution_models import (
    SkillAuditPayload,
    SkillAuditVerdict,
    SkillGrowthArtifact,
    SkillLesson,
    SkillTechnique,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.run.check_library import Moved, Published, Revision
from dastlib.workflow import check_namespace as check_namespace_mod

#: How many rejections end a check's growth.
AUDIT_ROUNDS = 5
#: How often a text may be overtaken by another instance's before this run stops bringing it up to date.
MAX_MOVES = 3


class Turn(enum.StrEnum):
    AUTHOR = "author"
    AUDITOR = "auditor"
    PUBLISH = "publish"
    SETTLED = "settled"


class Outcome(enum.StrEnum):
    OPEN = "open"
    PUBLISHED = "published"
    #: The auditor's last ruling rejects it.
    REJECTED = "rejected"
    #: Its growth ended early: a session spent its retries, the library lacks the check, or none is shared here.
    ABANDONED = "abandoned"
    #: Others changed the check as often as this run brought its text up to date; the record keeps the last one.
    OVERTAKEN = "overtaken"


class _Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Version(_Record):
    """One text of the check, and the auditor's answer to it."""

    text: str
    #: The text holds two versions Git could not combine, for the author to bring together.
    conflicted: bool = False
    #: What its author found in the source verdicts, and where the text holds each.
    techniques: list[SkillTechnique] = Field(default_factory=list)
    ruling: SkillAuditPayload | None = None


class CheckGrowth(_Record):
    """How far one check's new text has come."""

    skill: str
    #: The library version the check's text replaces, which its author starts from.
    origin: Revision
    versions: list[Version] = Field(default_factory=list)
    moves: int = 0
    outcome: Outcome = Outcome.OPEN
    commit: str = ""

    @property
    def latest(self) -> Version | None:
        return self.versions[-1] if self.versions else None

    @property
    def filename(self) -> str:
        return check_namespace_mod.skill_filename(self.skill)

    @property
    def rejections(self) -> int:
        return sum(1 for version in self.versions
                   if version.ruling is not None and version.ruling.verdict == SkillAuditVerdict.REJECT)

    def turn(self) -> Turn:
        latest = self.latest
        if self.outcome != Outcome.OPEN:
            return Turn.SETTLED
        if latest is None or latest.conflicted:
            return Turn.AUTHOR
        if latest.ruling is None:
            return Turn.AUDITOR
        return Turn.PUBLISH if latest.ruling.verdict == SkillAuditVerdict.ACCEPT else Turn.AUTHOR

    @property
    def text(self) -> str:
        """The text as it stands: the latest version, or the library's before the author wrote one."""
        return self.latest.text if self.latest is not None else self.origin.text

    @property
    def conflicted(self) -> bool:
        """Whether the text holds two versions its author has to bring together."""
        return self.latest.conflicted if self.latest is not None else self.origin.conflicted

    @property
    def ruling(self) -> SkillAuditPayload | None:
        """The auditor's last answer to any version."""
        return next((version.ruling for version in reversed(self.versions) if version.ruling is not None), None)

    @property
    def techniques(self) -> list[SkillTechnique]:
        """What the author last accounted for; a text combined with another instance's carries no account of its own."""
        return next((version.techniques for version in reversed(self.versions) if version.techniques), [])

    @property
    def ruled_text(self) -> str:
        """The text the auditor last answered, or the library's before any answer."""
        return next((version.text for version in reversed(self.versions) if version.ruling is not None),
                    self.origin.text)

    def refused_text(self, text: str, techniques: list[SkillTechnique]) -> str:
        """Why the author's text is not taken, or blank. An unchanged one answers only verdicts that teach nothing."""
        if text != self.text:
            return ""
        nothing_taught = techniques and all(row.left_out.strip() for row in techniques)
        if nothing_taught and self.ruling is None and not self.conflicted:
            return ""
        return f"the draft of {self.skill!r} is unchanged"

    def written(self, text: str, techniques: list[SkillTechnique]) -> None:
        """Take the author's text, written over the text as it stood, and the author's account of the verdicts."""
        self._expect(Turn.AUTHOR)
        self.versions.append(Version(text=text, techniques=techniques))

    def ruled(self, ruling: SkillAuditPayload) -> None:
        """Take the auditor's answer to the latest text."""
        self._expect(Turn.AUDITOR)
        self.latest.ruling = ruling
        if self.rejections >= AUDIT_ROUNDS:
            self.outcome = Outcome.REJECTED

    def answered(self, answer: Published | Moved) -> None:
        """Take the library's answer to a publication: done, or a text combined with what overtook it."""
        self._expect(Turn.PUBLISH)
        if isinstance(answer, Published):
            self.outcome, self.commit = Outcome.PUBLISHED, answer.commit
            return
        self.moves += 1
        combined = answer.bodies[self.filename]
        self.origin = answer.latest[self.filename]
        self.versions.append(Version(text=combined.text, conflicted=combined.conflicted))
        if self.moves >= MAX_MOVES:
            self.outcome = Outcome.OVERTAKEN

    def abandon(self) -> None:
        self.outcome = Outcome.ABANDONED

    def _expect(self, turn: Turn) -> None:
        if self.turn() != turn:
            raise ValueError(f"the growth of {self.skill} awaits {self.turn().value}, not {turn.value}")


class GrowthDocument(_Record):
    """Every check one run teaches, by its name."""

    checks: dict[str, CheckGrowth] = Field(default_factory=dict)


class GrowthStore:
    """The growth of every check one run teaches: its lessons, its records and the drafts written in its jobs."""

    def __init__(self, runs_dir: str, run_id: str):
        self.runs_dir = runs_dir
        self.run_id = run_id
        self._path = run_folder.check_growth_file(runs_dir, run_id)

    def handed_in(self) -> SkillGrowthArtifact:
        """What the closer handed in; ValueError when it handed in nothing that reads back."""
        return SkillGrowthArtifact.model_validate(
            kernel_mod.json_if_present(run_folder.skill_growth_file(self.runs_dir, self.run_id), None))

    def lessons(self) -> tuple[SkillLesson, ...]:
        """The lessons handed in; none before the closer's answer."""
        if not os.path.exists(run_folder.skill_growth_file(self.runs_dir, self.run_id)):
            return ()
        return tuple(self.handed_in().lessons)

    def lesson(self, skill: str) -> SkillLesson | None:
        """What this run teaches one check, or None where it only brings two versions of it together."""
        return next((lesson for lesson in self.lessons() if lesson.skill == skill), None)

    def begun(self, skill: str) -> CheckGrowth | None:
        """The record of one check, or None before its growth began."""
        return self._document().checks.get(skill)

    def records(self) -> tuple[CheckGrowth, ...]:
        """Every record begun."""
        return tuple(self._document().checks.values())

    def awaits_library(self) -> bool:
        """Whether a lesson waits for the text it starts from, or an accepted text can be published."""
        records = self._document().checks
        return any(lesson.skill not in records for lesson in self.lessons()) or bool(self.publishable())

    def publishable(self) -> list[list[CheckGrowth]]:
        """The accepted texts by publication: each check alone, and the answers to the branches' conflicts together.

        The commit that holds those answers is the merge, so they wait until every conflict has one.
        """
        unpublished = [growth for growth in self.records() if growth.outcome != Outcome.PUBLISHED]
        accepted = [growth for growth in unpublished if growth.turn() == Turn.PUBLISH]
        alone = [[growth] for growth in accepted if not growth.origin.conflicted]
        conflicts = [growth for growth in unpublished if growth.origin.conflicted]
        return [*alone, conflicts] if conflicts and all(growth in accepted for growth in conflicts) else alone

    def save(self, growth: CheckGrowth) -> None:
        """Store one check's record beside the others, which other sessions' answers move at the same time."""
        def stored(current):
            document = GrowthDocument.model_validate(current)
            document.checks[growth.skill] = growth
            return document.model_dump(mode="json")

        lifecycle_mod.mutate_json(self.runs_dir, self.run_id, self._path, {}, stored)

    def _document(self) -> GrowthDocument:
        return GrowthDocument.model_validate(lifecycle_mod.load_json(self._path, {}))

    def draft(self, job_id: str, skill: str) -> str:
        """The file a job works on for one check, opened with the text as it stands.

        One per version, so a repeated attempt keeps its edits and a new ruling starts from the text it judged.
        """
        growth = self.growing(skill)
        draft = self._draft_file(job_id, growth)
        if not os.path.lexists(draft):
            os.makedirs(os.path.dirname(draft), exist_ok=True)
            kernel_mod.atomic_write(draft, growth.text)
        return draft

    def drafted(self, job_id: str, skill: str) -> str:
        """The text a job wrote for one check; ValueError when its draft cannot be read."""
        growth = self.growing(skill)
        draft = self._draft_file(job_id, growth)
        try:
            authored_files.regular_file_inside(run_folder.check_work_dir(self.runs_dir, self.run_id, job_id), draft)
            text = Path(draft).read_text(encoding="utf-8")
        except (OSError, ValueError) as error:
            raise ValueError(f"no readable draft of {skill!r}: {error}") from error
        return text

    def growing(self, skill: str) -> CheckGrowth:
        """The record of one check under growth; ValueError when this run grows no such check."""
        growth = self.begun(skill)
        if growth is None:
            raise ValueError(f"this run grows no check {skill!r}")
        return growth

    def _draft_file(self, job_id: str, growth: CheckGrowth) -> str:
        # Below the job's own directory by its path under the library: the client refuses an edit under `.claude`.
        return os.path.join(run_folder.check_work_dir(self.runs_dir, self.run_id, job_id),
                            f"version-{len(growth.versions)}", growth.filename)


def accepted_lessons(growth: SkillGrowthArtifact, *, runs_dir: str, project_root: str, run_id: str) -> None:
    """Refuse, by ValueError, lessons about no existing check, about one check twice, or taught by no finding."""
    if growth.run_id != run_id:
        raise ValueError(f"the lessons belong to run {growth.run_id!r}")
    confirmed = {str(row.check_id or "") for row in check_publication_mod.recorded_results(runs_dir, run_id).rows
                 if row.status == VerdictStatus.VULN}
    seen = set()
    for lesson in growth.lessons:
        check = check_namespace_mod.check_skill_path(project_root, lesson.skill)
        # By its own name, under which its lesson, its record and its jobs are looked up.
        if not check or check_namespace_mod.skill_of_filename(os.path.basename(check)) != lesson.skill:
            raise ValueError(check_namespace_mod.no_such_check_reason(lesson.skill))
        if check in seen:
            raise ValueError(f"two lessons for one check; combine them: {lesson.skill!r}")
        if unconfirmed := sorted(set(lesson.check_ids) - confirmed):
            raise ValueError(f"the lesson for {lesson.skill!r} cites what this run did not confirm: "
                             f"{', '.join(unconfirmed)}")
        seen.add(check)
