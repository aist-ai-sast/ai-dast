"""What is true for one run while its mechanical stages run."""

from __future__ import annotations

import dataclasses
from enum import StrEnum

from dastlib.domain.artifact_models import TrackerSyncStatus


class SkillGrowthOutcome(StrEnum):
    """What Phase 9 did with the growth this run proposed.

    `PRESERVED` is the reduced effect: nothing reached the corpus, the proposal and the reason are
    in the run's own record, and `dast apply-skill-growth` can land it later. `UNSETTLED` is the
    absence of an effect, which is the stage not having run or not having finished.
    """

    UNSETTLED = "unsettled"
    APPLIED = "applied"
    PRESERVED = "preserved"


@dataclasses.dataclass(slots=True)
class ArtifactFacts:
    """The facts derived from the run's own artifacts, which are read again when an owner has run.

    Held apart from the facts a stage records because the two have opposite lifetimes. An artifact
    owner can run partway through a dispatch, so these go stale and `refresh` takes them again;
    what a stage recorded about its own work is held in nothing else, so taking it again would
    erase it. Which kind a fact is, is which class declares it — there is no marker to forget and
    no list to keep in step, and a fact added here is re-read because it is here.
    """

    has_workflow_launch: bool = False
    #: What the kind of run asks for, from the one table `domain.run_work` holds.
    owes_research: bool = True
    owes_required_checks: bool = True
    owes_coverage: bool = True
    #: Durable publication is owed unless the host opts out through `DAST_REQUIRE_DURABLE`; with no
    #: answer the stage reports it as owed rather than as nothing lost.
    durability_required: bool = True
    has_tracker: bool = False
    needs_environment_preparation: bool = False
    needs_envelope: bool = False
    #: The credential refs admission left unresolved. One field rather than a `bool` beside it: the
    #: two are one truth read from one artifact, and holding them apart lets them disagree.
    missing_account_refs: tuple[str, ...] = ()
    #: Whether this run's report work owes a tracker record. Derived like its neighbours, from the
    #: scenario's audit requirements and the armed spec, so a refresh takes it again with them.
    report_tracker_required: bool = False
    #: Whether the coverage stage last measured from the analysed check ids the run holds now. A check
    #: reaching a verdict after it — work an agent or the operator added late in the run — makes it stale.
    coverage_current: bool = True


@dataclasses.dataclass(slots=True)
class StageFacts(ArtifactFacts):
    """What is true for this run while its stages run: declared once, here, where the run enters it.

    A stage's `applies` and its postcondition read this, and several stages write to it as they go,
    so the set of names is a contract between them. Declared rather than accumulated in a dict,
    because a name that only ever appears as a string literal at a reader and a writer drifts in one
    of the two without anything saying so. `slots=True` is what makes that true of the writers as
    well: without it a mistyped assignment invents an attribute and every reader keeps seeing the
    default, which is the dict's failure surviving the declaration.

    The run's identity is declared here rather than in `ArtifactFacts` so that a refresh cannot take
    another run's. Everything else here is established as the run goes: mostly what one stage learned
    and a later stage's postcondition reads back, plus `scenario_stage_ids`, which the stage builder
    settles once from the resolved scenario and no stage writes again.

    `phase_nine_closed` is three-valued on purpose: `_teardown_complete` reads `is False` — "Phase
    9's closer settled and said no" — as against `None`, "no stage settled it", and names a
    different shortfall for each.
    """

    runs_dir: str = ""
    run_id: str = ""
    account_preconditions_ready: bool = False
    scenario_stage_ids: tuple[str, ...] = ()
    changeset_built: bool = False
    #: True until the coverage stage says otherwise: a run whose stage has not answered yet must not
    #: read as "this scenario counts no surface", which would pass the coverage postcondition on a
    #: run that does count it and recorded nothing.
    scenario_counts_surface: bool = True
    #: `None` is "no usable status", which is what an absent artifact and a damaged one both are: a
    #: value outside the vocabulary is not a degradation the run can name, so the stage must not
    #: report it as one.
    tracker_status: TrackerSyncStatus | None = None
    plan_rows: int = 0
    floor_rows: int = 0
    envelope_assembled: bool = False
    #: Whether the run's own report page exists after `publish` ran. `publish` skips that page and still
    #: exits 0 — for a production standing it cannot read, or a reports tree it cannot write — and the
    #: exit status is therefore not an answer: read as done, the run closes with no page at all.
    run_report_published: bool = False
    #: Which of Phase 9's two skill-growth outcomes the stage reached. Not a boolean: a stage may
    #: only continue past a reduced effect where its postcondition can tell that case from no effect
    #: at all, and "the corpus was written" and "nothing was written, the proposal is preserved" are
    #: exactly those two cases.
    skill_growth: SkillGrowthOutcome = SkillGrowthOutcome.UNSETTLED
    teardown_complete: bool = False
    phase_nine_closed: bool | None = None

    def refresh(self, other: ArtifactFacts) -> None:
        """Take the artifact-derived facts again, leaving what the stages have recorded alone."""
        for declared in dataclasses.fields(ArtifactFacts):
            setattr(self, declared.name, getattr(other, declared.name))
