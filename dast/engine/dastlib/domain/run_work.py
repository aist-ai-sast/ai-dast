"""What each kind of run owes, stated once."""

from __future__ import annotations

from dataclasses import dataclass

from dastlib.domain.plan_models import RunType
from dastlib.domain.workflow_models import DerivedQueueName


@dataclass(frozen=True, slots=True)
class RunWork:
    """The work one kind of run owes, whatever its target.

    A scenario states what its targets call for, this states what the run was launched to do, and work is owed
    when both ask for it. No rule has a default, so a new kind of run answers every one of them.
    """

    #: The steps the target's scenario adds: reconnaissance, change analysis, environment preparation of its own.
    scenario_steps: bool
    #: Questions nobody asked for: the discovery sweep, those carried from earlier runs, and their review.
    research: bool
    #: The checks the target declares as required.
    required_checks: bool
    #: What a verdict is followed by.
    queues: frozenset[DerivedQueueName]
    #: How much of the target's surface the run covered.
    coverage: bool
    #: A record in the team's tracker.
    tracker: bool
    #: Learning from its verdicts what the skills lack.
    skill_growth: bool

    @classmethod
    def of(cls, run_type: str) -> RunWork:
        """The work of a run recorded as `run_type`; a record that names none is of an assessment."""
        return _WORK[RunType(run_type or RunType.DEEP)]


_ASSESSMENT = RunWork(
    scenario_steps=True,
    research=True,
    required_checks=True,
    queues=frozenset(DerivedQueueName),
    coverage=True,
    tracker=True,
    skill_growth=True,
)

_WORK = {
    RunType.DEEP: _ASSESSMENT,
    RunType.LIGHT: _ASSESSMENT,
    # Whether the finding is real, reaches production and is reported was settled by the run that found it.
    RunType.RETEST: RunWork(
        scenario_steps=False,
        research=False,
        required_checks=False,
        queues=frozenset(),
        coverage=False,
        tracker=False,
        skill_growth=False,
    ),
}

if set(_WORK) != set(RunType):
    raise RuntimeError("every kind of run states the work it owes")
