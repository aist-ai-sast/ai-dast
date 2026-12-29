"""How a run's phases are shown to a reader: which ones, and under which name."""

from dastlib.domain.plan_models import RunPhase

#: The phases a reader sees as part of a later one: together they get the run ready to check anything.
_SHOWN_WITHIN = {
    RunPhase.SPEC: RunPhase.PRECONDITIONS,
    RunPhase.AUTH: RunPhase.PRECONDITIONS,
    RunPhase.SNAPSHOT: RunPhase.PRECONDITIONS,
}


def shown_phase(phase):
    """The phase a reader finds this phase's work under."""
    return _SHOWN_WITHIN.get(phase, phase)


#: The phases a reader sees, in order.
SHOWN_PHASES = tuple(dict.fromkeys(shown_phase(phase) for phase in RunPhase))

PHASE_NAMES = {
    RunPhase.PRECONDITIONS: "Set up environment",
    RunPhase.PLAN: "Plan checks",
    RunPhase.DEPTH: "Run checks",
    RunPhase.VERIFY: "Verify findings",
    RunPhase.PROD_VALIDATION: "Check on prod",
    RunPhase.AUDIT: "Write report",
    RunPhase.TEARDOWN: "Clean up",
}


def phase_name(phase):
    """`phase` as a reader-facing name, or the bare id when the phase has none."""
    return PHASE_NAMES.get(shown_phase(str(phase)), str(phase))
