"""The phases a run moves through, and how they are shown to a reader."""

from enum import StrEnum


class RunPhase(StrEnum):
    """The ordered phases a run moves through.

    The member's value is the id stored in artifacts and matched by the engine; `run_phases.phase_name`
    gives the reader-facing wording. `PROD_VALIDATION` sits between
    verify and audit, which is why its id is not a whole number.
    """

    SPEC = "0"
    AUTH = "1"
    SNAPSHOT = "2"
    PRECONDITIONS = "3"
    PLAN = "4"
    DEPTH = "6"
    VERIFY = "7"
    PROD_VALIDATION = "7b"
    AUDIT = "8"
    TEARDOWN = "9"

#: Accepted phase values for state updates, in order. Stored state remains permissive on read.
#: Values, not members: this is also argparse `choices`, whose refusal prints each one with `repr`.
PHASES = tuple(phase.value for phase in RunPhase)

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
