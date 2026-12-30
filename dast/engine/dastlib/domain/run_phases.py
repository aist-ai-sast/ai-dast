"""The phases a run moves through, and how they are shown to a reader."""

from dataclasses import dataclass

from dastlib.domain.domain_base import TraitsEnum


@dataclass(frozen=True)
class PhaseTraits:
    """What the engine asks about a phase, answered where the phase is declared and never from its position."""

    #: The reader-facing name; blank for a phase a reader sees as part of another.
    label: str = ""
    #: Whether work found or asked for in this phase may still be checked, a check run again included.
    admits_research: bool = False


class RunPhase(TraitsEnum):
    """The ordered phases a run moves through.

    The member's value is the id stored in artifacts and matched by the engine; `traits` states what the phase
    allows and how a reader sees it. `PROD_VALIDATION` sits between
    verify and audit, which is why its id is not a whole number.
    """

    traits: PhaseTraits

    SPEC = "0", PhaseTraits()
    AUTH = "1", PhaseTraits()
    SNAPSHOT = "2", PhaseTraits()
    PRECONDITIONS = "3", PhaseTraits(label="Set up environment")
    PLAN = "4", PhaseTraits(label="Plan checks")
    DEPTH = "6", PhaseTraits(label="Run checks", admits_research=True)
    VERIFY = "7", PhaseTraits(label="Verify findings", admits_research=True)
    PROD_VALIDATION = "7b", PhaseTraits(label="Check on prod", admits_research=True)
    AUDIT = "8", PhaseTraits(label="Write report", admits_research=True)
    TEARDOWN = "9", PhaseTraits(label="Clean up")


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


def admits_research(phase):
    """Whether work found or asked for in the recorded `phase` may still be checked."""
    return phase in PHASES and RunPhase(phase).traits.admits_research


def phase_name(phase):
    """`phase` as a reader-facing name, or the bare id when the phase has none."""
    shown = shown_phase(str(phase))
    return RunPhase(shown).traits.label if shown in PHASES else str(phase)
