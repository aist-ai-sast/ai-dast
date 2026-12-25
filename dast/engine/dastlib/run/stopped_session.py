"""Continue a session its owner stopped at work, for any job whose inbox can stop it.

The transport ends the turn (`session_messages`) and reports it as `SessionOutcome.interrupted`; the job's owner keeps
which session it was and what it had read, and decides when the work goes on.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple

from dastlib.run.runner_models import SessionOutcome
from dastlib.run.session_registry import SessionAttribution
from dastlib.scan_launch import resume_job_launch_command

#: Opens the turn that continues a session, ahead of what its owner tells it.
_NOTICE = (
    "Your last turn was cut short. Its last action may have taken effect in part: check before you rely on it, and do "
    "not repeat it unless you are asked to."
)


class SessionStopped(Exception):
    """The session was stopped on request. `attribution` names the launch that opened it."""

    def __init__(self, attribution: SessionAttribution, *, took_no_turn: bool) -> None:
        super().__init__(attribution.job_id)
        self.attribution = attribution
        #: It was stopped before it read what this turn told it.
        self.took_no_turn = took_no_turn


class Continued(NamedTuple):
    """The turn a session went on with, and the command that reached it."""

    command: list[str]
    outcome: SessionOutcome


def answer_or_stopped(
    outcome: SessionOutcome, attribution: SessionAttribution, *, answered: bool = False,
) -> SessionOutcome:
    """Pass on the outcome of a session that was left to finish; `answered` when it already gave this turn an answer."""
    if outcome.interrupted:
        raise SessionStopped(attribution, took_no_turn=outcome.took_no_turn and not answered)
    return outcome


def continue_stopped(
    *, command: list[str], session: str, instruction: str, launch: Callable[[list[str], str], SessionOutcome],
) -> Continued | None:
    """Give the session its next turn, or None when the client no longer has the conversation."""
    resumed = resume_job_launch_command(command, session)
    outcome = launch(resumed, f"{_NOTICE}\n\n{instruction}")
    return None if outcome.took_no_turn else Continued(resumed, outcome)
