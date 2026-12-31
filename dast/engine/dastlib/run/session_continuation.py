"""Give a session that already ran its next turn, for whoever asks and for whatever reason.

The caller says which session and what it is told; how the client is made to continue one is `scan_launch`'s.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import NamedTuple

from dastlib.run.runner_models import SessionOutcome
from dastlib.scan_launch import resume_job_launch_command


class Continued(NamedTuple):
    """The turn a session went on with, and the command that reached it."""

    command: list[str]
    outcome: SessionOutcome


def continue_session(
    *, command: list[str], instruction: str, launch: Callable[[list[str], str], SessionOutcome], session: str = "",
) -> Continued:
    """Launch `command` into the session it opened, or into the named `session`, with `instruction` as its next turn.

    A client that no longer has the conversation answers with an outcome that `took_no_turn`. A command that opened
    no session raises `ValueError`.
    """
    resumed = resume_job_launch_command(command, session)
    return Continued(resumed, launch(resumed, instruction))
