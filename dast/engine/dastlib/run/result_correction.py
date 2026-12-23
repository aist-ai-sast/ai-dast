"""The runner's one same-session correction of a refused structured result."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from dastlib.scan_launch import RESULT_REPAIR, build_correction_input, resume_job_launch_command

Accepted = TypeVar("Accepted")


@dataclass(frozen=True)
class CorrectionResult(Generic[Accepted]):
    accepted: bool
    value: Accepted | None = None
    refusal: str = ""
    #: The correction turn returned a structured result, whether or not it was accepted.
    answered: bool = False


def correct_in_session(
    *, command, refusal, launch: Callable, accept: Callable, invalid_result, repair: str = RESULT_REPAIR,
) -> CorrectionResult:
    """Reuse the held session and its evidence; transport and publication stay with their owners."""
    try:
        resumed = resume_job_launch_command(command)
        instruction = build_correction_input([refusal], repair=repair)
    except (TypeError, ValueError) as error:
        return CorrectionResult(False, refusal=str(error))
    outcome = launch(resumed, instruction)
    if outcome.structured_output is None:
        return CorrectionResult(False, refusal=outcome.detail)
    try:
        value = accept(outcome.structured_output)
    except invalid_result as error:
        return CorrectionResult(False, refusal=str(error), answered=True)
    return CorrectionResult(True, value=value, answered=True)
