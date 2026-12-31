"""One further turn of the same session, for a refused result or a wait that ended unanswered."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar

from dastlib.run.session_continuation import continue_session

Accepted = TypeVar("Accepted")


@dataclass(frozen=True)
class CorrectionResult(Generic[Accepted]):
    accepted: bool
    value: Accepted | None = None
    refusal: str = ""
    #: The correction turn returned a structured result, whether or not it was accepted.
    answered: bool = False


def correct_in_session(
    *, command, refusal, compose: Callable[[list[str]], str], launch: Callable, accept: Callable, invalid_result,
) -> CorrectionResult:
    """Reuse the held session and its evidence; wording, transport and publication stay with their owners."""
    try:
        instruction = compose([refusal])
        outcome = continue_session(command=command, instruction=instruction, launch=launch).outcome
    except (TypeError, ValueError) as error:
        return CorrectionResult(False, refusal=str(error))
    if outcome.structured_output is None:
        return CorrectionResult(False, refusal=outcome.detail)
    try:
        value = accept(outcome.structured_output)
    except invalid_result as error:
        return CorrectionResult(False, refusal=str(error), answered=True)
    return CorrectionResult(True, value=value, answered=True)
