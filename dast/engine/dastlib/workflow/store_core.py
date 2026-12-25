"""Dependency-neutral helpers for workflow ledger storage."""

import datetime

from dastlib import kernel as kernel_mod
from dastlib.domain.workflow_models import (
    LIFECYCLE_FIELDS,
)
from dastlib.workflow.errors import WorkflowRunInvalid

_OPERATOR_VALUE_CHARS = 180

#: Set when a job is written rather than by its author, so they are not part of "is this the same work".
#: `env_rules` is the run's to grant, and `grant_authority` refuses a job declaring others, so it names no work.
_VOLATILE_JOB_FIELDS = (*LIFECYCLE_FIELDS, "env_rules")


def _lifecycle_state(job, redactor):
    """Return redacted declared state, excluding fields owned by the lifecycle.

    Both stored and incoming jobs use this projection so secrets cannot create false identity drift.
    """
    payload = job.redacted_dump(redactor.operation(), by_alias=True, exclude_unset=False)
    return {key: value for key, value in payload.items() if key not in _VOLATILE_JOB_FIELDS}


def _instant(stamp):
    """Return ``stamp`` as an aware datetime, or ``None`` when it is not an ISO instant."""
    try:
        parsed = datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.UTC)


def job_is_due(job, now) -> bool:
    """Whether work held back by a retry delay may be handed out again at ``now``.

    One answer for every kind of held-back work — an agent attempt, a mechanical stage, a repair, a
    publication retry — because they differ in what is retried, not in when. A `not_before` that is
    not an instant leaves the delay unknowable, and unknowable reads as due: the alternative is a
    ledger timestamp nothing can parse stopping the run where no later attempt would ever free it.
    """
    if not job.not_before:
        return True
    due = _instant(job.not_before)
    return due is None or due <= _instant(now)


def _elapsed_ms(started, finished):
    start, end = _instant(started), _instant(finished)
    if start is None or end is None or end < start:
        return 0
    return int((end - start).total_seconds() * 1000)


def _json_if_present(path, default):
    """`kernel.json_if_present` under this layer's own refusal, which its callers already catch."""
    try:
        return kernel_mod.json_if_present(path, default)
    except ValueError as error:
        raise WorkflowRunInvalid(str(error)) from error
