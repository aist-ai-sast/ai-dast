"""The refusals a job's attempts collected — one reader and one writer of the log beside its result file.

Why one attempt failed is `JobFailure.reason`; this log keeps that sentence for every futile attempt, so
the attempts after it are told every constraint they have to satisfy.
"""

from __future__ import annotations

import json
import os

from pydantic import ValidationError

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.workflow_models import JobRefusal


class RefusalLogUnreadable(ValueError):
    """A job's refusal log exists and cannot be read whole: a row is torn or is not a refusal, or the file
    cannot be opened."""


def append(runs_dir, run_id, job_id, refusal: JobRefusal):
    """Keep one refusal beside the result file the next attempt overwrites."""
    path = run_folder.workflow_refusals_file(runs_dir, run_id, job_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(refusal.model_dump(mode="json"), sort_keys=True) + "\n")


def read(runs_dir, run_id, job_id) -> tuple[JobRefusal, ...]:
    """Each distinct refusal the job's log holds, oldest first.

    The operator action and the repairing agent's packet must be told the same thing, so both read
    through here. An absent log is empty. Anything else that keeps the log from being read whole raises
    `RefusalLogUnreadable` — the one error a caller catches — because reporting it as "no refusals" is the
    same answer as a job that was never refused.
    """
    path = run_folder.workflow_refusals_file(runs_dir, run_id, job_id)
    seen, ordered = set(), []
    try:
        for row, line in kernel_mod.jsonl_rows(path):
            if row is None:
                raise RefusalLogUnreadable(f"{path} holds a row that is not a JSON object: {line[:80]!r}")
            refusal = JobRefusal.model_validate(row)
            # `append` writes only a refusal that says something, so a row without one is not a refusal.
            if not refusal.detail:
                raise RefusalLogUnreadable(f"{path} holds a row that states no refusal: {line[:80]!r}")
            if refusal.detail not in seen:
                seen.add(refusal.detail)
                ordered.append(refusal)
    except FileNotFoundError:
        return ()
    except (OSError, ValidationError) as error:
        raise RefusalLogUnreadable(f"{path} cannot be read: {error}") from error
    return tuple(ordered)
