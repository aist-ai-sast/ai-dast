"""A run's job ledger for readers outside the workflow store, which never change it."""

from __future__ import annotations

from dastlib import kernel, run_folder
from dastlib.domain.workflow_models import JobLedger


def projected_ledger(runs_dir, run_id) -> JobLedger:
    """The ledger as stored, or an empty one when its file is missing or is not JSON.

    A caller cannot tell the two apart from a run without jobs.
    """
    return JobLedger.model_validate(kernel.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {}))
