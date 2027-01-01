"""The job one agent proposal of check work describes.

Every route that adds check work beyond its run's plan — a check's follow-up, a discovery lead, an
attended `workflow-add-job` — builds the job here, so each carries one shape and the store's
content-derived id. Whether the run admits it is the store's to judge when the job is added, and an
operator's edit of a retained proposal is judged again before it is admitted; every store a process
writes through is composed with the same judge (`run_operations.workflow_store`).
"""

from __future__ import annotations

from dastlib.workflow import engine_jobs as engine_jobs_mod


def proposed_check(store, *, parent_job_id, objective, skill, scope, inputs, asset="", repository=""):
    """The job one agent proposal describes, with the store's content-derived id."""
    candidate = engine_jobs_mod.agent_check_job(
        parent_job_id=parent_job_id, objective=objective, skill=skill, scope=scope, inputs=inputs,
        asset=asset, repository=repository,
    )
    candidate.job_id = store.agent_job_id(candidate.model_dump(mode="json", exclude_unset=True))
    return candidate
