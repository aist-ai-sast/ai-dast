"""Validate declarations before they enter the workflow job ledger."""

from __future__ import annotations

import re

from dastlib.domain import (
    check_result_models,
    plan_models as plan_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.workflow_models import (
    JOB_STATUSES,
    RESTART_POLICIES,
    AgentContractName,
    DerivedQueueName,
    JobExecutor,
    JobPurpose,
    JobStatus,
)
from dastlib.workflow import skill_arguments
from dastlib.workflow.errors import JobFieldInvalid, JobInvalid

_SAFE_JOB_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
#: A job may not take an id the engine reserves for a verdict derived from another.
_RESERVED_DERIVED_JOB_PREFIXES = (check_result_models.PRODVAL_PREFIX, check_result_models.FIX_COMMIT_PREFIX)


def is_safe_job_id(value):
    """Whether ``value`` is a stable job id that is also safe as a result filename."""
    return bool(_SAFE_JOB_ID.fullmatch(str(value or "")))


def validate_new_job(job, ledger, *, project_root=""):
    """Validate and normalize a declaration before its first ledger write."""
    _validate_identity(job)
    _validate_initial_state(job)
    _validate_executor_contract(job)
    _validate_phase_and_outputs(job)
    _validate_parent(job, ledger)
    _validate_agent_check(job)
    if (project_root and job.purpose == JobPurpose.CHECK and job.skill
            and not skill_arguments.check_skill_path(project_root, job.skill)):
        raise JobFieldInvalid(
            skill_arguments.no_such_check_reason(job.skill),
            field="skill",
            allowed=skill_arguments.check_skill_names(project_root),
        )


def _validate_identity(job):
    if not is_safe_job_id(job.job_id):
        raise JobInvalid("job_id must be a stable path-safe id of at most 128 characters")
    if (
        job.origin == "agent"
        and job.job_id.upper().startswith(_RESERVED_DERIVED_JOB_PREFIXES)
    ):
        raise JobInvalid("agent job_id uses an engine-reserved derived verdict prefix")


def _validate_initial_state(job):
    if job.status not in JOB_STATUSES:
        raise JobInvalid(f"new job status must be one of {JOB_STATUSES}")
    if (
        job.status != JobStatus.PENDING
        or job.attempt
        or job.wave
        or job.claim_token
        or job.claimed_by
        or job.restart_blocked
    ):
        raise JobInvalid("a newly added job must be unclaimed and pending, with no wave assignment")
    if job.retry.on_restart not in RESTART_POLICIES:
        raise JobInvalid(f"retry.on_restart must be one of {RESTART_POLICIES}")


def _validate_executor_contract(job):
    if job.executor == JobExecutor.AGENT:
        try:
            workflow_models_mod.AgentContractName(job.agent_contract)
        except ValueError:
            raise JobInvalid("agent work needs one known explicit agent_contract") from None
        if job.agent_execution_version != workflow_models_mod.AGENT_EXECUTION_VERSION:
            raise JobInvalid(
                f"agent work needs execution version {workflow_models_mod.AGENT_EXECUTION_VERSION}"
            )
        if (
            job.agent_contract == AgentContractName.REPAIR
            and getattr(job, "repair_scope", "") != workflow_models_mod.REPAIR_SCOPE
        ):
            raise JobInvalid("repair agent work needs the confined derived-artifacts scope")
    elif job.agent_contract or job.agent_execution_version:
        raise JobInvalid("mechanical work leaves agent contract and execution version empty")


def _validate_phase_and_outputs(job):
    if job.phase and job.phase not in plan_models_mod.PHASES:
        raise JobInvalid(f"job phase must be one of {plan_models_mod.PHASES}")
    requirement_ids = [row.id for row in job.validation_requirements]
    if any(not is_safe_job_id(value) for value in requirement_ids):
        raise JobInvalid("every validation requirement needs a stable path-safe id")
    if len(requirement_ids) != len(set(requirement_ids)):
        raise JobInvalid("validation requirement ids must be unique within a job")
    if "verdicts:inputs" in job.required_outputs and job.purpose != JobPurpose.CHECK:
        raise JobInvalid("verdicts:inputs belongs only to registered check work")
    if job.validation_asset and job.queue_name != DerivedQueueName.PRODVAL:
        raise JobInvalid("validation_asset belongs only to a PRODVAL queue job")
    if job.queue_name == DerivedQueueName.PRODVAL and not str(job.validation_asset or "").strip():
        raise JobInvalid("a PRODVAL queue job needs one exact controlled-write production asset")


def _validate_parent(job, ledger):
    if not job.parent_job_id:
        return
    if job.parent_job_id == job.job_id:
        raise JobInvalid("a job cannot be its own parent")
    if not any(row.job_id == job.parent_job_id for row in ledger.jobs):
        raise JobInvalid(f"parent job {job.parent_job_id!r} does not exist")


def _validate_agent_check(job):
    if job.origin != "agent" or job.purpose != JobPurpose.CHECK:
        return
    if not job.inputs or any(not str(value).strip() for value in job.inputs):
        raise JobInvalid("an agent-authored check job needs nonblank source references in inputs")
    if not str(job.skill or "").strip():
        raise JobInvalid("an agent-authored check job needs one exact methodology skill")
    if len(job.scope) != 1 or not str(job.scope[0]).strip():
        raise JobInvalid("an agent-authored check job needs one exact asset in scope")
    if "verdicts:inputs" not in job.required_outputs:
        job.required_outputs = [*job.required_outputs, "verdicts:inputs"]
