"""Build the single prepared, job-relative input used by every agent contract."""

from __future__ import annotations

import os

from dastlib import (
    kernel as kernel_mod,
    oob as oob_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.domain import workflow_models as _workflow_models
from dastlib.domain.workflow_models import JobLedger as JobLedger, WorkflowJob
from dastlib.workflow import (
    agent_input_context as context_mod,
    agent_invocation as agent_invocation_mod,
)
from dastlib.workflow.agent_input_models import (
    AccountContext,
    AgentInputBuildError,
    AuthProjection,
    BuiltAgentInvocation,
    ChangeContext,
    CheckContext,
    CloseContext,
    DiscoveryContext,
    EnvironmentContext,
    LaunchPolicyProjection,
    PreparedResources,
    ProdvalContext,
    ProjectionData,
    ReconContext,
    RecoveryActivity,
    RecoveryContext,
    RepairContext,
    ReportContext,
    ResearchContext,
    RunbookInstructions,
    SkillAuditContext,
    SkillRevisionContext,
    VerifyContext,
)

AGENT_EXECUTION_VERSION = _workflow_models.AGENT_EXECUTION_VERSION
SESSION_OPEN_JOB_STATUSES = _workflow_models.SESSION_OPEN_JOB_STATUSES
answerable_attempts = _workflow_models.answerable_attempts
handouts_of = _workflow_models.handouts_of
may_have_external_side_effects = _workflow_models.may_have_external_side_effects

for _public_type in (
    AccountContext,
    AgentInputBuildError,
    AuthProjection,
    BuiltAgentInvocation,
    ChangeContext,
    CheckContext,
    CloseContext,
    DiscoveryContext,
    EnvironmentContext,
    LaunchPolicyProjection,
    PreparedResources,
    ProdvalContext,
    ProjectionData,
    ReconContext,
    RecoveryActivity,
    RecoveryContext,
    RepairContext,
    ReportContext,
    ResearchContext,
    RunbookInstructions,
    SkillAuditContext,
    SkillRevisionContext,
    VerifyContext,
):
    _public_type.__module__ = __name__

select_plan_rows = context_mod.select_plan_rows
check_job_targets = context_mod.check_job_targets


def _job_work_dir(runs_dir, run_id, job):
    """The directory this job writes the files its techniques produce into, created.

    Created by the engine rather than by the check, because a check that has to make its own can also
    carry on without one: the `mkdir` fails, the redirection still writes somewhere, and the artifact
    the verdict cites lands where nothing collects it. Per job, so two jobs of one run writing the
    same filename do not overwrite each other's evidence.
    """
    path = run_folder.check_work_dir(runs_dir, run_id, job.job_id)
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as error:
        # Refused as an input problem rather than raised as an OSError: the caller catches
        # AgentInputBuildError and fails this one job, and anything else ends the whole run with the
        # job still claimed.
        raise AgentInputBuildError(f"this job's work directory could not be created: {error}") from None
    return path


def _job_draft(runs_dir, project_root, run_id, job):
    """This job's working copy of the skill body its first input names, opened."""
    from dastlib.run import skill_updates as skill_updates_mod

    try:
        return skill_updates_mod.open_draft(
            runs_dir=runs_dir, project_root=project_root, run_id=run_id, job_id=job.job_id,
            path=job.draft_path)
    except (OSError, ValueError) as error:
        raise AgentInputBuildError(f"this job's draft could not be opened: {error}") from None


def _callback_facts(runs_dir, run_id, job, project_root, redactor):
    """This job's callback facts for its packet — never an exception out of this module.

    Registering runs a third-party client. Anything it raises other than the `OSError` `bind` already
    converts — an unreapable process, a job id the channel cannot make a directory name from — would
    leave `build_agent_invocation`'s only caller with an error outside the contract it catches, so the
    claimed job is neither failed nor released and the whole run ends on a traceback. An unusable
    channel is a state the packet already carries, with the reason, so that is what a failure becomes.
    """
    try:
        org = org_config_mod.load_org_config(project_root)
        return oob_mod.callback_for(
            runs_dir,
            run_id,
            job.job_id,
            server=org_config_mod.oob_server(org),
            token=org_config_mod.oob_token(org, org.get("creds_path")),
            redactor=redactor,
        )
    except Exception as error:  # noqa: BLE001 - carried as an unusable channel, never out of here
        return oob_mod.callback_packet(
            status=oob_mod.ChannelStatus.UNAVAILABLE,
            detail=f"the callback channel could not be registered: {type(error).__name__}: {error}",
        )


def build_agent_invocation(
    *,
    decision,
    job: WorkflowJob,
    target_spec,
    runs_dir,
    project_root,
    instance_root="",
    reports_dir="",
    scenario,
    session_read_boundary,
    redactor,
) -> BuiltAgentInvocation:
    """Build a job packet through the contract registry and invocation component."""
    from dastlib.workflow.agent_contracts import contract_for

    services = agent_invocation_mod.AgentInvocationServices(
        projection_factory=context_mod._Projection,
        contract_for=contract_for,
        recovery_context=context_mod._recovery_context,
        callback_facts=_callback_facts,
        job_work_dir=_job_work_dir,
        job_draft=_job_draft,
        digest=kernel_mod.canonical_digest,
        canonical=kernel_mod.canonical_json,
    )
    return agent_invocation_mod.build_agent_invocation(
        decision=decision,
        job=job,
        target_spec=target_spec,
        runs_dir=runs_dir,
        project_root=project_root,
        instance_root=instance_root,
        reports_dir=reports_dir,
        scenario=scenario,
        session_read_boundary=session_read_boundary,
        redactor=redactor,
        services=services,
    )
