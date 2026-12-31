"""One claimed agent job on the deployed host: its session run and corrected, or its claim failed.

The composition root of `runner_session` and `runner_one_shot`: it binds their operations to this host's stores,
sandbox and session registry, and owns how a claim whose session did not settle is released.
"""

from __future__ import annotations

import logging
import os
import subprocess
import threading
from dataclasses import replace

from dastlib import (
    host_run_spool as spool_mod,
    layout as layout_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.agent_execution_models import AgentOutcome
from dastlib.run import (
    prepared_services as prepared_services_mod,
    repair_staging as repair_staging_mod,
    result_correction as result_correction_mod,
    runner_engine as runner_engine_mod,
    runner_host as runner_host_mod,
    session_processes as session_processes_mod,
    session_registry as session_registry_mod,
    session_sandbox as session_sandbox_mod,
)
from dastlib.run.runner_models import PreparedJobDecision, RecoveredJobClaim, SessionOutcome
from dastlib.run.runner_one_shot import OneShotRequest, OneShotServices, launch_one_shot_job, recovered_response
from dastlib.run.runner_session import (
    JobSessionRequest,
    JobSessionServices,
    PreparedLaunch,
    run_job_session,
)
from dastlib.scan_launch import (
    build_continuation_input,
    build_job_input,
    build_job_launch_command,
    job_session_id,
    resume_job_launch_command,
)
from dastlib.workflow import agent_result as agent_result_mod, store as workflow_store_mod

logger = logging.getLogger("dast-runner")


def run_claimed_job(
    *,
    runs_root: str,
    project_root: str,
    run_id: str,
    decision,
    scan_cli: str,
    scan_run_dir: str,
    spool_dir: str,
    grace_seconds: int,
    poll_seconds: int,
    popen,
    run=subprocess.run,
    mirror_stop: bool = True,
    pending_installs=None,
) -> SessionOutcome:
    """Run one workflow job with the deployed host session operations."""
    request = JobSessionRequest(
        runs_root=runs_root,
        project_root=project_root,
        run_id=run_id,
        scan_cli=scan_cli,
        scan_run_dir=scan_run_dir,
        spool_dir=spool_dir,
        grace_seconds=grace_seconds,
        poll_seconds=poll_seconds,
        popen=popen,
        engine_run=run,
        mirror_stop=mirror_stop,
        pending_installs=pending_installs,
    )
    services = JobSessionServices(
        session_identity=job_session_id,
        register_session=session_registry_mod.register,
        build_launch_command=build_job_launch_command,
        build_job_input=build_job_input,
        build_continuation_input=build_continuation_input,
        resume_launch_command=resume_job_launch_command,
        prepare_repair_sandbox=repair_staging_mod.prepare,
        build_session_sandbox=session_sandbox_mod.build,
        reach_services=prepared_services_mod.reach,
        record_terminal_issue=runner_engine_mod.record_terminal_issue,
        fail_prepared_job=fail_prepared_job,
        stop_requested=runner_host_mod.stop_requested,
        launch_one_shot_job=launch_claimed_session,
        apply_agent_result=agent_result_mod.apply_agent_result,
        job_layout=job_layout,
        correct_in_session=_corrected_in_session,
        finalize_settled_repair=runner_engine_mod.finalize_settled_repair,
        sandbox_errors=(OSError, ValueError, session_sandbox_mod.SandboxUnavailable),
        invalid_agent_result=agent_result_mod.AgentResultInvalid,
        proposals_returned=agent_result_mod.AgentProposalsReturned,
        result_apply_errors=(OSError, ValueError, workflow_store_mod.JobConflict),
    )
    return run_job_session(request, decision, services)


def _corrected_in_session(
    request: JobSessionRequest, prepared: PreparedJobDecision, launched: PreparedLaunch, *, refusal, compose,
):
    """Give the same session one correction turn for a refused result or a wait that ended unanswered.

    Returns the turn's `CorrectionResult` and keeps both turns' usage on the same durable attempt.
    """
    logger.info("run %s: asking %s to correct its answer in the same session", request.run_id, prepared.job_id)

    def launch(resumed, instruction):
        return launch_claimed_session(
            request, prepared, replace(launched, command=resumed, instruction=instruction), waits_allowed=False)

    def accept(raw_result):
        return agent_result_mod.apply_agent_result(
            layout=job_layout(request.project_root, request.scan_run_dir),
            decision=prepared.result_decision(),
            raw_result=raw_result,
        )

    corrected = result_correction_mod.correct_in_session(
        command=launched.command, refusal=refusal, launch=launch, accept=accept,
        invalid_result=(OSError, ValueError, workflow_store_mod.JobConflict), compose=compose,
    )
    if not corrected.accepted:
        logger.error("run %s: corrected result for %s was refused too: %s",
                     request.run_id, prepared.job_id, corrected.refusal)
    return corrected


def launch_claimed_session(
    request: JobSessionRequest, prepared: PreparedJobDecision, launch: PreparedLaunch, *, waits_allowed=True,
) -> SessionOutcome:
    """Launch one job through the one-packet session protocol."""
    mirrors_stop = request.mirror_stop and prepared.watches_stop
    return launch_one_shot_job(
        OneShotRequest(
            runs_root=request.runs_root,
            project_root=request.project_root,
            run_id=request.run_id,
            command=launch.command,
            instruction=launch.instruction,
            session_identity=launch.session_identity,
            attribution=session_registry_mod.SessionAttribution(
                job_id=prepared.job_id, attempt=prepared.attempt, phase=prepared.phase),
            scan_run_dir=request.scan_run_dir,
            sentinel_path=os.path.join(request.spool_dir, run_folder.STOP_SENTINEL_FILENAME),
            watches_stop=prepared.watches_stop,
            mirror_path=(run_folder.stop_sentinel_file(os.path.dirname(request.scan_run_dir), request.run_id)
                         if mirrors_stop else ""),
            grace_seconds=request.grace_seconds,
            poll_seconds=request.poll_seconds,
            popen=request.popen,
            engine_run=request.engine_run,
            connection=launch.connection,
            waits_allowed=waits_allowed,
        ),
        OneShotServices(
            arm_activity=runner_engine_mod.arm_activity,
            job_layout=job_layout,
            project_redactor=secret_scrub_mod.project_redactor,
            register_session=session_registry_mod.register,
            watch_for_stop=session_processes_mod.watch_for_stop,
            thread=threading.Thread,
            open_session_log=runner_host_mod.open_session_log,
            stream_appender=spool_mod.stream_appender,
        ),
    )


def job_layout(project_root, scan_run_dir):
    runs_dir = os.path.abspath(os.path.dirname(scan_run_dir))
    history_dir = os.path.dirname(runs_dir)
    return layout_mod.resolve_project_layout(
        {
            **os.environ,
            "DAST_PROJ": os.path.abspath(project_root),
            "DAST_HIST": history_dir,
        },
        module_file=__file__,
    )


def _fail_claim(
    project_root,
    scan_run_dir,
    decision,
    detail,
    *,
    repeat_is_futile=False,
    execution_started=True,
    answered=False,
    log_message,
):
    layout = job_layout(project_root, scan_run_dir)
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    store = workflow_store_mod.WorkflowStore(
        layout.runs_dir,
        reports_dir=layout.reports_dir,
        project_root=layout.project_root,
        redactor=redactor,
        layout=layout,
    )
    if execution_started and workflow_models_mod.may_have_external_side_effects(
        decision.agent_contract,
        decision.work_order.env_rules,
        decision.work_order.required_outputs,
    ):
        detail = f"side_effect_outcome_unknown: {detail}"
    cause = workflow_models_mod.FailureCause(
        futile=repeat_is_futile,
        execution=workflow_models_mod.ExecutionFailure(started=execution_started),
        answered=answered,
    )
    try:
        if store.accepted_agent_result(decision.run_id, decision.job_id) is not None:
            # The publication owner retains the claim and retries mechanical publication; never
            # turn an accepted answer into a new paid investigation after a local write failure.
            return
        if store.acknowledge_stopped(decision.run_id, decision.job_id, decision.claim_token):
            return
        store.fail(
            decision.run_id,
            decision.job_id,
            decision.claim_token,
            workflow_models_mod.JobFailure(outcome=AgentOutcome.FAILED, detail=redactor(detail)),
            cause=cause,
        )
    except (
        workflow_store_mod.JobConflict,
        workflow_store_mod.JobInvalid,
        workflow_store_mod.JobNotFound,
        workflow_store_mod.WorkflowRunNotFound,
    ):
        logger.exception(log_message, decision.job_id)


def fail_prepared_job(
    scan_run_dir,
    project_root,
    decision: PreparedJobDecision,
    detail,
    *,
    repeat_is_futile=False,
    execution_started=True,
    answered=False,
):
    """Fail the still-held claim without asking a model or parsing prose.

    `repeat_is_futile` is judged by the caller against the rule `domain.workflow_models.RetryPolicy`
    states, and is not restated here; `answered` says the session returned a result the job did not complete on.
    The result stored is the host's own sentence either way, which is what `execution_failure` marks.
    """
    _fail_claim(
        project_root,
        scan_run_dir,
        decision,
        detail,
        repeat_is_futile=repeat_is_futile,
        execution_started=execution_started,
        answered=answered,
        log_message="could not fail refused agent result for %s",
    )


def fail_recovered_job(project_root, scan_run_dir, decision: RecoveredJobClaim, detail):
    """Replay a cleanly exited attempt's retained answer before considering new research."""
    try:
        response = recovered_response(
            os.path.dirname(scan_run_dir), decision.run_id,
            session_id=job_session_id(decision.run_id, decision.job_id,
                                     decision.work_order.session_attempts.start),
            attempt=decision.attempt,
        )
        if response is not None and not decision.work_order.disposition:
            held = agent_result_mod.held_decision_for(
                decision.work_order, runs_dir=os.path.dirname(scan_run_dir),
                run_id=decision.run_id, claim_token=decision.claim_token,
            )
            agent_result_mod.apply_agent_result(
                layout=job_layout(project_root, scan_run_dir), decision=held, raw_result=response,
            )
            return
    except (OSError, ValueError, session_sandbox_mod.SandboxUnavailable, workflow_store_mod.JobConflict,
            workflow_store_mod.JobInvalid) as error:
        logger.warning("run %s: retained answer for %s could not be replayed: %s",
                       decision.run_id, decision.job_id, error)
    _fail_claim(
        project_root,
        scan_run_dir,
        decision,
        detail,
        log_message="could not fail recovered one-shot job %s",
    )


def running_agent_claims(project_root: str, scan_run_dir: str, run_id: str):
    """Return typed durable running claims; the registry is only process evidence."""
    try:
        layout = job_layout(project_root, scan_run_dir)
        store = workflow_store_mod.WorkflowStore(
            layout.runs_dir,
            reports_dir=layout.reports_dir,
            project_root=layout.project_root,
            layout=layout,
        )
        ledger = store.ledger(run_id)
    except (
        OSError,
        ValueError,
        workflow_store_mod.WorkflowRunNotFound,
        workflow_store_mod.WorkflowRunInvalid,
    ) as error:
        logger.warning("run %s: cannot enumerate durable agent claims: %s", run_id, error)
        return ()
    claims = []
    for job in ledger.jobs:
        if (job.status != workflow_models_mod.JobStatus.RUNNING
                or job.executor != workflow_models_mod.JobExecutor.AGENT):
            continue
        try:
            claims.append(RecoveredJobClaim.from_job(run_id, job))
        except ValueError as error:
            logger.error("run %s: cannot recover job %s: %s", run_id, job.job_id, error)
    return tuple(claims)
