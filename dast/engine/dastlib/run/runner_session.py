"""Execute one prepared workflow job in a host-managed agent session."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dastlib import claude_backend, org_config, secret_scrub
from dastlib.domain.workflow_models import OperatorClassification, OperatorImpact
from dastlib.run import session_registry
from dastlib.run.result_correction import CorrectionResult
from dastlib.run.runner_models import PreparedJobDecision, SessionOutcome
from dastlib.workflow import launch_authority

logger = logging.getLogger("dast-runner")


@dataclass(frozen=True)
class JobSessionRequest:
    """Host context that stays constant while one workflow claim is executed."""

    runs_root: str
    project_root: str
    run_id: str
    scan_cli: str
    scan_run_dir: str
    spool_dir: str
    grace_seconds: int
    poll_seconds: int
    popen: Any
    engine_run: Callable[..., Any]
    mirror_stop: bool = True
    pending_installs: list[str] | None = None


@dataclass(frozen=True)
class JobSessionServices:
    """Late-bound host operations owned by the deployment runner."""

    session_identity: Callable[..., str]
    register_session: Callable[..., session_registry.SessionRecord | None]
    build_launch_command: Callable[..., list[str]]
    build_job_input: Callable[[str], str]
    build_continuation_input: Callable[[str], str]
    resume_launch_command: Callable[[list[str]], list[str]]
    prepare_repair_sandbox: Callable[..., Any]
    build_session_sandbox: Callable[..., Any]
    record_terminal_issue: Callable[..., None]
    fail_prepared_job: Callable[..., None]
    stop_requested: Callable[[str], bool]
    launch_one_shot_job: Callable[..., SessionOutcome]
    apply_agent_result: Callable[..., Any]
    job_layout: Callable[..., Any]
    correct_in_session: Callable[..., CorrectionResult]
    finalize_settled_repair: Callable[..., None]
    repair_sandbox_errors: tuple[type[BaseException], ...]
    session_sandbox_errors: tuple[type[BaseException], ...]
    invalid_agent_result: type[BaseException]
    result_apply_errors: tuple[type[BaseException], ...]


@dataclass(frozen=True)
class _PreparedLaunch:
    command: list[str]
    instruction: str
    session_identity: str
    connection: claude_backend.ClaudeConnection


def run_job_session(
    request: JobSessionRequest,
    decision: PreparedJobDecision | Mapping[str, Any],
    services: JobSessionServices,
) -> SessionOutcome:
    """Execute and settle one claimed job without owning dispatcher policy."""
    try:
        prepared = (
            decision
            if isinstance(decision, PreparedJobDecision)
            else PreparedJobDecision.model_validate(decision, context={"expected_run_id": request.run_id})
        )
    except (TypeError, ValueError) as error:
        logger.error("run %s: invalid prepared job decision: %s", request.run_id, error)
        return SessionOutcome(1, None)

    with ExitStack() as cleanup:
        layout = services.job_layout(request.project_root, request.scan_run_dir)
        try:
            connection = cleanup.enter_context(claude_backend.prepare_connection(
                org_config.load_org_config(layout.instance_root), state_directory=Path(layout.history_dir),
                acceptance_directory=Path(layout.history_dir), inherited=os.environ,
                redactor=secret_scrub.project_redactor(layout.instance_root, layout.database_path),
                # The operator ended the run: its closing job releases what it can now, within its own retries.
                waits_out_capacity=not services.stop_requested(request.spool_dir),
            ))
        except (ValueError, OSError) as error:
            detail = f"Claude backend could not be configured: {error}"
            services.fail_prepared_job(request.scan_run_dir, request.project_root, prepared, detail,
                                       execution_started=False)
            return SessionOutcome(1, None, detail, process_started=False)
        return _run_connected_job(request, prepared, services, connection)


def _run_connected_job(request, prepared, services, connection):
    launch = _prepare_launch(request, prepared, services, connection)
    if launch is None:
        return SessionOutcome(1, None)

    outcome = services.launch_one_shot_job(
        runs_root=request.runs_root,
        project_root=request.project_root,
        run_id=request.run_id,
        command=launch.command,
        instruction=launch.instruction,
        session_identity=launch.session_identity,
        job_id=prepared.job_id,
        attempt=prepared.attempt,
        phase=prepared.phase,
        scan_run_dir=request.scan_run_dir,
        spool_dir=request.spool_dir,
        grace_seconds=request.grace_seconds,
        poll_seconds=request.poll_seconds,
        popen=request.popen,
        engine_run=request.engine_run,
        mirror_stop=request.mirror_stop,
        watch_stop=prepared.watches_stop,
        connection=connection,
    )
    _settle_session_result(request, prepared, launch, outcome, services)
    if prepared.is_repair:
        services.finalize_settled_repair(
            request.project_root,
            request.run_id,
            prepared.job_id,
            prepared.attempt,
            decision=prepared,
            run=request.engine_run,
        )
    if request.pending_installs is not None and prepared.work_order.required:
        request.pending_installs.append(prepared.job_id)
    return outcome


def _prepare_launch(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    services: JobSessionServices,
    connection: claude_backend.ClaudeConnection,
) -> _PreparedLaunch | None:
    session_attempt = prepared.session_attempt or prepared.attempt
    identity = services.session_identity(request.run_id, prepared.job_id, session_attempt)
    services.register_session(
        os.path.dirname(request.scan_run_dir),
        request.run_id,
        session_id=identity,
        facts=session_registry.SessionUpdate(
            job_id=prepared.job_id,
            attempt=prepared.attempt,
            session_attempt=session_attempt,
            phase=prepared.phase,
            agent_type=prepared.agent_profile,
            task=prepared.work_order.objective,
        ),
    )
    logger.info(
        "run %s: handing out %s (phase %s)",
        request.run_id,
        prepared.job_id,
        prepared.phase,
    )
    try:
        command = services.build_launch_command(
            request.run_id,
            prepared.job_id,
            session_attempt,
            scan_cli=request.scan_cli,
            agent_profile=prepared.agent_profile,
            result_schema=prepared.result_schema,
        )
        layout = services.job_layout(request.project_root, request.scan_run_dir)
        bundle = launch_authority.bundle_for_run(
            layout.runs_dir, request.run_id, database_path=layout.database_path,
        )
        if bundle is not None:
            bundle.verify()
        directories = [request.scan_run_dir, *((bundle.directory,) if bundle else ())]
        # CLI permission grants follow the instance layout; the scenario's physical masks still
        # decide what a session can read. Legacy runbooks and source clones can live outside the engine.
        for directory in (layout.target_specs_dir, layout.target_sources_dir):
            path = Path(directory).resolve()
            if (path.is_dir() and not path.is_relative_to(Path(layout.project_root).resolve())
                    and not any(path.is_relative_to(Path(mask).resolve()) for mask in prepared.session_read_boundary)):
                directories.append(str(path))
        for directory in dict.fromkeys(directories):
            command.extend(("--add-dir", directory))
        instruction = services.build_job_input(prepared.agent_input)
        if session_attempt != prepared.attempt:
            instruction = services.build_continuation_input(prepared.agent_input)
            command = services.resume_launch_command(command)
    except (TypeError, ValueError) as error:
        services.fail_prepared_job(
            request.scan_run_dir,
            request.project_root,
            prepared,
            f"invalid prepared launch: {error}",
            repeat_is_futile=True,
            execution_started=False,
        )
        return None

    command = _apply_read_boundary(request, prepared, command, services, connection)
    if not command:
        services.fail_prepared_job(
            request.scan_run_dir,
            request.project_root,
            prepared,
            "job session could not be safely launched",
            repeat_is_futile=True,
            execution_started=False,
        )
        return None
    return _PreparedLaunch(list(command), instruction, identity, connection)


def _apply_read_boundary(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    command: list[str],
    services: JobSessionServices,
    connection: claude_backend.ClaudeConnection,
) -> list[str]:
    masked_paths = prepared.session_read_boundary
    unusable_masks = tuple(path for path in masked_paths if not os.path.isabs(path))
    if not prepared.boundary_declared or unusable_masks:
        detail = (
            "omitted session_read_boundary"
            if not prepared.boundary_declared
            else "declared a session read boundary that is not absolute: " + ", ".join(unusable_masks)
        )
        logger.error(
            "run %s: decision for job %s %s",
            request.run_id,
            prepared.job_id,
            detail,
        )
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.ENGINE_DEFECT,
            impact=OperatorImpact.AUDIT,
            action="Align the engine this runner drives with the runner itself; its handout does not "
            "carry a session read boundary this runner can apply, so no session may be launched",
            error=f"workflow-next decision {detail}",
            phase=prepared.phase,
            stage=prepared.stage,
            job=prepared.job_id,
            run=request.engine_run,
        )
        return []
    writable = (str(connection.config_directory),) if connection.config_directory else ()
    if prepared.is_repair:
        return _prepare_repair_boundary(request, prepared, command, services, writable)
    # Every job owns a PID namespace, including scenarios without read masks. A detached
    # shell/setsid child must not outlive its claim and interfere with the next experiment.
    return _prepare_session_boundary(request, prepared, command, services, writable)


def _prepare_repair_boundary(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    command: list[str],
    services: JobSessionServices,
    writable_paths: tuple[str, ...],
) -> list[str]:
    try:
        sandbox = services.prepare_repair_sandbox(
            command,
            project_root=request.project_root,
            runs_dir=os.path.dirname(request.scan_run_dir),
            run_id=request.run_id,
            job_id=prepared.job_id,
            session_attempt=prepared.session_attempt or prepared.attempt,
            masked_paths=prepared.session_read_boundary,
            writable_paths=writable_paths,
        )
    except services.repair_sandbox_errors as error:
        logger.error(
            "run %s: repair sandbox refused job %s: %s",
            request.run_id,
            prepared.job_id,
            error,
        )
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.INFRASTRUCTURE,
            impact=OperatorImpact.AUDIT,
            action="Verify bubblewrap support on the scanning host before retrying repair",
            error=f"repair sandbox unavailable: {error}",
            phase=prepared.phase,
            stage=prepared.stage,
            job=prepared.job_id,
            run=request.engine_run,
        )
        return []
    logger.info(
        "run %s: repair %s is confined to %s",
        request.run_id,
        prepared.job_id,
        sandbox.staging_dir,
    )
    return list(sandbox.command)


def _prepare_session_boundary(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    command: list[str],
    services: JobSessionServices,
    writable_paths: tuple[str, ...],
) -> list[str]:
    try:
        sandbox = services.build_session_sandbox(
            command,
            project_root=request.project_root,
            note_dir=request.scan_run_dir,
            masked_paths=prepared.session_read_boundary,
            die_with_parent=True,
            writable_paths=writable_paths,
        )
    except services.session_sandbox_errors as error:
        logger.error(
            "run %s: read boundary unavailable for job %s: %s",
            request.run_id,
            prepared.job_id,
            error,
        )
        services.record_terminal_issue(
            request.project_root,
            request.run_id,
            classification=OperatorClassification.INFRASTRUCTURE,
            impact=OperatorImpact.AUDIT,
            action="Verify bubblewrap support on the scanning host; this scenario's jobs do not run "
            "without their read boundary, and the run stops rather than retrying every job against "
            "the same missing mechanism",
            error=f"session read boundary unavailable: {error}",
            phase=prepared.phase,
            stage=prepared.stage,
            job=prepared.job_id,
            run=request.engine_run,
        )
        return []
    logger.info(
        "run %s: job %s cannot read %s",
        request.run_id,
        prepared.job_id,
        ", ".join(sandbox.masked_paths),
    )
    return list(sandbox.command)


def _settle_session_result(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    launch: _PreparedLaunch,
    outcome: SessionOutcome,
    services: JobSessionServices,
) -> None:
    if outcome.structured_output is None and outcome.wait_unanswered:
        # The evidence is in the session; it settles from it in one correction turn like a refused result.
        _correct_refused_result(request, prepared, launch, outcome.detail, services, answered=False)
        return
    if outcome.structured_output is None:
        services.fail_prepared_job(
            request.scan_run_dir,
            request.project_root,
            prepared,
            outcome.detail,
            **({"repeat_is_futile": True} if outcome.repeat_is_futile else {}),
            **({"execution_started": False} if not outcome.process_started else {}),
        )
        return
    try:
        services.apply_agent_result(
            layout=services.job_layout(request.project_root, request.scan_run_dir),
            decision=prepared.result_decision(),
            raw_result=outcome.structured_output,
        )
    except services.invalid_agent_result as error:
        _correct_refused_result(request, prepared, launch, str(error), services, answered=True)
    except services.result_apply_errors as error:
        logger.error(
            "run %s: result for %s could not be applied: %s",
            request.run_id,
            prepared.job_id,
            error,
        )
        services.fail_prepared_job(
            request.scan_run_dir,
            request.project_root,
            prepared,
            f"agent result could not be applied: {error}",
            answered=True,
        )


def _correct_refused_result(
    request: JobSessionRequest,
    prepared: PreparedJobDecision,
    launch: _PreparedLaunch,
    refusal: str,
    services: JobSessionServices,
    *,
    answered: bool,
) -> None:
    """Ask the session to correct its refused or missing answer, and fail the job if it cannot.

    `answered` says whether the session returned a result in the first place, rather than only a wait; a
    result the correction turn returns counts too.
    """
    logger.error(
        "run %s: result for %s was refused: %s",
        request.run_id,
        prepared.job_id,
        refusal,
    )
    corrected = services.correct_in_session(
        runs_root=request.runs_root,
        project_root=request.project_root,
        run_id=request.run_id,
        command=launch.command,
        refusal=refusal,
        session_identity=launch.session_identity,
        job_id=prepared.job_id,
        attempt=prepared.attempt,
        prepared=prepared,
        scan_run_dir=request.scan_run_dir,
        spool_dir=request.spool_dir,
        grace_seconds=request.grace_seconds,
        poll_seconds=request.poll_seconds,
        popen=request.popen,
        engine_run=request.engine_run,
        mirror_stop=request.mirror_stop,
        connection=launch.connection,
    )
    if corrected.accepted:
        return
    refusals = "; then after correction: ".join(part for part in (refusal, corrected.refusal) if part)
    services.fail_prepared_job(
        request.scan_run_dir,
        request.project_root,
        prepared,
        f"agent result refused: {refusals}",
        repeat_is_futile=True,
        answered=answered or corrected.answered,
    )
