"""The runner's calls into the engine: one subprocess protocol, and the driver authority those calls carry."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import subprocess
import sys
import threading

from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.reporting.command_display import EngineSubcommand
from dastlib.run.runner_models import PreparedJobDecision, RepairFinalizationDecision

logger = logging.getLogger("dast-runner")

_HOST_ENGINE_OPERATIONS = frozenset(
    (
        EngineSubcommand.WORKFLOW_NEXT,
        EngineSubcommand.WORKFLOW_OPERATION,
        EngineSubcommand.WORKFLOW_FINALIZE,
        EngineSubcommand.WORKFLOW_TERMINAL_ISSUE,
        EngineSubcommand.WORKFLOW_REPAIR_COMMIT,
        EngineSubcommand.WORKFLOW_REPAIR_DIAGNOSE,
    )
)
_DRIVER_AUTHORITIES: dict[str, object] = {}
_DRIVER_AUTHORITIES_LOCK = threading.Lock()


@contextlib.contextmanager
def held_driver_authority(run_id: str, lease):
    """Make one already-held kernel lease available only to this runner's engine subprocesses."""
    with _DRIVER_AUTHORITIES_LOCK:
        if run_id in _DRIVER_AUTHORITIES:
            raise RuntimeError(f"run {run_id!r} already registered driver authority")
        _DRIVER_AUTHORITIES[run_id] = lease
    try:
        yield
    finally:
        with _DRIVER_AUTHORITIES_LOCK:
            if _DRIVER_AUTHORITIES.get(run_id) is lease:
                del _DRIVER_AUTHORITIES[run_id]


def _engine_command(project_root: str, arguments: list[str]) -> list[str]:
    """The engine invocation, built here so no caller assembles an interpreter path of its own."""
    return [sys.executable, os.path.join(project_root, "dast", "engine", "dast_engine.py"), *arguments]


def engine_json(project_root: str, arguments: list[str], *, run=subprocess.run, timeout=None):
    """Run one engine query and return `(exit status, parsed JSON or None)`.

    The status is answered on rather than the output: the engine's refusal codes are the contract (3 is a
    query refusal, 4 a blocker), and a caller that read only stdout would treat a refusal as an empty
    answer.

    `timeout` is for a caller that holds something the run needs afterwards; the queries that only read
    leave it unset and wait as long as the engine takes.
    """
    protocol_arguments = list(arguments)
    pass_fds = ()
    if protocol_arguments and protocol_arguments[0] in _HOST_ENGINE_OPERATIONS:
        run_id = str(protocol_arguments[1] if len(protocol_arguments) > 1 else "")
        with _DRIVER_AUTHORITIES_LOCK:
            authority = _DRIVER_AUTHORITIES.get(run_id)
        if authority is not None:
            descriptor = authority.fileno()
            protocol_arguments.extend(["--authority-fd", str(descriptor)])
            pass_fds = (descriptor,)
    kwargs = {
        "capture_output": True,
        "text": True,
        "check": False,
        "timeout": timeout,
    }
    if pass_fds:
        kwargs["pass_fds"] = pass_fds
    result = run(_engine_command(project_root, protocol_arguments), **kwargs)
    if result.stderr:
        logger.info("engine %s: %s", arguments[0], result.stderr.strip())
    return result.returncode, _protocol_json_object(result.stdout)


def _protocol_json_object(text):
    """The one JSON object allowed on an engine protocol command's stdout, or ``None``.

    Mechanical progress belongs to the durable workflow journal and reaches AIST from there. Accepting a
    trailing object after arbitrary prose would hide a regression that leaked operator logs back into the
    machine protocol; the gateway therefore rejects the entire response unless stdout is exactly one JSON
    object (surrounding whitespace is harmless).
    """
    candidate = (text or "").strip()
    if not candidate:
        return None
    try:
        parsed = json.loads(candidate)
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def arm_activity(
    project_root: str, run_id: str, session_identity: str, *, disarm: bool = False, run=subprocess.run
) -> bool:
    """Arm (or disarm) one session's command log against this run, through the engine that owns the pointer.

    Returns whether it worked. A session that starts UNARMED writes nothing to `activity.jsonl`, so every
    verdict it records is downgraded to UNVERIFIED at the audit — after the run's whole spend. The caller
    refuses to start such a session; a failed disarm is only a stale pointer for a session id nothing
    reuses, so it is logged and left.
    """
    arguments = ["arm-activity", run_id, "--session", session_identity]
    status, _ = engine_json(project_root, [*arguments, *(["--disarm"] if disarm else [])], run=run)
    if status != 0:
        logger.error(
            "run %s: could not %s the command log for session %s (exit %s)",
            run_id,
            "disarm" if disarm else "arm",
            session_identity,
            status,
        )
    return status == 0


def hand_back(
    project_root: str,
    run_id: str,
    *,
    stopped=False,
    run=subprocess.run,
) -> None:
    """Invoke the one ledger-backed terminal hand-back service on every terminal path."""
    status, outcome = engine_json(
        project_root,
        [EngineSubcommand.WORKFLOW_FINALIZE, run_id, *(["--stopped"] if stopped else []), "--json"],
        run=run,
    )
    if status != 0 or not isinstance(outcome, dict) or not outcome.get("complete"):
        # Reported and carried on: teardown after a failed hand-back is still what releases the host's
        # connection. The operator's own durable events name exactly which sub-operation failed.
        logger.error("run %s: its closing result hand-back is incomplete (exit %s)", run_id, status)


def record_terminal_issue(
    project_root: str,
    run_id: str,
    *,
    classification: workflow_models_mod.OperatorClassification,
    impact: workflow_models_mod.OperatorImpact,
    action: str,
    error: str,
    phase: str = "",
    stage: str = "",
    job: str = "",
    session: str = "",
    run=subprocess.run,
) -> None:
    """Use the engine-owned operator-action accessor from the host runner."""
    status, _payload = engine_json(
        project_root,
        [
            EngineSubcommand.WORKFLOW_TERMINAL_ISSUE,
            run_id,
            "--classification",
            classification,
            "--impact",
            impact,
            "--action",
            action,
            "--error",
            error,
            "--phase",
            phase,
            "--stage",
            stage,
            "--job",
            job,
            "--session",
            session,
        ],
        run=run,
    )
    if status != 0:
        logger.error("run %s: could not persist terminal operator issue (exit %s)", run_id, status)


def finalize_settled_repair(
    project_root: str,
    run_id: str,
    job_id: str,
    attempt: int,
    *,
    decision: PreparedJobDecision | RepairFinalizationDecision,
    run=subprocess.run,
) -> None:
    """Publish a successful repair or persist a failed repair's typed terminal diagnosis."""
    status, job = engine_json(
        project_root, [EngineSubcommand.WORKFLOW_JOB, run_id, "--job", job_id, "--json"], run=run
    )
    if status != 0 or not isinstance(job, dict):
        return
    job_status = job.get("status")
    pending = workflow_models_mod.JobStatus.PUBLICATION_PENDING
    if job_status not in {pending, workflow_models_mod.JobStatus.FAILED}:
        return
    operation = (
        EngineSubcommand.WORKFLOW_REPAIR_COMMIT if job_status == pending else EngineSubcommand.WORKFLOW_REPAIR_DIAGNOSE
    )
    status, _outcome = engine_json(
        project_root,
        [operation, run_id, "--job", job_id, "--attempt", str(attempt), "--json"],
        run=run,
    )
    if status == 0:
        return
    logger.error("run %s: engine refused finalization for repair %s", run_id, job_id)
    record_terminal_issue(
        project_root,
        run_id,
        classification=workflow_models_mod.OperatorClassification.CONTRACT_DEFECT,
        impact=workflow_models_mod.OperatorImpact.AUDIT,
        action="Inspect the repair manifest and authoritative artifact; do not publish the candidate manually",
        error=f"{operation} exited {status}",
        phase=decision.phase,
        stage=decision.stage,
        job=job_id,
        run=run,
    )
