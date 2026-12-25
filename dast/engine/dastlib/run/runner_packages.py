"""When the runner performs the package installs its jobs asked for; `host_toolchain` owns what one may be."""

from __future__ import annotations

import json
import logging
import os
import subprocess

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.run import host_toolchain as host_toolchain_mod, runner_engine as runner_engine_mod

logger = logging.getLogger("dast-runner")


def _requested_host_packages(scan_run_dir: str, job_id: str) -> tuple[str, ...]:
    """The packages a job's own failure result asks for, read from the result file the session wrote.

    From the deterministic result path rather than the ledger row: `requeue` clears the row's `error_ref`, and
    on a run with several sessions in flight the row can be back to `pending` before this is read — which
    would skip the install and let the retry meet the same missing binary.
    """
    runs_dir, run_id = os.path.dirname(scan_run_dir), os.path.basename(scan_run_dir)
    result_path = run_folder.workflow_result_file(runs_dir, run_id, job_id)
    try:
        with open(result_path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return ()
    return host_toolchain_mod.requested_packages(payload)


def install_requested_host_packages(
    project_root: str,
    run_id: str,
    scan_run_dir: str,
    pending,
    attempted,
    *,
    run=subprocess.run,
) -> None:
    """Install each requested package set once before affected jobs can be handed out again."""
    while pending:
        job_id = pending.pop(0)
        try:
            packages = _requested_host_packages(scan_run_dir, job_id)
        except ValueError as error:
            runner_engine_mod.record_terminal_issue(
                project_root,
                run_id,
                classification=workflow_models_mod.OperatorClassification.CONTRACT_DEFECT,
                impact=workflow_models_mod.OperatorImpact.AUDIT,
                action="Correct the job's host_packages request to a short list of distro package names",
                error=f"host package request from job {job_id} was refused: {error}",
                job=job_id,
                run=run,
            )
            continue
        if not packages:
            continue
        requested = frozenset(packages)
        if requested in attempted:
            logger.info("run %s: install of %s was already attempted for this run", run_id, ", ".join(packages))
            continue
        attempted.add(requested)
        command = host_toolchain_mod.normalized_apt_command(packages)
        logger.info("run %s: installing %s for job %s", run_id, ", ".join(packages), job_id)
        try:
            completed = run(
                command, capture_output=True, text=True, check=False, timeout=kernel_mod.HANG_BACKSTOP_SECONDS
            )
        except subprocess.TimeoutExpired:
            logger.error("run %s: install of %s did not finish", run_id, ", ".join(packages))
            continue
        except OSError as error:
            # A failed install of one package does not end the run: that invariant is the concurrency
            # spec's, and this call sits on the thread that drives every remaining phase.
            logger.error("run %s: install of %s could not run: %s", run_id, ", ".join(packages), error)
            continue
        if completed.returncode != 0:
            logger.error(
                "run %s: install of %s failed: %s", run_id, ", ".join(packages), (completed.stderr or "").strip()[:400]
            )
