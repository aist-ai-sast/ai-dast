"""File bridge between the host runner's canonical run tree and gateway spool."""

from __future__ import annotations

import collections
import contextlib
import logging
import os
import shutil
import tempfile
import threading

from dastlib import kernel as kernel_mod, layout as layout_mod, message_blocks, run_folder

SCAN_CONTEXT_FILENAME = "integration-context.json"
SCAN_RESULT_FILENAME = run_folder.AIST_REPORT_FILENAME
SCAN_STATE_FILENAME = "run-state.json"
WORKFLOW_LIVE_FILES = (
    os.path.join("work", "jobs.json"),
    os.path.join("work", "sessions.json"),
    SCAN_STATE_FILENAME,
)

logger = logging.getLogger("dast-runner")


def scan_run_dir(project_root: str, run_id: str) -> str:
    """Return the run directory in the layout's canonical run tree, which honours DAST_HIST and DAST_INSTANCE_ROOT."""
    layout = layout_mod.resolve_project_layout({**os.environ, "DAST_PROJ": project_root})
    return run_folder.run_dir(layout.runs_dir, run_id)


def bridge_context_into_scan_tree(spool_dir: str, project_root: str, run_id: str) -> str:
    """Copy the integration context into a canonical run directory."""
    source = os.path.join(spool_dir, SCAN_CONTEXT_FILENAME)
    if not os.path.isfile(source):
        logger.warning("Run %s has no %s in the spool — nothing to bridge", run_id, SCAN_CONTEXT_FILENAME)
        return ""
    destination_dir = scan_run_dir(project_root, run_id)
    destination = os.path.join(destination_dir, SCAN_CONTEXT_FILENAME)
    try:
        run_folder.create_run_directory(destination_dir)
        if not _already_in_place(source, destination):
            shutil.copy2(source, destination)
    except OSError:
        logger.exception("Run %s: could not bridge %s into %s", run_id, SCAN_CONTEXT_FILENAME, destination_dir)
        return ""
    return destination_dir


def carry_stop_into_run(scan_run_dir: str) -> None:
    """Record in the run's tree the stop its spool holds; a run without a folder has nothing to stop."""
    marker = os.path.join(scan_run_dir, run_folder.STOP_SENTINEL_FILENAME)
    if not os.path.isdir(scan_run_dir) or os.path.exists(marker):
        return
    try:
        run_folder.write_stop_marker(marker)
    except OSError:
        logger.exception("Could not record the stop request in %s", scan_run_dir)


def bridge_result_into_spool(scan_run_dir: str, spool_dir: str) -> None:
    """Copy the report and audited run state back to the gateway spool."""
    if not scan_run_dir:
        return
    for filename in (SCAN_RESULT_FILENAME, SCAN_STATE_FILENAME):
        source = os.path.join(scan_run_dir, filename)
        if not os.path.isfile(source):
            continue
        destination = os.path.join(spool_dir, filename)
        if _already_in_place(source, destination):
            continue
        try:
            shutil.copy2(source, destination)
        except OSError:
            logger.exception("Could not bridge %s back into the spool", filename)


def mirror_workflow_live_state(
    scan_run_dir: str,
    spool_dir: str,
    stopped: threading.Event,
) -> None:
    """Keep gateway-visible workflow projections current until stopped."""
    while not stopped.is_set():
        for relative in WORKFLOW_LIVE_FILES:
            _mirror_workflow_live_file(scan_run_dir, spool_dir, relative)
        stopped.wait(0.2)
    for relative in WORKFLOW_LIVE_FILES:
        _mirror_workflow_live_file(scan_run_dir, spool_dir, relative)


def report_refused_tools(log_path: str, run_id: str) -> None:
    """Log every permission-denied tool call recorded in a session stream."""
    refused: collections.Counter[str] = collections.Counter()
    try:
        for event, _line in kernel_mod.jsonl_rows(log_path):
            if event is None:
                continue
            if event.get("subtype") == message_blocks.SystemSubtype.PERMISSION_DENIED:
                refused[str(event.get("tool_name") or "unnamed")] += 1
    except FileNotFoundError:
        # A run whose session log was never written refused nothing.
        return
    except OSError:
        # Returning quietly would read exactly like a run nothing was refused in, so the failure is
        # published and whatever was counted before it still is.
        logger.exception("Run %s: the session log could not be read for refused tool calls", run_id)
    if refused:
        logger.error(
            "Run %s was refused %s tool call(s): %s",
            run_id,
            sum(refused.values()),
            ", ".join(f"{tool} x{count}" for tool, count in sorted(refused.items())),
        )


def _already_in_place(source: str, destination: str) -> bool:
    try:
        return os.path.exists(destination) and os.path.samefile(source, destination)
    except OSError:
        return False


def _mirror_workflow_live_file(scan_run_dir: str, spool_dir: str, relative: str) -> None:
    source = os.path.join(scan_run_dir, relative)
    destination = os.path.join(spool_dir, relative)
    if not os.path.isfile(source) or _already_in_place(source, destination):
        return
    try:
        if os.path.isfile(destination) and os.stat(source).st_mtime_ns == os.stat(destination).st_mtime_ns:
            return
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".workflow-live-", dir=os.path.dirname(destination))
        os.close(descriptor)
        try:
            shutil.copy2(source, temporary)
            os.replace(temporary, destination)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(temporary)
    except OSError as error:
        logger.error("Could not mirror live workflow file %s: %s", relative, error)
