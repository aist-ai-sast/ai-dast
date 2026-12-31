"""Asks a dependency whether it serves, by the command its preparation recorded for it."""

from __future__ import annotations

import os
import subprocess
import time

from dastlib import org_config, run_folder
from dastlib.registry import targets as targets_mod
from dastlib.run import prepared_services, session_processes, session_sandbox, snapshot_http


def serves(command: str, *, layout, run_id) -> bool | None:
    """Whether `command` exits 0, asked again before a refusal is believed; None when it did not run to its end:
    the host could not start it, the run was stopped, or it outlasted the operator's bound on one operation
    (`OperationPolicy`).

    It runs behind the boundary of the run's sessions, beside the services the run's preparation started. The caller
    holds no lock of the run: the command may take that whole bound.
    """
    longest = org_config.operation_policy(org_config.load_org_config(layout.project_root)).maximum_seconds
    stop = run_folder.stop_sentinel_file(layout.runs_dir, run_id)
    try:
        socket = prepared_services.running_socket(layout.run_services_dir, run_id)
        argv = session_sandbox.build(
            ["/bin/sh", "-c", command], session_sandbox.boundary_of_run(layout, run_id), services_socket=socket).command
        for attempt in range(snapshot_http.ANSWER_RETRIES + 1):
            if attempt:
                time.sleep(snapshot_http.ANSWER_RETRY_SECONDS)
            answer = _exits_zero(argv, stop=stop, longest=longest)
            if answer is not False:
                return answer
        return False
    except (OSError, session_sandbox.SandboxUnavailable, targets_mod.LaunchSpecUnavailable):
        return None


def _exits_zero(argv, *, stop, longest) -> bool | None:
    """The command's answer, or None when it was ended before it gave one."""
    ended = []
    process = subprocess.Popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, env=dict(os.environ), start_new_session=True)
    until = time.monotonic() + longest
    session_processes.watch_for_stop(
        process=process, sentinel_path=stop, requested=lambda: time.monotonic() >= until,
        grace_seconds=session_processes.OPERATION_GRACE_SECONDS,
        poll_seconds=session_processes.OPERATION_POLL_SECONDS, on_stopped=ended.append)
    return None if ended else process.wait() == 0
