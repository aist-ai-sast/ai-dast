"""Recover workflow runs whose host supervisor exited before settlement."""

from __future__ import annotations

import contextlib
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger("dast-runner")


@dataclass(frozen=True)
class OrphanRecoveryServices:
    """Late-bound process, spool, and workflow operations used during recovery."""

    claimed_unfinished_runs: Callable[[str], list[tuple[str, str]]]
    acquire_driver_authority: Callable[[str, str], Any]
    live_sessions_for_run: Callable[..., tuple[Any, ...]]
    running_agent_claims: Callable[..., tuple[Any, ...]]
    scan_run_dir: Callable[[str, str], str]
    held_driver_authority: Callable[..., Any]
    engine_json: Callable[..., tuple[int, Any]]
    bridge_result_into_spool: Callable[[str, str], None]
    end_run: Callable[..., None]
    stop_sessions: Callable[..., None]
    fail_claims_no_worker_holds: Callable[..., None]
    spool_run_dir: Callable[[str, str], str]
    read_launch_request: Callable[[str], dict]
    launch_request_filename: str
    execute_workflow_run: Callable[..., int | dict]
    popen: Any
    thread: Callable[..., Any]
    has_held_work: Callable[[str, str], bool] = lambda _project, _run: False


class OrphanRecovery:
    """Settle abandoned claims or hand their runs back to the dispatcher exactly once."""

    def __init__(
        self,
        runs_root: str,
        project_root: str,
        *,
        services: OrphanRecoveryServices,
        grace_seconds: int,
        poll_seconds: int,
        scan_cli: str = "",
        run: Callable[..., Any],
    ) -> None:
        self._runs_root = runs_root
        self._project_root = project_root
        self._grace_seconds = grace_seconds
        self._poll_seconds = poll_seconds
        self._scan_cli = scan_cli
        self._run = run
        self._services = services
        self._adopted: set[str] = set()

    def sweep(self) -> list[str]:
        """Recover one snapshot of claimed runs and return those settled as failed."""
        settled = []
        try:
            unfinished = self._services.claimed_unfinished_runs(self._runs_root)
        except OSError:
            return settled
        for run_id, directory in unfinished:
            self._recover_one(run_id, directory, settled)
        return settled

    def _recover_one(
        self,
        run_id: str,
        directory: str,
        settled: list[str],
    ) -> None:
        lease = self._services.acquire_driver_authority(
            self._project_root, run_id
        )
        if lease is None:
            return
        try:
            scan_run_dir = self._services.scan_run_dir(self._project_root, run_id)
            live = self._services.live_sessions_for_run(self._project_root, run_id)
            claims = self._services.running_agent_claims(self._project_root, scan_run_dir, run_id)
            held = self._services.has_held_work(self._project_root, run_id)
        except Exception:
            lease.close()
            raise
        if live or claims or held:
            self._adopt(run_id, live, lease)
            return
        if run_id in self._adopted:
            lease.close()
            return
        with contextlib.suppress(Exception), self._services.held_driver_authority(
            run_id, lease
        ):
            self._services.engine_json(
                self._project_root,
                ["workflow-finalize", run_id, "--json"],
                run=self._run,
            )
        self._services.bridge_result_into_spool(scan_run_dir, directory)
        logger.warning(
            "Run %s was claimed but never finished; recording an unexplained exit",
            run_id,
        )
        self._services.end_run(
            self._runs_root,
            self._project_root,
            run_id,
            1,
            run=self._run,
        )
        settled.append(run_id)
        lease.close()

    def _adopt(self, run_id: str, sessions: tuple[Any, ...], lease: Any) -> None:
        if run_id in self._adopted:
            lease.close()
            return
        logger.info(
            "Run %s has %s live session(s) and no supervisor; recovering held jobs",
            run_id,
            len(sessions),
        )
        self._adopted.add(run_id)
        thread = self._services.thread(
            target=self._supervise,
            args=(run_id, sessions, lease),
            daemon=True,
        )
        try:
            thread.start()
        except Exception:
            self._adopted.discard(run_id)
            lease.close()
            raise

    def _supervise(
        self,
        run_id: str,
        sessions: tuple[Any, ...],
        lease: Any,
    ) -> None:
        """Fail closed the adopted attempts, then return the run to dispatch."""
        try:
            self._hand_back(run_id, sessions, lease)
        except Exception:
            logger.exception(
                "Run %s: adopted supervision failed; returning it to the sweep",
                run_id,
            )
        finally:
            self._adopted.discard(run_id)
            lease.close()

    def _hand_back(
        self,
        run_id: str,
        sessions: tuple[Any, ...],
        driver_lease: Any,
    ) -> None:
        directory = self._services.spool_run_dir(self._runs_root, run_id)
        scan_run_dir = self._services.scan_run_dir(self._project_root, run_id)
        self._services.stop_sessions(
            sessions,
            grace_seconds=self._grace_seconds,
            poll_seconds=self._poll_seconds,
        )
        self._services.fail_claims_no_worker_holds(
            self._project_root,
            scan_run_dir,
            run_id,
            detail="one-shot result channel was lost with its workflow driver",
        )
        request = self._services.read_launch_request(
            os.path.join(directory, self._services.launch_request_filename)
        )
        self._services.execute_workflow_run(
            runs_root=self._runs_root,
            project_root=self._project_root,
            run_id=run_id,
            request=request,
            scan_cli=self._scan_cli,
            scan_run_dir=scan_run_dir,
            spool_dir=directory,
            grace_seconds=self._grace_seconds,
            poll_seconds=self._poll_seconds,
            popen=self._services.popen,
            driver_lease=driver_lease,
        )
        logger.info("Run %s was adopted and driven on by the workflow", run_id)
