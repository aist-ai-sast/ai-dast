"""Execute a registered experiment through the existing sandbox and process-stop owner."""

from __future__ import annotations

import os
import shlex
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from datetime import UTC, datetime

from dastlib import current_run, kernel, run_folder, secret_scrub
from dastlib.domain.operation_models import OperationExecution
from dastlib.preparation.models import PreparationRequest
from dastlib.run import (
    activity_writer,
    memory_kills,
    prepared_services,
    runner_host,
    session_registry,
    session_sandbox,
)
from dastlib.workflow.agent_contracts import contract_for
from dastlib.workflow.operations import stop_requested

OUTPUT_LIMIT = 64 * 1024 * 1024


@dataclass
class _StopWatch:
    """Why this experiment should stop, asked repeatedly while it runs.

    It carries the reason out of the supervising thread, because what ended the process is what the
    operator reads afterwards — and each of these reasons leaves the experiment's own outcome unknown.
    """

    store: object
    run_id: str
    job_id: str
    claim_token: str
    deadline: datetime
    output: object
    detail: str = ""
    uncertain: bool = False

    def __call__(self):
        if datetime.now(UTC) >= self.deadline:
            return self._stop("experiment deadline reached")
        if os.fstat(self.output.fileno()).st_size >= OUTPUT_LIMIT:
            return self._stop("experiment output limit reached")
        try:
            held = next(row for row in self.store.ledger(self.run_id).jobs if row.job_id == self.job_id)
        except (OSError, ValueError, StopIteration):
            return self._stop("operation authority unreadable")
        return bool(held.disposition or held.claim_token != self.claim_token
                    or stop_requested(self.store.runs_dir, self.run_id, held))

    def _stop(self, detail):
        self.detail, self.uncertain = detail, True
        return True


def _read_boundary(layout, run_id):
    """What this run's scenario hides from a process of its own, resolved from the run's own spec.

    The same owner the session launcher reads, rather than the job's input packet: the packet sits in
    a tree the session can write, and a boundary a process could widen for itself is not one. A
    boundary that cannot be resolved raises, so the experiment does not run wide open.
    """
    from dastlib.registry import targets
    from dastlib.scenarios import registry

    masked = (
        *registry.scenario_for(targets.launch_spec(layout.runs_dir, run_id)).read_boundary(layout),
        layout.preparation_dir,
    )
    unusable = tuple(path for path in masked if not os.path.isabs(path))
    if unusable:
        raise ValueError("scenario declared a read boundary that is not absolute: " + ", ".join(unusable))
    return masked


def execute(store, run_id, job_id, claim_token, *, attempt, layout, popen=subprocess.Popen,
            sandbox_builder=session_sandbox.build):
    operation = store.start_operation(run_id, job_id, claim_token, attempt=attempt)
    if operation is None:
        return
    job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
    phase = job.phase
    redactor = secret_scrub.project_redactor(layout.project_root, layout.database_path)
    if isinstance(operation.request, PreparationRequest):
        from dastlib.run.runner_preparation import RunPreparation

        result = RunPreparation(store, run_id, job_id, claim_token, attempt=attempt).execute(operation)
        # The container has a group of its own; its receipt says what was killed there, and its detail says so.
        memory_killed = result.preparation.memory_killed
        detail = result.detail
    else:
        kills_before = memory_kills.current()
        result = _execute_process(store, run_id, job_id, claim_token, attempt=attempt, layout=layout,
                                  operation=operation, job=job, redactor=redactor,
                                  popen=popen, sandbox_builder=sandbox_builder)
        kills_after = memory_kills.current()
        memory_killed = None not in (kills_before, kills_after) and kills_after.rose_since(kills_before)
        detail = " ".join(filter(None, (result.detail, memory_kills.OPERATION_NOTICE if memory_killed else "")))
    command = redactor(shlex.join(operation.request.argv))
    record = activity_writer.ActivityRow(
        ts=kernel.now_iso(), agent=operation.operation_id,
        agent_type=activity_writer.ActivitySource.HOST_OPERATION.value,
        session=operation.operation_id, job_id=job_id, attempt=attempt, phase=phase,
        command=command, output=result.output, description=redactor(operation.request.description),
        redaction=redactor.status, exit_code=result.exit_code, failed=result.exit_code != 0,
        tool_use_id=operation.operation_id, memory_killed=memory_killed,
        source=activity_writer.ActivitySource.HOST_OPERATION,
    )
    receipt = activity_writer.append(layout.runs_dir, run_id, record,
                                     evidence_text=f"$ {command}\n\n{result.output}\n{detail}")
    if not receipt.appended:
        raise RuntimeError("operation evidence was not durably recorded")
    if stop_requested(layout.runs_dir, run_id, job):
        store.request_operation_stop(run_id, job_id, reason="run stop requested")
    store.finish_operation(run_id, job_id, claim_token, operation_id=operation.operation_id,
                           exit_code=result.exit_code, evidence_seq=receipt.seq, detail=detail,
                           uncertain=result.uncertain, preparation=result.preparation, executed=result.executed)


def _execute_process(store, run_id, job_id, claim_token, *, attempt, layout, operation, job, redactor,
                     popen, sandbox_builder):
    phase = job.phase
    run_dir = run_folder.run_dir(layout.runs_dir, run_id)
    process = None
    exit_code = 125
    with tempfile.TemporaryFile() as output:
        watch = _StopWatch(store, run_id, job_id, claim_token, operation.request.deadline, output)
        try:
            masked_paths = _read_boundary(layout, run_id)
            if job.disposition:
                raise ValueError("operation was cancelled before launch")
            environment = {**os.environ, current_run.SESSION_ENV_VARS[0]: operation.operation_id}
            boundary = session_sandbox.SessionBoundary(layout.project_root, run_dir, masked_paths)
            reach = prepared_services.reach(
                layout.run_services_dir, run_id, boundary, environment=environment,
                starts=contract_for(job.agent_contract).starts_services(job.launch_mode))
            sandbox = sandbox_builder(operation.request.argv, boundary, die_with_parent=True, binds=reach.binds,
                                      env=reach.env)
            if operation.request.deadline <= datetime.now(UTC):
                raise TimeoutError("operation deadline expired before launch")
            # The experiment is a session of this run like the agent's own, so a `dast` command in it answers
            # for this run and never for whichever run the host armed last.
            current_run.write_session(layout.history_dir, run_id, session=operation.operation_id)
            process = popen(list(sandbox.command), stdin=subprocess.DEVNULL, stdout=output,
                            stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
                            cwd=layout.project_root,
                            env=environment)
            session_registry.register(
                layout.runs_dir, run_id, session_id=operation.operation_id,
                facts=session_registry.SessionUpdate(
                    job_id=job_id, attempt=attempt, phase=phase,
                    agent_type=activity_writer.ActivitySource.HOST_OPERATION.value,
                    process_id=process.pid, process_state=session_registry.ProcessState.RUNNING,
                ),
            )

            watcher = threading.Thread(target=runner_host.watch_for_stop, kwargs={
                "process": process, "sentinel_path": "",
                "grace_seconds": 2, "poll_seconds": 1, "requested": watch,
            }, daemon=True)
            watcher.start()
            exit_code = process.wait()
            watcher.join()
        except (OSError, ValueError, KeyError, TimeoutError, session_sandbox.SandboxUnavailable) as error:
            watch.detail = redactor(f"operation executor refused: {type(error).__name__}: {error}")
        finally:
            if process is not None:
                runner_host.stop_owned_process(process, grace_seconds=2, poll_seconds=0.1)
                session_registry.register(
                    layout.runs_dir, run_id, session_id=operation.operation_id,
                    facts=session_registry.SessionUpdate(
                        job_id=job_id, attempt=attempt, process_id=process.pid,
                        process_state=session_registry.ProcessState.EXITED,
                        terminal_event=session_registry.process_exit_event(process.poll()),
                    ),
                )
            current_run.clear_session(layout.history_dir, session=operation.operation_id)
        output.seek(0)
        captured = redactor(output.read(OUTPUT_LIMIT).decode("utf-8", "replace"))
    return OperationExecution(exit_code=exit_code, output=captured, detail=watch.detail, uncertain=watch.uncertain,
                              executed=process is not None)
