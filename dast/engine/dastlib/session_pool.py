"""Host-side execution pool for workflow-authorized model sessions.

This pool limits concurrent local processes and reports process completion. For a run's work the workflow engine
remains the scheduler: a job is claimed before it is submitted, and futures are supervision handles, never
durable authority. A job settles in the ledger before its worker returns, so which jobs may
overlap is the ledger's answer alone (`workflow.store_transitions.claim_obstacle`).
"""

from __future__ import annotations

import concurrent.futures
import threading
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class ExecutionKind(StrEnum):
    """What a submitted unit occupies.

    `MODEL` consumes one of the run's model sessions, so the pool admits up to `capacity` of them.
    `OPERATION` is a host-run experiment with no model session, admitted one at a time because the
    research environment it uses is itself exclusive.

    That ceiling asserts the ledger's invariant rather than deciding it: who may hold the research
    environment is settled by `workflow.store_transitions.claim_obstacle`, durably, and the dispatcher
    treats a refusal here as an engine defect. A later change to what needs that environment belongs
    there, and this ceiling follows it — a second answer here would fire on correct behaviour.
    """

    MODEL = "model"
    OPERATION = "operation"


@dataclass(frozen=True)
class SessionCompletion:
    job_id: str
    attempt: int
    value: Any = None
    error: BaseException | None = None


@dataclass(frozen=True)
class _Running:
    job_id: str
    attempt: int
    execution_kind: ExecutionKind = ExecutionKind.MODEL


class SessionPool:
    """Supervise claimed sessions without making workflow lifecycle decisions."""

    def __init__(self, capacity: int):
        if int(capacity) < 1:
            raise ValueError("session capacity must be at least one")
        self.capacity = int(capacity)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.capacity + 2,
            thread_name_prefix="dast-session",
        )
        self._running: dict[concurrent.futures.Future, _Running] = {}
        self._lock = threading.Lock()

    @property
    def active(self) -> int:
        with self._lock:
            return len(self._running)

    def can_start(self) -> bool:
        return self.model_active < self.capacity

    @property
    def model_active(self) -> int:
        with self._lock:
            return self._occupied(ExecutionKind.MODEL)

    @property
    def operation_active(self) -> bool:
        """Whether a host experiment still holds its place: from its submission until its completion is read."""
        with self._lock:
            return self._occupied(ExecutionKind.OPERATION) > 0

    def _occupied(self, kind: ExecutionKind) -> int:
        return sum(row.execution_kind is kind for row in self._running.values())

    def _ceiling(self, kind: ExecutionKind) -> int:
        return self.capacity if kind is ExecutionKind.MODEL else 1

    def submit(
        self,
        *,
        job_id: str,
        attempt: int,
        function: Callable[[], Any],
        execution_kind: ExecutionKind = ExecutionKind.MODEL,
    ) -> bool:
        """Start one already-claimed job when capacity is available."""
        kind = ExecutionKind(execution_kind)
        with self._lock:
            if self._occupied(kind) >= self._ceiling(kind):
                return False
            future = self._executor.submit(function)
            self._running[future] = _Running(job_id, int(attempt), kind)
            return True

    def wait(self, timeout: float = 1.0) -> tuple[SessionCompletion, ...]:
        """Return completions, or nothing once `timeout` passes, so a caller can do other work."""
        with self._lock:
            futures = tuple(self._running)
        if not futures:
            return ()
        done, _pending = concurrent.futures.wait(
            futures, timeout=timeout, return_when=concurrent.futures.FIRST_COMPLETED
        )
        completed = []
        with self._lock:
            for future in done:
                identity = self._running.pop(future)
                try:
                    completed.append(SessionCompletion(
                        identity.job_id,
                        identity.attempt,
                        value=future.result(),
                    ))
                except BaseException as error:
                    completed.append(SessionCompletion(
                        identity.job_id,
                        identity.attempt,
                        error=error,
                    ))
        return tuple(completed)

    def close(self) -> None:
        """Release executor resources after every submitted supervision task has ended."""
        self._executor.shutdown(wait=True, cancel_futures=False)

    def __enter__(self):
        return self

    def __exit__(self, _type, _value, _traceback):
        self.close()
