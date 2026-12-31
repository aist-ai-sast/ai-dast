"""Persistence, event, and status projection methods for WorkflowStore."""

import os
import uuid
from collections.abc import Callable

from pydantic import ValidationError

from dastlib import kernel as kernel_mod, prepared_runbook, run_folder
from dastlib.domain import (
    plan_models as plan_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.run_phases import phase_name
from dastlib.domain.workflow_models import (
    OPEN_JOB_STATUSES,
    JobLedger,
    JobStatus,
    WorkflowEvent,
)
from dastlib.run import lifecycle as lifecycle_mod, operator_actions as operator_actions_mod
from dastlib.workflow.errors import (
    JobConflict as JobConflict,
    JobInvalid as JobInvalid,
    JobNotFound as JobNotFound,
    WorkflowRunInvalid as WorkflowRunInvalid,
    WorkflowRunNotFound as WorkflowRunNotFound,
)
from dastlib.workflow.job_validation import validate_new_job
from dastlib.workflow.queue_updates import (
    QUEUE_NAMES as QUEUE_NAMES,
)
from dastlib.workflow.result_identity import (
    expected_result_check_ids as expected_result_check_ids,
    registered_check_mismatch as registered_check_mismatch,
    registered_check_source as registered_check_source,
)
from dastlib.workflow.store_core import (
    _OPERATOR_VALUE_CHARS,
    _json_if_present,
)


def _persist_ledger(
    runs_dir,
    run_id,
    ledger,
    *,
    redactor,
    now,
    validate: Callable[[JobLedger, dict], None] | None = None,
):
    """Apply the ledger's write invariants and atomically replace its artifact."""
    ledger.revision += 1
    ledger.updated_at = now()
    path = run_folder.workflow_jobs_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = ledger.redacted_dump(redactor.operation(), by_alias=True, exclude_unset=False)
    if validate is not None:
        validate(ledger, payload)
    kernel_mod.atomic_jdump(path, payload)


def ensure_empty_ledger(runs_dir, run_id, *, redactor, now):
    """Create the version-1 empty ledger under the shared lifecycle lock."""
    with lifecycle_mod.transaction(runs_dir, run_id):
        if os.path.exists(run_folder.workflow_jobs_file(runs_dir, run_id)):
            return
        ledger = JobLedger.model_validate({"version": 1, "revision": 0, "run_id": run_id, "jobs": [], "events": []})
        _persist_ledger(runs_dir, run_id, ledger, redactor=redactor, now=now)


class WorkflowPersistenceMixin:
    def strict_state(self, run_id):
        """The run's own state, refusing a file that is present but not complete JSON.

        Separate from the tolerant reads a projection makes: a caller that decides whether to perform an
        irreversible stage must not read a truncated state file as "this run has done nothing".
        """
        self._run_dir(run_id)
        raw = _json_if_present(run_folder.run_state_file(self.runs_dir, run_id), {})
        if not isinstance(raw, dict):
            raise WorkflowRunInvalid(f"run state for {run_id!r} must be a JSON object")
        try:
            return plan_models_mod.RunState.model_validate(raw)
        except ValidationError as error:
            raise WorkflowRunInvalid(f"run state for {run_id!r} is not a run state: {error}") from error

    def _run_dir(self, run_id):
        candidate = os.path.abspath(run_folder.run_dir(self.runs_dir, run_id))
        try:
            inside = os.path.commonpath((self.runs_dir, candidate)) == self.runs_dir
        except ValueError:
            inside = False
        if not run_id or not inside or candidate == self.runs_dir or not os.path.isdir(candidate):
            raise WorkflowRunNotFound(run_id)
        return candidate

    def _armed_spec(self, run_id):
        """The run's armed spec, or `{}` with a logged warning where it cannot be read as one.

        Read tolerantly, unlike the state and the plan: it answers one field, and a run interrupted
        mid-write leaves it torn — which must not be what stops the run's status from being read.
        """
        payload = run_folder.armed_target_spec(self.runs_dir, run_id)
        if payload is not None:
            return payload
        self.logger.bind(run_id=run_id).warning("run.armed_spec.unreadable", artifact="snapshot/target-spec.armed.json")
        return {}

    def status(self, run_id):
        return self._status_projector.status(run_id)

    def _ledger_lock(self, run_id):
        """Return the shared per-run lifecycle transaction context."""
        # Keep the store's public path-containment contract at the lock boundary.  The lifecycle helper
        # deliberately deals only in canonical run paths and must never turn ``../outside`` into a lockable
        # run merely because that directory happens to exist.
        self._run_dir(run_id)
        return lifecycle_mod.transaction(self.runs_dir, run_id)

    @staticmethod
    def _ledger_from_payload(run_id, payload):
        if payload and not isinstance(payload, dict):
            raise WorkflowRunInvalid(f"workflow ledger for {run_id!r} must be a JSON object")
        if not payload:
            payload = {"version": 1, "revision": 0, "run_id": run_id, "jobs": [], "events": []}
        else:
            payload = dict(payload)
            payload.setdefault("events", [])
        ledger = JobLedger.model_validate(payload)
        if ledger.run_id and ledger.run_id != run_id:
            raise WorkflowRunInvalid(f"workflow ledger belongs to {ledger.run_id!r}, not requested run {run_id!r}")
        ledger.run_id = run_id
        return ledger

    def _load_ledger(self, run_id):
        path = run_folder.workflow_jobs_file(self.runs_dir, run_id)
        return self._ledger_from_payload(run_id, _json_if_present(path, {}))

    def _write_ledger(self, run_id, ledger):
        """Persist an existing ledger through the package's single write primitive."""
        _persist_ledger(
            self.runs_dir,
            run_id,
            ledger,
            redactor=self._require_redactor(),
            now=self.now,
            validate=self._refuse_a_write_that_renames_a_job,
        )

    @staticmethod
    def _refuse_a_write_that_renames_a_job(ledger, payload):
        """Require serialized job ids to match their stable ledger identities."""
        written = [str(row.get("job_id") or "") for row in payload.get("jobs") or ()]
        minted = [job.job_id for job in ledger.jobs]
        drifted = [job_id for job_id, as_written in zip(minted, written, strict=False) if job_id != as_written]
        if drifted or len(written) != len(minted):
            raise JobInvalid(
                f"writing the ledger changed the address of {drifted or 'a job'}: a job id is minted by "
                "this engine and read back by it, so it is written as it stands"
            )

    @staticmethod
    def _job(ledger, job_id):
        try:
            return next(job for job in ledger.jobs if job.job_id == job_id)
        except StopIteration as error:
            raise JobNotFound(job_id) from error

    @staticmethod
    def _required_jobs_open(ledger, phase=""):
        return sum(
            job.required and job.status in OPEN_JOB_STATUSES and (not phase or job.phase == phase)
            for job in ledger.jobs
        )

    @staticmethod
    def _required_jobs_failed(ledger):
        """Required work that ended failed. Not open, so the count above cannot see it, and a run that
        reported one is not finished — whoever settles it decides whether to requeue it."""
        return sum(job.required and job.status == JobStatus.FAILED for job in ledger.jobs)

    @staticmethod
    def _blocked_recoveries(run_id, ledger):
        """What releases each piece of failed required work the dispatcher will not hand out again.

        The command rather than the id: this is what an operator reads off a wedged run, and a hint that
        names the command without its required flag costs them the invocation it was meant to save.
        """
        return tuple(
            workflow_models_mod.retry_stage_command(run_id, job.job_id)
            for job in ledger.jobs
            if job.required and job.held_for_operator
        )

    @staticmethod
    def _short(value, limit=_OPERATOR_VALUE_CHARS):
        return kernel_mod.one_line(value, limit)

    #: What a job transition did, as the operator's line says it. Keyed on the vocabulary's members, so an
    #: operation recorded against a job without wording here is a `KeyError` rather than a row with none.
    _TRANSITION_WORDING = {
        # Says what it is not, because a queued job has been claimed by nobody and started nothing.
        workflow_models_mod.WorkflowOperation.ADDED: "work queued (not started)",
        workflow_models_mod.WorkflowOperation.CLAIMED: "work started",
        workflow_models_mod.WorkflowOperation.OPERATION_WAIT: "experiment delegated; model session released",
        workflow_models_mod.WorkflowOperation.OPERATION_COMPLETED: "experiment ended; continuation queued",
        workflow_models_mod.WorkflowOperation.PUBLICATION_PENDING: "result accepted; host publication pending",
        workflow_models_mod.WorkflowOperation.PUBLICATION_INTENT: "durable publication identity recorded",
        workflow_models_mod.WorkflowOperation.COMPLETED: "work completed",
        workflow_models_mod.WorkflowOperation.FAILED: "work failed",
        workflow_models_mod.WorkflowOperation.REQUEUED: "work returned to queue",
        workflow_models_mod.WorkflowOperation.RECOVERED: "interrupted work recovered",
        workflow_models_mod.WorkflowOperation.CANCELLED: "work cancelled without coverage",
        workflow_models_mod.WorkflowOperation.DELAYED: "work deferred without coverage",
    }

    def _operator_message(self, operation, job, **fields):
        return self._job_line(self._TRANSITION_WORDING[operation], job, **fields)

    def _job_line(self, action, job, **fields):
        """The operator's one line about `job`, opening with what `action` says happened to it."""
        phase = phase_name(job.phase) if job.phase else "Workflow"
        parts = [f"{phase} · {job.purpose} {action}: {self._short(job.objective)}"]
        if job.scope:
            scope = ", ".join(self._short(value, 80) for value in job.scope[:3])
            parts.append(f"scope: {scope}" + (" and more" if len(job.scope) > 3 else ""))
        if job.required_outputs:
            outputs = ", ".join(self._short(value, 80) for value in job.required_outputs[:3])
            parts.append("expected: " + outputs + (" and more" if len(job.required_outputs) > 3 else ""))
        if job.validation_requirements:
            parts.append(f"validation factors: {len(job.validation_requirements)}")
        parts.extend((f"job: {job.job_id}", f"attempt: {job.attempt}"))
        if fields.get("retry_policy"):
            parts.append(f"retry policy: {fields['retry_policy']}")
        if fields.get("error_summary"):
            parts.append(f"error: {self._short(fields['error_summary'])}")
        if fields.get("next_action"):
            parts.append(f"next action: {self._short(fields['next_action'])}")
        if fields.get("duration_ms"):
            parts.append(f"duration: {fields['duration_ms'] / 1000:.3f}s")
        return self._short("; ".join(parts) + ".", 900)

    def _record_transition(self, ledger, operation, job, **fields):
        levels = workflow_models_mod.EventLevel
        level = levels.ERROR if operation == workflow_models_mod.WorkflowOperation.FAILED else levels.INFO
        ledger.events.append(
            WorkflowEvent(
                event_id=uuid.uuid4().hex,
                timestamp=self.now(),
                level=level,
                operation=operation,
                message=self._operator_message(operation, job, **fields),
                job_id=job.job_id,
                phase=job.phase,
                duration_ms=int(fields.get("duration_ms") or 0),
            )
        )

    def record_event(self, run_id, operation, message, *, level=workflow_models_mod.EventLevel.INFO,
                     phase="", duration_ms=0, once=False):
        """Persist an event consumed by AIST and metrics, optionally once per operation/message."""
        normalised_level = str(level or workflow_models_mod.EventLevel.INFO).upper()
        if normalised_level not in set(workflow_models_mod.EventLevel):
            raise ValueError(
                f"workflow event level {level!r} is not "
                f"{', '.join(level.value for level in workflow_models_mod.EventLevel)}"
            )
        bounded = self._short(self._redacted(str(message)), 900)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            if once and any(event.operation == str(operation) and event.message == bounded for event in ledger.events):
                return
            ledger.events.append(
                WorkflowEvent(
                    event_id=uuid.uuid4().hex,
                    timestamp=self.now(),
                    level=normalised_level,
                    operation=str(operation),
                    message=bounded,
                    phase=str(phase or ""),
                    duration_ms=max(int(duration_ms or 0), 0),
                )
            )
            self._write_ledger(run_id, ledger)
        # Operator detail has one owner: this durable event, mirrored to AIST and projected into metrics.
        # Duplicating it into the process journal creates a third, incomplete log source. Process logging
        # is reserved for delivery/health failures that cannot be written here.

    def record_operator_issue(self, run_id, action, *, phase="", once=True):
        """Record one operator issue and announce it on this run's ledger, which is one act.

        An issue nobody is told about is one nobody resolves, so the pair has a single owner rather
        than a composition each caller spells again. `once=False` is for an issue that may honestly
        recur — the same job failing the same way on a later attempt is another occurrence, not a
        duplicate of the first.
        """
        return operator_actions_mod.record(
            self.runs_dir,
            run_id,
            action,
            redactor=self._require_redactor(),
            event=lambda operation, message, level=workflow_models_mod.EventLevel.ERROR: self.record_event(
                run_id, operation, message, level=level, phase=phase, once=once
            ),
        )

    def record_resource_state(self, run_id, resource, observed):
        """Record what the host saw of a prepared resource after its preparation, and say so on the ledger."""
        runbook = prepared_runbook.read(self.runs_dir, run_id).with_resource(resource)
        prepared_runbook.write(self.runs_dir, run_id, runbook, self._require_redactor())
        self.record_event(
            run_id, workflow_models_mod.WorkflowOperation.RUN_CONDITION, f"{resource.resource}: {observed}",
            level=workflow_models_mod.EventLevel.WARN)

    def _record_operation_error(self, run_id, operation, error, job_id):
        summary = self._short(error)
        next_action = "inspect the rejected operation and retry without losing the current job claim"
        message = (
            f"Workflow · {operation} rejected"
            + (f" for job {job_id}" if job_id else "")
            + f": {summary}; next action: {next_action}."
        )
        durable = False
        try:
            with self._ledger_lock(run_id):
                ledger = self._load_ledger(run_id)
                job = ledger.job(job_id)
                if job is not None:
                    message = self._job_line(
                        f"{operation} rejected",
                        job,
                        retry_policy=job.retry.on_restart,
                        error_summary=summary,
                        next_action=next_action,
                    )
                ledger.events.append(
                    WorkflowEvent(
                        event_id=uuid.uuid4().hex,
                        timestamp=self.now(),
                        level=workflow_models_mod.EventLevel.ERROR,
                        operation=workflow_models_mod.WorkflowOperation.REJECTED,
                        message=message,
                        job_id=job_id,
                        phase=job.phase if job is not None else "",
                    )
                )
                self._write_ledger(run_id, ledger)
                durable = True
        except Exception:
            # A corrupt or absent run cannot accept its own error event; the structured process log below
            # remains available and, unlike print, follows the configured redaction/shipping path.
            pass
        return message, durable

    def _log_error(self, run_id, operation, error, *, job_id=""):
        operator_message, durable = self._record_operation_error(run_id, operation, error, job_id)
        if not durable:
            # Process logging is the fallback for a delivery/storage failure only. When the durable event
            # landed, AIST and Prometheus already consume it and a second journald copy is an incomplete
            # third operator log.
            self.logger.bind(run_id=run_id, job_id=job_id).error(
                "workflow.event.delivery_failed",
                operation=operation,
                error_type=type(error).__name__,
                error_summary=self._short(error),
                operator_message=operator_message,
            )

    def _validate_job(self, job, ledger, *, enforce_budget=True):
        validate_new_job(job, ledger, project_root=self.project_root)
        if self._performability is not None and workflow_models_mod.is_agent_proposed_check(job):
            reason = self._performability(ledger.run_id, job)
            if reason:
                raise JobInvalid(f"this run can never perform the proposed check: {reason}")
        if (enforce_budget and workflow_models_mod.is_agent_proposed_check(job)
                and not any(row.job_id == job.job_id for row in ledger.jobs)):
            from dastlib.run.check_budget import remaining_capacity
            from dastlib.workflow.errors import JobBudgetExceeded

            if remaining_capacity(self.runs_dir, ledger.run_id, ledger, project_root=self.project_root) == 0:
                raise JobBudgetExceeded("run check budget exhausted")

    def ledger(self, run_id):
        """Return one durable snapshot; callers cannot mutate the file through the returned model."""
        with self._ledger_lock(run_id):
            return JobLedger.model_validate(self._load_ledger(run_id).model_dump(by_alias=True, exclude_unset=True))
