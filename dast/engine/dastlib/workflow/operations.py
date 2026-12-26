"""Interim experiment waits owned by the same job, claim and research reservation."""

from __future__ import annotations

import os
import uuid
from datetime import timedelta

from pydantic import TypeAdapter

from dastlib import org_config, run_folder
from dastlib.domain.operation_models import (
    LIVE_OPERATION_STATES,
    DelegatedOperationRequest,
    OperationRequest,
    OperationState,
    OwnedOperation,
)
from dastlib.domain.queue_control_models import QueueAction
from dastlib.domain.workflow_models import JobStatus, WorkflowOperation
from dastlib.preparation.models import PreparationRequest
from dastlib.run import session_processes, session_sandbox
from dastlib.workflow.engine_models import Decision, DecisionKind
from dastlib.workflow.errors import HostRefusal, JobConflict, JobInvalid
from dastlib.workflow.store_core import _instant

_REQUEST = TypeAdapter(DelegatedOperationRequest)


def _existing(job, attempt, request):
    operation = next((row for row in job.operations if row.attempt == attempt), None)
    if operation is not None and operation.request != request:
        raise JobConflict("this attempt already registered a different operation")
    return operation


def stop_requested(runs_dir, run_id, job):
    from dastlib.workflow.agent_contracts import contract_for

    return contract_for(job.agent_contract).watches_stop and os.path.exists(
        run_folder.stop_sentinel_file(runs_dir, run_id)
    )


def next_action(store, run_id, *, slot_free=True):
    """Issue the next queued experiment to a driver with a place for it, and pass a stop on to those waiting."""
    for job in store.ledger(run_id).jobs:
        if job.status != JobStatus.WAITING or not job.operations:
            continue
        operation = job.operations[-1]
        if stop_requested(store.runs_dir, run_id, job):
            store.request_operation_stop(run_id, job.job_id, reason="run stop requested")
            job = next(row for row in store.ledger(run_id).jobs if row.job_id == job.job_id)
        if (job.disposition and operation.state is OperationState.QUEUED
                and not isinstance(operation.request, PreparationRequest)):
            store.acknowledge_stopped(run_id, job.job_id, job.claim_token)
            continue
        if slot_free and operation.state is OperationState.QUEUED:
            if store.start_operation(run_id, job.job_id, job.claim_token, attempt=job.attempt, dispatch=True) is None:
                continue
            return Decision(kind=DecisionKind.RUN_OPERATION, run_id=run_id, phase=job.phase, job_id=job.job_id,
                            attempt=job.attempt, claim_token=job.claim_token, work_order=job)
    return None


class WorkflowOperationMixin:
    def request_operation_stop(self, run_id, job_id, *, reason):
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            if not job.disposition:
                self._request_disposition(ledger, job, action=QueueAction.CANCEL, reason=reason)
                self._write_ledger(run_id, ledger)

    def wait_for_operation(self, run_id, job_id, claim_token, *, attempt, request):
        from dastlib.workflow.agent_contracts import contract_for

        request = _REQUEST.validate_python(request)
        with self.held_claim(run_id, job_id, claim_token, attempt=attempt):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            if not contract_for(job.agent_contract).delegates_operations(job.launch_mode):
                raise JobInvalid("this job may not delegate an external operation")
            existing = _existing(job, attempt, request)
            if existing is not None:
                return existing
            if isinstance(request, OperationRequest):
                now = _instant(self.now())
                policy = org_config.operation_policy(org_config.load_org_config(self.project_root))
                latest = now + timedelta(seconds=policy.maximum_seconds)
                if not now < request.deadline <= latest:
                    # The turn that corrects this may run no command, so it cannot read the clock itself.
                    raise JobInvalid(
                        f"operation deadline {request.deadline.isoformat()} is outside what one wait may last: it is "
                        f"now {now.isoformat()}, and the latest accepted is {latest.isoformat()}. Ask for no more "
                        "than that, or return the result with what needs longer left unsettled"
                    )
                try:
                    session_sandbox.refuse_unlaunchable(request.argv)
                except session_sandbox.SandboxUnavailable as error:
                    # The turn that corrects this may run no command, so it cannot write the file now.
                    raise JobInvalid(
                        f"the host cannot run this operation: {error}. Name a script already saved in the job's "
                        "directory, or return the result with what needs the command left unsettled"
                    ) from error
            if request.model_dump(mode="json") != self._redacted(request.model_dump(mode="json")):
                raise JobInvalid("operation arguments must reference the credential store, not embed secrets")
        if isinstance(request, PreparationRequest):
            from dastlib.run.runner_preparation import RunPreparation

            RunPreparation(self, run_id, job_id, claim_token, attempt=attempt).prepare(request)
        with self.held_claim(run_id, job_id, claim_token, attempt=attempt):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            existing = _existing(job, attempt, request)
            if existing is not None:
                return existing
            operation = OwnedOperation(operation_id=uuid.uuid4().hex, attempt=attempt, request=request,
                                       requested_at=self.now())
            job.operations.append(operation)
            job.status, job.updated_at = JobStatus.WAITING, self.now()
            self._record_transition(ledger, WorkflowOperation.OPERATION_WAIT, job)
            self._write_ledger(run_id, ledger)
            return operation

    def start_operation(self, run_id, job_id, claim_token, *, attempt, dispatch=False):
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if job.attempt != attempt:
                raise JobConflict("operation attempt changed before dispatch")
            if job.status != JobStatus.WAITING or not job.operations:
                raise JobConflict("job has no registered operation")
            operation = job.operations[-1]
            if job.disposition and not isinstance(operation.request, PreparationRequest):
                raise JobConflict("operator disposition fences operation dispatch")
            if operation.state is not (OperationState.QUEUED if dispatch else OperationState.ISSUED):
                return None
            operation.state = OperationState.ISSUED if dispatch else OperationState.RUNNING
            operation.started_at = self.now()
            self._write_ledger(run_id, ledger)
            return operation.model_copy(deep=True)

    def finish_operation(self, run_id, job_id, claim_token, *, operation_id, exit_code,
                         evidence_seq, detail, executed, uncertain=False, preparation=None):
        """Settle a job's host command and return the job to its queue.

        `executed` is whether the host ran it to an end of its own. A command it could not run is a handout
        that brought the job nothing, so it counts against the job's retry bound like one; a command that ran
        and failed is an answer the agent asked for.
        """
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if job.status != JobStatus.WAITING or not job.operations or job.operations[-1].operation_id != operation_id:
                raise JobConflict("operation no longer belongs to the held job")
            operation = job.operations[-1]
            if operation.state not in LIVE_OPERATION_STATES:
                raise JobConflict("operation completion was already consumed")
            operation.state = (
                OperationState.UNCERTAIN if uncertain
                else OperationState.COMPLETED if exit_code == 0
                else OperationState.FAILED
            )
            operation.exit_code, operation.evidence_seq = exit_code, evidence_seq
            operation.detail, operation.finished_at = detail, self.now()
            operation.preparation = preparation
            if job.disposition:
                self._write_ledger(run_id, ledger)
                return self.acknowledge_stopped(run_id, job_id, claim_token)
            job.status, job.updated_at = JobStatus.PENDING, self.now()
            job.claim_token = job.claimed_by = job.claimed_at = ""
            self._record_transition(ledger, WorkflowOperation.OPERATION_COMPLETED, job)
            bound = None
            if not executed:
                job.failed_attempts += 1
                bound = self._settle_at_bound(ledger, job, job.exhausted_bound)
            self._write_ledger(run_id, ledger)
        if bound is not None:
            self._tell_person_at_bound(run_id, job, bound, reason=detail)
        return True

    def _end_abandoned(self, run_id, operation_id):
        """End a command whose executor is gone. One that stays keeps its job held, and the refusal says why."""
        try:
            session_processes.end_operation(self.runs_dir, run_id, operation_id)
        except (OSError, RuntimeError) as error:
            raise HostRefusal(f"the host could not end the command of a lost executor: {error}") from error

    def recover_operations(self, run_id):
        """Reconcile every issued experiment whose executor is gone.

        Only the driver holding the run's lease may ask, and only while it runs no experiment itself: then
        whatever the ledger still records as issued has no process left to settle it, however that process ended.
        The command itself may still run, and is ended before its job can be handed out beside it.
        """
        for job in self.ledger(run_id).jobs:
            if (job.status == JobStatus.WAITING and job.disposition and job.operations
                    and job.operations[-1].finished_at):
                self.acknowledge_stopped(run_id, job.job_id, job.claim_token)
                continue
            if job.status == JobStatus.WAITING and job.operations and job.operations[-1].state in LIVE_OPERATION_STATES:
                # A recipe's container outlives its executor and is taken up again, for as many losses as the
                # job may have failed handouts.
                losses = job.failed_attempts + 1
                if (isinstance(job.operations[-1].request, PreparationRequest)
                        and job.retry.exhausted_bound(failures=losses, futile=job.futile_attempts) is None):
                    with self._ledger_lock(run_id):
                        ledger = self._load_ledger(run_id)
                        held = self._job(ledger, job.job_id)
                        self._claimed(held, job.claim_token)
                        held.operations[-1].state = OperationState.QUEUED
                        held.failed_attempts = losses
                        self._write_ledger(run_id, ledger)
                    continue
                self._end_abandoned(run_id, job.operations[-1].operation_id)
                self.finish_operation(run_id, job.job_id, job.claim_token,
                                      operation_id=job.operations[-1].operation_id, exit_code=None,
                                      evidence_seq=0, detail="executor lost; reconcile before continuing",
                                      uncertain=True, executed=False)
