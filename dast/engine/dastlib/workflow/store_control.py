"""Queue control under the same lifecycle lock as claims and result publication.

What an operator may do to the queue and what each command does to the ledger. What a page
publishes about a row is `queue_projection`.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import plan_models
from dastlib.domain.queue_control_models import (
    HoldKind,
    QueueAction,
    QueueCommand,
    QueueHold,
    QueueReceipt,
    QueueReceiptStatus,
    RunAnnotation,
    lifecycle_allows,
    mutations_frozen,
)
from dastlib.domain.queue_edit_fields import submittable_fields
from dastlib.domain.workflow_models import (
    OPERATOR_EDITABLE_CONTRACTS,
    JobExecutor,
    JobStatus,
    WorkflowEvent,
    WorkflowJob,
)
from dastlib.workflow import (
    engine_jobs,
    facts,
    queue_updates,
)
from dastlib.workflow.errors import (
    JobConflict,
    JobFieldInvalid,
    JobInvalid,
    JobRevisionConflict,
    RunIsTerminal,
)


class WorkflowControlMixin:
    def planned_queue_jobs(self, run_id, queue_name, *, report_tracker_required=False, ledger=None, results=None):
        """Derived work this run owes but has not materialized, for one queue."""
        with self._ledger_lock(run_id):
            return self._queue_updater.planned(
                run_id, self._load_ledger(run_id) if ledger is None else ledger, queue_name,
                report_tracker_required=report_tracker_required, results=results,
            )

    def queue_blocked(self, run_id, *, ledger=None):
        """Whether an operator pause stops new issuance.

        Only an operator pause does, because only an operator can lift one. The other `HoldKind`
        members are no longer minted and survive solely so an older ledger still reads. A pause
        cannot prevent an explicitly requested run stop and its cleanup.
        """
        current = ledger if ledger is not None else self.ledger(run_id)
        return bool(
            any(row.kind == HoldKind.OPERATOR and not row.released_at for row in current.holds)
            and not os.path.exists(run_folder.stop_sentinel_file(self.runs_dir, run_id))
        )

    @staticmethod
    def _operator_editable(job):
        return job.executor == JobExecutor.AGENT and job.agent_contract in OPERATOR_EDITABLE_CONTRACTS

    def acknowledge_stopped(self, run_id, job_id, claim_token):
        """Host-only acknowledgement after the owned process namespace has exited.

        Stopping local processes does not undo target-side effects, so they are recorded on the job
        and the run carries on; nothing here manufactures coverage for work that did not finish.
        """
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            job = self._job(ledger, job_id)
            self._claimed(job, claim_token)
            if not job.disposition:
                return False
            job.status = "cancelled" if job.disposition == "cancel" else "delayed"
            job.claim_token = job.claimed_by = job.claimed_at = ""
            job.updated_at = self.now()
            self._record_transition(ledger, job.status, job)
            self._write_ledger(run_id, ledger)
            self.reconcile_dispositions(run_id, ledger=ledger)
            return True

    def control_queue(self, run_id, command, *, actor):
        """Apply one CAS command or return its original receipt for an identical retry."""
        command = command if isinstance(command, QueueCommand) else QueueCommand.model_validate(command)
        if not actor or not actor.strip():
            raise JobInvalid("operator control needs an authenticated actor")
        raw = json.dumps({"actor": actor, **command.model_dump(mode="json")}, sort_keys=True, ensure_ascii=False)
        fingerprint = hashlib.sha256(raw.encode()).hexdigest()
        self.require_run(run_id)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            previous = next((row for row in ledger.operator_requests if row.request_id == command.request_id), None)
            if previous is not None:
                if previous.fingerprint != fingerprint:
                    raise JobConflict("request_id already names a different operator command")
                self.reconcile_dispositions(run_id, ledger=ledger)
                return previous
            if ledger.revision != command.expected_revision:
                raise JobRevisionConflict(
                    f"ledger revision is {ledger.revision}, expected {command.expected_revision}",
                    current_revision=ledger.revision,
                )
            frozen = mutations_frozen(self.strict_state(run_id).lifecycle)
            if not lifecycle_allows(command.action, frozen=frozen):
                raise RunIsTerminal("a terminal run cannot accept queue mutations")
            item_id, status = self._apply_queue_command(run_id, ledger, command, actor)
            receipt = QueueReceipt(
                request_id=command.request_id,
                fingerprint=fingerprint,
                actor=actor,
                action=command.action,
                item_id=item_id,
                reason=command.reason,
                created_at=self.now(),
                before_revision=ledger.revision,
                revision=ledger.revision + 1,
                status=status,
                note=(command.changes.operator_note or "") if command.changes else "",
            )
            ledger.operator_requests.append(receipt)
            ledger.events.append(
                WorkflowEvent(
                    event_id=uuid.uuid4().hex,
                    timestamp=self.now(),
                    level="INFO",
                    operation="queue-control",
                    job_id=item_id,
                    message=f"{actor}: {command.action} {item_id} ({status}); {command.reason}",
                )
            )
            self._write_ledger(run_id, ledger)
            self.reconcile_dispositions(run_id, ledger=ledger)
            return QueueReceipt.model_validate(self._redacted(receipt.model_dump(mode="json")))

    #: The job status each disposition leaves once the work is no longer running. One mapping, because
    #: the operator's vocabulary and the ledger's are two vocabularies that meet only here.
    _DISPOSITION_STATUS = {QueueAction.CANCEL: JobStatus.CANCELLED, QueueAction.DELAY: JobStatus.DELAYED}

    def _apply_queue_command(self, run_id, ledger, command, actor):
        """Apply one validated operator command and return `(item_id, receipt status)`."""
        if command.action is QueueAction.PAUSE:
            return self._hold_queue(ledger, command, actor)
        if command.action is QueueAction.RESUME:
            return self._release_hold(ledger, command, actor)
        if command.action is QueueAction.ANNOTATE:
            return self._annotate_run(ledger, command, actor)
        return self._command_one_item(run_id, ledger, command)

    def _hold_queue(self, ledger, command, actor):
        hold = QueueHold(
            hold_id=f"hold-{uuid.uuid4().hex}", actor=actor, reason=command.reason, created_at=self.now()
        )
        ledger.holds.append(hold)
        return hold.hold_id, QueueReceiptStatus.APPLIED

    def _release_hold(self, ledger, command, actor):
        hold = next((row for row in ledger.holds if row.hold_id == command.item_id), None)
        if hold is None or hold.released_at:
            raise JobConflict("hold is absent or already released")
        hold.released_at, hold.released_by = self.now(), actor
        if hold.kind == HoldKind.PUBLICATION:
            # Releasing the hold releases the retry it paused; the accepted result is still there.
            job = self._job(ledger, hold.job_id)
            job.publication_failures = 0
            job.not_before = ""
        return hold.hold_id, QueueReceiptStatus.APPLIED

    def _annotate_run(self, ledger, command, actor):
        annotation = RunAnnotation(
            annotation_id=f"annotation-{uuid.uuid4().hex}",
            actor=actor,
            comment=command.comment,
            created_at=self.now(),
            revision=len(ledger.annotations) + 1,
        )
        ledger.annotations.append(annotation)
        return annotation.annotation_id, QueueReceiptStatus.APPLIED

    def _command_one_item(self, run_id, ledger, command):
        """Address the named item — a job, a retained proposal, or work not yet materialized."""
        job = next((row for row in ledger.jobs if row.job_id == command.item_id), None)
        if job is None:
            rejected = next((row for row in ledger.rejected_proposals
                             if row.proposal.job_id == command.item_id and not row.resolved_at), None)
            if rejected is not None:
                return self._admit_corrected_proposal(run_id, ledger, command, rejected)
            job = self._materialize_planned(run_id, ledger, command.item_id)
        if not self._operator_editable(job):
            raise JobInvalid("safety gates, setup, cleanup, repair and finalization cannot be removed or edited")
        if command.action is QueueAction.EDIT:
            self._edit_pending(run_id, ledger, job, command)
            return job.job_id, QueueReceiptStatus.APPLIED
        return job.job_id, self._request_disposition(ledger, job, action=command.action, reason=command.reason)

    def _admit_corrected_proposal(self, run_id, ledger, command, rejected):
        """Turn a retained lead into executable work once an edit answers why it was refused."""
        if command.action is not QueueAction.EDIT:
            raise JobInvalid("an inadmissible proposal can be edited, but is not executable work")
        candidate = WorkflowJob.model_validate(
            rejected.proposal.model_dump(mode="json")
            | self._accepted_changes(rejected.proposal, command.changes)
        )
        candidate = self.validate_job_addition(run_id, candidate)
        ledger.jobs.append(candidate)
        ledger.rejected_proposals[ledger.rejected_proposals.index(rejected)] = rejected.model_copy(update={
            "resolved_at": self.now(), "admitted_job_id": candidate.job_id,
        })
        self._record_transition(ledger, "added", candidate)
        return candidate.job_id, QueueReceiptStatus.ADMITTED

    def _materialize_planned(self, run_id, ledger, item_id):
        """Add declared-but-unmaterialized work, so an operator can act on it before it is handed out."""
        job = next((row for row in self._planned_queue_jobs(run_id, ledger) if row.job_id == item_id), None)
        if job is None:
            raise JobInvalid("queue item does not exist")
        self._validate_job(job, ledger)
        ledger.jobs.append(job)
        return job

    def _request_disposition(self, ledger, job, *, action, reason):
        """Record a cancel or delay, settling the job now when nothing is holding it."""
        if job.status not in (JobStatus.PENDING, JobStatus.RUNNING, JobStatus.WAITING, JobStatus.FAILED):
            raise JobConflict(f"cannot {action} a {job.status} job")
        if job.status == JobStatus.FAILED and job.restart_blocked:
            raise JobConflict("external effects need reconciliation before disposition")
        if job.disposition:
            raise JobConflict("job already has a pending disposition")
        job.disposition = action
        job.disposition_reason = reason
        job.updated_at = self.now()
        if job.status in (JobStatus.RUNNING, JobStatus.WAITING):
            # Held work settles only once its executor confirms what it did; nothing is covered yet.
            return QueueReceiptStatus.STOP_REQUESTED
        job.status = self._DISPOSITION_STATUS[action]
        self._record_transition(ledger, job.status, job)
        return (
            QueueReceiptStatus.APPLIED if action is QueueAction.CANCEL
            else QueueReceiptStatus.HANDOFF_PENDING
        )

    def cancel_unclaimed(self, ledger, job, *, reason):
        """The legacy state-set adapter shares the tombstone transition, never a fake completion."""
        if job.status not in (JobStatus.PENDING, JobStatus.FAILED):
            raise JobConflict("only unclaimed work may be removed by a queue state set")
        self._request_disposition(ledger, job, action=QueueAction.CANCEL, reason=reason)

    @staticmethod
    def _accepted_changes(job, changes):
        """The change set, refused unless every key is one this row accepts.

        `submittable_fields` is the single owner of that answer: the projection shows exactly what
        `editable_fields` returns and marks the rest read-only, so a key a consumer is told it may
        send is a key this accepts, and the refusal names the key rather than leaving a form to
        guess which input was wrong.
        """
        accepted = {field.name for field in submittable_fields(job)}
        declared = changes.model_dump(exclude_none=True)
        refused = sorted(set(declared) - accepted)
        if refused:
            raise JobFieldInvalid(
                f"this work does not accept a change to {refused[0]!r}; bound work keeps its source "
                "assignment — cancel it and propose new work",
                field=refused[0],
                allowed=sorted(accepted),
            )
        return declared

    def _edit_pending(self, run_id, ledger, job, command):
        if job.status != JobStatus.PENDING or job.attempt or job.disposition:
            raise JobConflict("only unclaimed pending work can be edited; issued packets are immutable")
        candidate = WorkflowJob.model_validate(
            job.model_dump(mode="json") | self._accepted_changes(job, command.changes)
        )
        self._within_engagement(run_id, candidate, force=True)
        self._validate_job(candidate, ledger)
        candidate.updated_at = self.now()
        ledger.jobs[ledger.jobs.index(job)] = candidate

    def _planned_queue_jobs(self, run_id, ledger, *, results=None):
        from dastlib.registry.targets import TargetSpec
        from dastlib.scenarios import registry
        from dastlib.workflow import handlers, scenario_steps, stage_execution

        plan = plan_models.CheckPlan.model_validate(
            kernel_mod.json_file_or_default(run_folder.check_plan_file(self.runs_dir, run_id), {}),
        )
        declared = {row.job_id for row in ledger.jobs}
        authority = facts.authority(self.runs_dir, run_id)
        armed = self._armed_spec(run_id)
        spec = TargetSpec.from_mapping(armed) if armed else None
        scenario = registry.resolve(registry.scenario_type_for(armed)) if armed else None
        # Seeded through the one owner, so this projection answers every question the dispatcher
        # answers: a stage's `applies` may read any fact, and a half-filled structure does not fail —
        # the predicate reads a default, answers no, and the stage is simply missing from the queue.
        run_facts = facts.seeded(self.runs_dir, run_id, scenario, spec=spec)
        jobs = [*engine_jobs.planned_jobs(plan, authority), *engine_jobs.core_jobs(authority, run_facts)]
        jobs.extend(stage_execution.stage_job(handler) for handler in (*handlers.STAGES, *handlers.TERMINAL_HANDLERS)
                    if handler.applies_to(run_facts))
        if armed:
            jobs.extend(
                scenario_steps.agent_job_for_step(step, authority)
                for step in scenario.steps()
                if step.seed_agent_job and facts.step_applies(scenario, step, spec=spec)
            )
            tracker_required = run_facts.report_tracker_required
            results = self._queue_updater.recorded_results(run_id) if results is None else results
            for queue in queue_updates.owed_queues(scenario, spec):
                jobs.extend(self.planned_queue_jobs(
                    run_id, queue, report_tracker_required=tracker_required, ledger=ledger, results=results,
                ))
        return tuple(
            row
            for row in jobs
            if row.job_id not in declared
        )

    def reconcile_dispositions(self, run_id, *, ledger=None):
        """Rebuild plan dispositions from their durable queue tombstones after interrupted publication."""
        from dastlib.run import plan_mutations

        with self._ledger_lock(run_id):
            current = ledger if ledger is not None else self._load_ledger(run_id)
            plan_mutations.apply_job_dispositions(self.runs_dir, run_id, current.jobs)
