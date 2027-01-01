"""Queue control under the same lifecycle lock as claims and result publication.

What an operator may do to the queue and what each command does to the ledger. What a page
publishes about a row is `queue_projection`.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid

from dastlib import run_folder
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
from dastlib.domain.queue_review_models import QuestionReview
from dastlib.domain.workflow_models import (
    DEFERRABLE_CONTRACTS,
    HELD_JOB_STATUSES,
    OPERATOR_EDITABLE_CONTRACTS,
    AttemptOutcome,
    EventLevel,
    JobExecutor,
    JobOrigin,
    JobStatus,
    WorkflowEvent,
    WorkflowJob,
    WorkflowOperation,
)
from dastlib.workflow.errors import (
    JobBudgetExceeded,
    JobConflict,
    JobFieldInvalid,
    JobInvalid,
    JobRevisionConflict,
    RunIsTerminal,
)


class WorkflowControlMixin:
    def queue_blocked(self, run_id, *, ledger=None):
        """Whether a standing pause stops new issuance.

        A pause cannot prevent an
        explicitly requested run stop and its cleanup.
        """
        current = ledger if ledger is not None else self.ledger(run_id)
        return bool(
            current.standing_pauses
            and not run_folder.stop_requested(self.runs_dir, run_id)
        )

    @staticmethod
    def _operator_editable(job):
        return job.executor == JobExecutor.AGENT and job.agent_contract in OPERATOR_EDITABLE_CONTRACTS

    @staticmethod
    def _disposition_actions(job):
        """How an operator may take this work out of the run; a check being run again already has its answer."""
        if job.answers_again:
            return []
        return [QueueAction.CANCEL, *([QueueAction.DELAY] if job.agent_contract in DEFERRABLE_CONTRACTS else [])]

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
            self._release_and_settle(ledger, job)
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
            self._record_control(ledger, item_id, f"{actor}: {command.action} {item_id} ({status}); {command.reason}")
            self._write_ledger(run_id, ledger)
            self.reconcile_dispositions(run_id, ledger=ledger)
            return QueueReceipt.model_validate(self._redacted(receipt.model_dump(mode="json")))

    #: The job status each disposition leaves once the work is no longer running, and the transition that
    #: records it. One mapping, because the operator's vocabulary, the ledger's statuses and its event
    #: operations are three vocabularies that meet only here.
    _DISPOSITIONS = {
        QueueAction.CANCEL: (JobStatus.CANCELLED, WorkflowOperation.CANCELLED),
        QueueAction.DELAY: (JobStatus.DELAYED, WorkflowOperation.DELAYED),
    }

    def _release_and_settle(self, ledger, job):
        """Release a job nobody works on any more, leaving it in the status its recorded disposition names."""
        job.claim_token = job.claimed_by = job.claimed_at = ""
        job.updated_at = self.now()
        self._settle_disposition(ledger, job, job.disposition)

    def _settle_disposition(self, ledger, job, action):
        """Leave `job` in the status its disposition names, recorded under that disposition's operation.

        A handout the disposition stops — one the job still holds — returned nothing the job completed on, so it
        ends `failed`. Any other handout already ended, and its own record, or on an older ledger its absence,
        stands.
        """
        if job.status in HELD_JOB_STATUSES:
            job.end_attempt(AttemptOutcome.FAILED)
        job.status, operation = self._DISPOSITIONS[action]
        self._record_transition(ledger, operation, job)

    def _apply_queue_command(self, run_id, ledger, command, actor):
        """Apply one validated operator command and return `(item_id, receipt status)`."""
        if command.action is QueueAction.PAUSE:
            return self._hold_queue(ledger, actor=actor, reason=command.reason).hold_id, QueueReceiptStatus.APPLIED
        if command.action is QueueAction.RESUME:
            return self._release_hold(ledger, command, actor)
        if command.action is QueueAction.ANNOTATE:
            return self._annotate_run(ledger, command, actor)
        return self._command_one_item(run_id, ledger, command)

    def _hold_queue(self, ledger, *, actor, reason, **kind):
        hold = QueueHold(
            hold_id=f"hold-{uuid.uuid4().hex}", actor=actor, reason=reason, created_at=self.now(), **kind)
        ledger.holds.append(hold)
        return hold

    def _record_control(self, ledger, item_id, message, *, level=EventLevel.INFO):
        ledger.events.append(WorkflowEvent(
            event_id=uuid.uuid4().hex, timestamp=self.now(), level=level,
            operation=WorkflowOperation.QUEUE_CONTROL, job_id=item_id, message=message))

    def hold_for_condition(self, run_id, kind: HoldKind, reason):
        """Pause the queue on the engine's own finding; a pause that already stands is returned as it is."""
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            if ledger.standing_pauses:
                return ledger.standing_pauses[0]
            hold = self._hold_queue(
                ledger, actor=JobExecutor.ENGINE, reason=reason, kind=kind)
            self._record_control(
                ledger, hold.hold_id,
                f"{hold.actor}: {QueueAction.PAUSE} {hold.hold_id}; {reason}; resume the queue once it answers",
                level=EventLevel.ERROR)
            self._write_ledger(run_id, ledger)
            return hold

    def _release_hold(self, ledger, command, actor):
        hold = next((row for row in ledger.holds if row.hold_id == command.item_id), None)
        if hold is None or hold.released_at:
            raise JobConflict("hold is absent or already released")
        hold.released_at, hold.released_by = self.now(), actor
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
        job = ledger.job(command.item_id)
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
        if command.action is QueueAction.RERUN:
            self._run_again(run_id, ledger, job)
            return job.job_id, QueueReceiptStatus.APPLIED
        if job.answers_again:
            raise JobConflict("this check is being run again, and its earlier verdict stands until it is answered")
        if command.action not in self._disposition_actions(job):
            raise JobInvalid(f"no later run takes up {job.agent_contract!s} work; cancel it instead")
        return job.job_id, self._request_disposition(ledger, job, action=command.action, reason=command.reason)

    def _admit_corrected_proposal(self, run_id, ledger, command, rejected):
        """Turn a retained lead into executable work through an operator's edit: a refused one once the edit
        answers the refusal, a waiting one ahead of its review."""
        if command.action is not QueueAction.EDIT:
            raise JobInvalid("an inadmissible proposal can be edited, but is not executable work")
        candidate = WorkflowJob.model_validate(
            rejected.proposal.model_dump(mode="json")
            | self._accepted_changes(rejected.proposal, command.changes)
        )
        return self._admit_retained(run_id, ledger, rejected, candidate), QueueReceiptStatus.ADMITTED

    def _admit_retained(self, run_id, ledger, rejected, candidate):
        """Judge `candidate` for one retained lead and, when admitted, resolve the lead into it.

        `validate_job_addition` answers with the job the ledger already holds when the id names identical
        work, so that work is not added twice: the lead resolves into the existing job.
        """
        candidate = self.validate_job_addition(run_id, candidate)
        if not any(row.job_id == candidate.job_id for row in ledger.jobs):
            ledger.jobs.append(candidate)
            self._record_transition(ledger, WorkflowOperation.ADDED, candidate)
        ledger.rejected_proposals[ledger.rejected_proposals.index(rejected)] = rejected.admitted(
            candidate.job_id, now=self.now())
        return candidate.job_id

    def readmit_retained_proposals(self, run_id):
        """Judge every refused lead again, as written, and return the ids that now wait for a place.

        A lead proposed before the run built its plan is retained, because what the run can perform is
        not known until then — recon, preparation and change analysis all run before plan-build. Plan-build
        calls this once it is known, so such a lead joins the waiting questions without anyone restating it.
        A lead retained for any other reason is judged by the same rules and stays retained unless they now
        admit it.
        """
        def judge(ledger, row):
            try:
                self.validate_job_addition(run_id, row.proposal, enforce_budget=False)
            except (JobInvalid, JobConflict):
                return None
            return row.made_admissible()

        return self._update_leads(run_id, lambda ledger: [
            (row, judge) for row in ledger.rejected_proposals if not row.admissible and not row.resolved_at
        ])

    def record_question_reviews(self, run_id, rulings):
        """Keep each waiting question's review; one that needs no check of its own is resolved by it."""
        by_question = {ruling.question: ruling for ruling in rulings}

        def reviewed(ledger, row):
            ruling = by_question[row.proposal.job_id]
            return row.reviewed(QuestionReview.model_validate(ruling.model_dump(exclude={"question"})), now=self.now())

        return self._update_leads(run_id, lambda ledger: [
            (row, reviewed) for row in ledger.waiting_questions if row.proposal.job_id in by_question
        ])

    def admit_waiting_questions(self, run_id):
        """Turn waiting questions into work, in their order, while the run's check budget has room."""
        admitted = []
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            for row in ledger.waiting_questions:
                try:
                    admitted.append(self._admit_retained(run_id, ledger, row, row.proposal))
                except JobBudgetExceeded:
                    break
                except (JobInvalid, JobConflict) as error:
                    ledger.rejected_proposals[ledger.rejected_proposals.index(row)] = row.refused(str(error))
                # Written before the next is judged, so the check budget counts it.
                self._write_ledger(run_id, ledger)
        return tuple(admitted)

    def _update_leads(self, run_id, changes):
        """Replace the retained leads `changes` selects, in one ledger revision; the ids it replaced."""
        if not os.path.exists(run_folder.workflow_jobs_file(self.runs_dir, run_id)):
            return ()
        replaced = []
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            for row, change in changes(ledger):
                updated = change(ledger, row)
                if updated is not None:
                    ledger.rejected_proposals[ledger.rejected_proposals.index(row)] = updated
                    replaced.append(row.proposal.job_id)
            if replaced:
                self._write_ledger(run_id, ledger)
        return tuple(replaced)

    def _materialize_planned(self, run_id, ledger, item_id):
        """Add declared-but-unmaterialized work, so an operator can act on it before it is handed out."""
        job = next((row for row in self._owed_jobs(run_id, ledger) if row.job_id == item_id), None)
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
        self._settle_disposition(ledger, job, action)
        return (
            QueueReceiptStatus.APPLIED if action is QueueAction.CANCEL
            else QueueReceiptStatus.HANDOFF_PENDING
        )

    def cancel_unclaimed(self, ledger, job, *, reason):
        """The legacy state-set adapter shares the tombstone transition, never a fake completion."""
        if job.status not in (JobStatus.PENDING, JobStatus.FAILED):
            raise JobConflict("only unclaimed work may be removed by a queue state set")
        self._request_disposition(ledger, job, action=QueueAction.CANCEL, reason=reason)

    def withdraw_steps(self, run_id, phase, *, prefix, declared):
        """Cancel this phase's unfinished mechanical steps whose scenario no longer declares them."""
        def undeclared(ledger):
            return [
                job for job in ledger.jobs
                if job.executor == JobExecutor.ENGINE and job.origin == JobOrigin.SCENARIO and job.phase == phase
                and job.job_id.startswith(prefix) and job.job_id not in declared
                and job.status not in (JobStatus.COMPLETED, JobStatus.CANCELLED)
            ]

        if not undeclared(self.ledger(run_id)):
            return
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            for job in undeclared(ledger):
                job.disposition = QueueAction.CANCEL
                job.disposition_reason = "this engine's scenario no longer has the step"
                # The run owes nothing for it, so its absence is no lost coverage.
                job.required = False
                self._release_and_settle(ledger, job)
            self._write_ledger(run_id, ledger)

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
        self._names_its_asset(run_id, candidate)
        self._within_engagement(run_id, candidate, force=True)
        self._validate_job(candidate, ledger)
        candidate.updated_at = self.now()
        ledger.jobs[ledger.jobs.index(job)] = candidate

    def reconcile_dispositions(self, run_id, *, ledger=None):
        """Rebuild plan dispositions from their durable queue tombstones after interrupted publication."""
        from dastlib.run import plan_mutations

        with self._ledger_lock(run_id):
            current = ledger if ledger is not None else self._load_ledger(run_id)
            plan_mutations.apply_job_dispositions(self.runs_dir, run_id, current.jobs)
