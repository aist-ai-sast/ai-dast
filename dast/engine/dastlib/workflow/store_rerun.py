"""A finished check asked again: when it may be, what it starts over with, and what its new answer renews."""

from __future__ import annotations

from dastlib import run_folder
from dastlib.domain import run_phases
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.queue_control_models import SubjectRole
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    VERDICT_AUTHORING_CONTRACTS,
    JobStatus,
    RestartPolicy,
    WorkflowOperation,
)
from dastlib.findings import check_publication
from dastlib.workflow import handlers, queue_subjects, queue_updates
from dastlib.workflow.errors import JobConflict


class WorkflowRerunMixin:
    def reruns_refused(self, run_id, ledger, phase):
        """Why this run no longer takes a check to be run again, or `""` while it does.

        The rule its own late questions follow, up to the stages that close the report phase: what they export
        and audit has to be what the run ends with.
        """
        if not run_phases.admits_research(phase):
            return "a check can be run again only from the checks phase until the report phase closes"
        if run_folder.stop_requested(self.runs_dir, run_id):
            return "the run is stopping"
        if any(ledger.job(stage) is not None for stage in handlers.REPORT_CLOSING_STAGES):
            return "the run is already exporting and auditing its results"
        return ""

    @staticmethod
    def rerun_refused(ledger, job, subjects):
        """Why this job may not be run again, or `""` when it may; `subjects` are the verdicts it is about."""
        outcomes = [row for row in subjects if row.role == SubjectRole.OUTCOME]
        if (job.status != JobStatus.COMPLETED or job.agent_contract not in VERDICT_AUTHORING_CONTRACTS
                or not outcomes or any(row.status != VerdictStatus.INCONCLUSIVE for row in outcomes)):
            return "only a completed check whose every verdict is inconclusive can be run again"
        answered = [row.verdict_id for row in subjects if row.verdict_id]
        if any(row.status in HELD_JOB_STATUSES for row in queue_updates.work_resting_on(ledger.jobs, job, answered)):
            return "work on this check's verdict is running; it can be run again once that settles"
        return ""

    def _run_again(self, run_id, ledger, job):
        """Return an inconclusive check to pending as new work."""
        results = check_publication.recorded_results(self.runs_dir, run_id)
        subjects = queue_subjects.SubjectResolver(self.runs_dir, run_id, results=results).for_job(job)
        refusal = (self.reruns_refused(run_id, ledger, self.strict_state(run_id).phase)
                   or self.rerun_refused(ledger, job, subjects))
        if refusal:
            raise JobConflict(refusal)
        job.answers_again = [row.verdict_id for row in subjects if row.verdict_id]
        job.start_over()
        job.updated_at = self.now()
        # Work nobody has started is raised anew from the new verdict, when that verdict owes it.
        unstarted = [row for row in queue_updates.work_resting_on(ledger.jobs, job, job.answers_again)
                     if row.status == JobStatus.PENDING and not row.attempt and not row.operator_note]
        ledger.jobs = [row for row in ledger.jobs if row not in unstarted]
        self._record_transition(ledger, WorkflowOperation.REQUEUED, job)

    def _raise_work_on_new_answer(self, ledger, job):
        """Have the work that rests on a check run again, and has ended, done once more from its new verdict."""
        for row in queue_updates.work_resting_on(ledger.jobs, job, job.answers_again):
            if row.status in (JobStatus.COMPLETED, JobStatus.FAILED):
                row.raised_for = None
        job.answers_again = []

    def settle_unanswered_reruns(self, run_id, *, research_over):
        """Settle each check run again that no attempt will answer any more.

        It keeps the verdict it already has, unless its last attempt recorded a new one and failed only afterwards.
        """
        def unanswered(ledger):
            return [row for row in ledger.jobs if row.answers_again and (
                row.status == JobStatus.FAILED and not row.handed_out_again
                or research_over and row.status in (JobStatus.PENDING, JobStatus.FAILED))]

        if not unanswered(self.ledger(run_id)):
            return
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            results = check_publication.recorded_results(self.runs_dir, run_id)
            for job in unanswered(ledger):
                answered = job.status == JobStatus.FAILED and any(
                    (row.publication.author, row.publication.attempt) == (job.job_id, job.attempt)
                    for row in results.rows if row.publication and row.identity in job.answers_again)
                if answered:
                    self._raise_work_on_new_answer(ledger, job)
                job.status, job.not_before, job.answers_again = JobStatus.COMPLETED, "", []
                job.retry = job.retry.model_copy(update={"on_restart": RestartPolicy.REQUEUE})
                job.updated_at = self.now()
                self._record_transition(
                    ledger, WorkflowOperation.COMPLETED, job,
                    next_action="none: its new verdict was recorded" if answered else
                    "none: it was run again without a new answer, and its earlier verdict stands")
            self._write_ledger(run_id, ledger)
