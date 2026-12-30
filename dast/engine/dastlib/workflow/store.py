"""The one owner of the run's job ledger, and the status projected over a run.

The plan and the run state keep their existing owner; the ledger and each job's validated result are
written here and nowhere else, so no stage has two writers.
"""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, observability
from dastlib.domain.workflow_models import (
    LIFECYCLE_FIELDS as LIFECYCLE_FIELDS,
    OPEN_JOB_STATUSES as OPEN_JOB_STATUSES,
    JobLedger as JobLedger,
    ScopeRelation as ScopeRelation,
    ScopeRelations as ScopeRelations,
    WorkflowEvent as WorkflowEvent,
    WorkflowJob as WorkflowJob,
)
from dastlib.workflow.errors import (
    HostRefusal as HostRefusal,
    JobConflict as JobConflict,
    JobInvalid as JobInvalid,
    JobNotFound as JobNotFound,
    WorkflowRunInvalid as WorkflowRunInvalid,
    WorkflowRunNotFound as WorkflowRunNotFound,
)
from dastlib.workflow.job_validation import (
    validate_new_job as validate_new_job,
)
from dastlib.workflow.operations import WorkflowOperationMixin
from dastlib.workflow.queue_projection import WorkflowQueueProjectionMixin
from dastlib.workflow.queue_updates import (
    QUEUE_NAMES as QUEUE_NAMES,
    QueueUpdater,
    validate_queue_names as validate_queue_names,
)
from dastlib.workflow.required_outputs import RequiredOutputVerifier
from dastlib.workflow.result_identity import (
    expected_result_check_ids as expected_result_check_ids,
    registered_check_mismatch as registered_check_mismatch,
    registered_check_source as registered_check_source,
)
from dastlib.workflow.scope_publication import ScopePublisher
from dastlib.workflow.status_projection import StatusProjector
from dastlib.workflow.store_control import WorkflowControlMixin
from dastlib.workflow.store_core import (
    _elapsed_ms as _elapsed_ms,
    _instant as _instant,
    _json_if_present as _json_if_present,
    _lifecycle_state as _lifecycle_state,
)
from dastlib.workflow.store_owed import WorkflowOwedWorkMixin
from dastlib.workflow.store_persistence import WorkflowPersistenceMixin
from dastlib.workflow.store_rerun import WorkflowRerunMixin
from dastlib.workflow.store_scope import WorkflowScopeMixin
from dastlib.workflow.store_transitions import WorkflowTransitionsMixin


def record_operator_issue(runs_dir, run_id, action, *, redactor):
    """`WorkflowStore.record_operator_issue` for the capture hooks, which hold no store.

    They have a runs directory and a redactor and nothing else, so this builds the store they would
    otherwise each build and delegates. Every caller that already has one calls the method.
    """
    return WorkflowStore(runs_dir, redactor=redactor).record_operator_issue(run_id, action)


class WorkflowStore(WorkflowPersistenceMixin, WorkflowTransitionsMixin, WorkflowScopeMixin,
                    WorkflowControlMixin, WorkflowRerunMixin, WorkflowOwedWorkMixin, WorkflowQueueProjectionMixin,
                    WorkflowOperationMixin):
    """The sole writer of the job ledger, and the reader that projects a run's status."""

    def __init__(
        self,
        runs_dir,
        *,
        load_spec=None,
        reports_dir="",
        project_root="",
        now=None,
        logger=None,
        redactor=None,
        required_output_validators=None,
        authority_validator=None,
        performability=None,
        layout=None,
    ):
        self.runs_dir = os.path.abspath(runs_dir)
        self.project_root = os.path.abspath(project_root) if project_root else ""
        self.load_spec = load_spec
        self.layout = layout
        self.database_path = layout.database_path if layout else ""
        self.target_specs_dir = (
            layout.target_specs_dir if layout else os.path.join(self.project_root, "dast", "targets")
        )
        self.reports_dir = reports_dir
        self.now = now or kernel_mod.now_utc_z
        self.logger = logger or observability.get_logger()
        #: Required for writes because result content crosses durable and operator-visible boundaries.
        self._redactor = redactor
        # Service-owned artifact validation is injected to keep persistence dependency-neutral.
        self._required_output_validators = dict(required_output_validators or {})
        self._required_output_verifier = RequiredOutputVerifier(
            self.runs_dir,
            reports_dir=self.reports_dir,
            validators=self._required_output_validators,
            environment_runbook_validator=self.validate_environment_runbook,
        )
        self._authority_validator = authority_validator
        # Whether the run could ever perform check work an agent proposed. Injected rather than built here
        # so the ledger stays independent of planning. Every route that admits such work composes its
        # store through `run_operations.workflow_store`, which always injects it.
        self._performability = performability
        self._queue_updater = QueueUpdater(
            self.runs_dir,
            write_result=self._write_result,
            validate_job=self._validate_job,
            record_transition=self._record_transition,
            cancel_unclaimed=self.cancel_unclaimed,
            now=self.now,
        )
        self._scope_publisher = ScopePublisher(
            self.runs_dir,
            now=self.now,
            redact=self._redacted,
            short=self._short,
            read_json=_json_if_present,
            declared_state=self._declared_state,
            validate_job=self._validate_job,
            record_transition=self._record_transition,
            write_ledger=self._write_ledger,
        )
        self._status_projector = StatusProjector(
            self.runs_dir,
            reports_dir=self.reports_dir,
            load_spec=self.load_spec,
            require_run=self._run_dir,
            armed_spec=self._armed_spec,
            ledger_from_payload=self._ledger_from_payload,
            required_jobs_open=self._required_jobs_open,
            required_jobs_failed=self._required_jobs_failed,
            blocked_recoveries=self._blocked_recoveries,
            queue_settled=self._queue_updater.settled,
            step_settled=self._required_output_verifier.step_settled,
        )

    def step_settled(self, run_id, step):
        """Whether a scenario step's completion holds, judged by the rule its job's declared output is."""
        return self._required_output_verifier.step_settled(run_id, step)

    def _require_redactor(self):
        if self._redactor is None:
            raise JobInvalid(
                "a job result cannot be written without the project redactor: build the store with "
                "`redactor=secret_scrub.project_redactor(project_root, database_path)`"
            )
        return self._redactor

    def _redacted(self, value):
        return self._require_redactor().payload(value)

    def _declared_state(self, job):
        """What `_lifecycle_state` answers for this store, which is the one that can write the ledger."""
        return _lifecycle_state(job, self._require_redactor())
