"""What one queue page publishes: which rows it carries and what each one says.

Separate from the command path in `store_control`, which decides what an operator may do to the
queue and what each command does to the ledger. The two halves share the run's lock and its ledger
and nothing else, and they change for different reasons: this one when a consumer needs to see
something more about a row, that one when an operator is given something more to do.

What work the run owes is read by both and belongs to neither; it is `store_owed`'s.
"""

from __future__ import annotations

import collections
import dataclasses

from dastlib.domain import host_scope, queue_edit_fields
from dastlib.domain.queue_control_models import (
    QueueAction,
    QueueCounts,
    QueuePage,
    QueueReceiptView,
    QueueRow,
    QueueRowKind,
    QueueRowStatus,
    QueueSession,
    QueueState,
    lifecycle_allows,
    mutations_frozen,
)
from dastlib.domain.queue_edit_fields import editable_fields
from dastlib.domain.queue_presentation_models import QueueRowPresentation, QueueTokenSplit
from dastlib.domain.run_phases import shown_phase
from dastlib.domain.workflow_models import (
    HELD_JOB_STATUSES,
    UNCOVERED_JOB_STATUSES,
    JobStatus,
    running_agent_jobs,
)
from dastlib.findings import check_publication
from dastlib.observability import token_usage
from dastlib.registry import targets
from dastlib.run import session_registry
from dastlib.workflow import (
    check_namespace,
    facts,
    queue_card,
    queue_decisions,
    queue_descriptor,
    queue_presentation,
    queue_subjects,
)
from dastlib.workflow.engine_models import WaitReason
from dastlib.workflow.errors import JobInvalid
from dastlib.workflow.store_core import job_is_due
from dastlib.workflow.store_transitions import claim_obstacle

MAX_ROW_HISTORY = 20


def _lead_depth(job, jobs_by_id):
    """How many parents this job hangs from; a cycle counts each ancestor once and stops."""
    seen, parent_id = [], job.parent_job_id
    while parent_id and parent_id not in seen and parent_id in jobs_by_id:
        seen.append(parent_id)
        parent_id = jobs_by_id[parent_id].parent_job_id
    return len(seen)


@dataclasses.dataclass(frozen=True)
class _RowSpend:
    """What a job row says its sessions cost: a bounded tail of them, and totals over all of them. Each field
    is the `QueueRow` field of the same name, which the check below holds."""

    sessions: list[QueueSession]
    session_count: int
    cost_usd: float
    tokens: QueueTokenSplit

    def fields(self):
        return {field.name: getattr(self, field.name) for field in dataclasses.fields(self)}


if not {field.name for field in dataclasses.fields(_RowSpend)} <= set(QueueRow.model_fields):
    raise RuntimeError("every _RowSpend field must be a declared QueueRow field")


def _spend(job, records, *, run_over, report, measured):
    """What this job's sessions cost and how each one's attempt ended, with a bounded tail of them for the
    operator to read.

    Tokens are the token collector's — `report` is its sample, `measured` its per-session reading — so a
    row states the figures every other surface of the run states, over all of the job's sessions.
    """
    outcomes = token_usage.session_outcomes(job, records, run_over=run_over)
    spent = report.by_job.get(job.job_id)

    def usage(row):
        charged = measured(row.session_id, row.agent_id)
        return charged.model_dump() if charged is not None else None

    return _RowSpend(
        sessions=[
            QueueSession.model_validate({
                **row.model_dump(exclude={"usage"}),
                "usage": usage(row),
                "outcome": outcomes[row.session_id],
            })
            for row in records[-20:]
        ],
        session_count=len(records),
        cost_usd=sum(row.cost_usd for row in records),
        tokens=QueueTokenSplit.model_validate(spent.tokens().model_dump()) if spent else QueueTokenSplit(),
    )


def _without_frozen_actions(row: QueueRow, *, frozen) -> QueueRow:
    """One row with the actions this run's lifecycle no longer accepts withheld.

    Applied once over every kind of row, for the same reason the capability filter at the tenant
    boundary is: a row kind added later is covered without being told about the rule.
    """
    if not frozen:
        return row
    return row.model_copy(update={
        "allowed_actions": [name for name in row.allowed_actions
                            if lifecycle_allows(name, frozen=frozen)],
        "actions": [action for action in row.actions
                    if lifecycle_allows(action.name, frozen=frozen)],
    })


def _counts(rows) -> QueueCounts:
    """What the whole filtered queue holds, which a page bounded at 500 rows cannot be counted for.

    Counted over the same selection the page slices, so the two can never describe different sets.
    """
    return QueueCounts(
        by_status=dict(sorted(collections.Counter(row.status for row in rows).items())),
        planned=sum(row.type == QueueRowKind.PLANNED for row in rows),
        total=len(rows),
    )


def queue_state(ledger) -> QueueState:
    """`active` while work is issued, `pausing` while a pause waits for held work, else `paused`.

    Only a standing pause stops issuance, so only a standing pause may be reported as stopped: a run
    told `paused` while it is still claiming and running work is the one lie this answer exists to
    prevent.

    Held work is every status that still occupies the run — a session, a supervised experiment, an
    accepted answer being written down — because `paused` while any of them is open says the run is
    quiescent when it is not.
    """
    if not ledger.standing_pauses:
        return QueueState.ACTIVE
    if any(row.status in HELD_JOB_STATUSES for row in ledger.jobs):
        return QueueState.PAUSING
    return QueueState.PAUSED


class WorkflowQueueProjectionMixin:
    def queue_snapshot(self, run_id, *, offset=0, limit=100, status="", item_id="",
                       include_planned=True) -> QueuePage:
        """Bounded public queue data; claim credentials and frozen authority are never exported.

        `limit=None` is the gateway's internal capture of a complete read; HTTP queries remain bounded.
        Redacted through the page's own shape: the redactor walks the serialized form, and what it
        hands back is validated again, so a redaction that disturbed the page's frame or any field a
        row declares fails here rather than at whichever consumer meets it. A row's own per-kind
        fields are extras and ride through unchecked, as they do on the wire.
        """
        if offset < 0 or (limit is not None and not 1 <= limit <= 500):
            raise JobInvalid("offset must be nonnegative and limit must be in 1..500")
        with self._ledger_lock(run_id):
            page = self._queue_snapshot_unlocked(
                run_id, offset=offset, limit=limit, status=status, item_id=item_id,
                include_planned=include_planned,
            )
        return QueuePage.model_validate(self._redacted(page.model_dump(mode="json")))

    #: What a queue row says about a job. Named here so the public surface is one declaration rather
    #: than an expression inside the projection; claim tokens and frozen authority are absent by
    #: construction, not by remembering to drop them. `result_ref` and `error_ref` are absent too:
    #: they address files inside the run folder, which a reader of this projection cannot open, and
    #: `status` already says whether the work produced an answer. `dast workflow-job` serves the
    #: operator who is on the box and can.
    _PUBLIC_JOB_FIELDS = frozenset({
        "job_id", "purpose", "objective", "operator_note", "skill", "scope", "inputs", "parent_job_id",
        "deferred_from_run", "deferred_from_job", "origin", "phase", "queue_name", "queue_item",
        "source_verdict_id", "status", "attempt", "session_attempt", "updated_at",
        "disposition", "disposition_reason", "plan_rows", "operations", "not_before",
        "futile_attempts", "publication_failures", "concurrency_key", "executor", "agent_contract",
        "required_outputs",
    })

    def _queue_snapshot_unlocked(self, run_id, *, offset, limit, status, item_id, include_planned=True):
        """Project everything an operator may act on: jobs, planned work, holds and retained leads.

        Planned work is always projected and only then dropped, so the dependency graph a row
        reports is the run's whole graph rather than the part this page happens to list.
        """
        ledger = self._load_ledger(run_id)
        state = self.strict_state(run_id)
        run_state = state.lifecycle
        frozen = mutations_frozen(run_state)
        # One parse of this run's verdicts for the whole page: the planned rows and the subjects on
        # the rows that survive are then two readings of one artifact rather than of two moments.
        results = check_publication.projected_recorded_results(self.runs_dir, run_id)
        planned = self._owed_jobs(run_id, ledger, results=results)
        subjects = queue_subjects.SubjectResolver(self.runs_dir, run_id, results=results)
        # The token collector's published sample: the one source of every token figure on the page.
        report = token_usage.read(self.runs_dir, run_id).by_shown_phase()
        work_subjects = {job.job_id: subjects.for_job(job) for job in (*ledger.jobs, *planned)}
        decisions = queue_decisions.ReviewDecisions(ledger, results, {
            **{row.proposal.job_id: row.proposal.objective for row in ledger.rejected_proposals if not row.resolved_at},
            **{job.job_id: job.objective for job in (*ledger.jobs, *planned)},
        }, work_subjects)
        entries = [
            *self._job_rows(run_id, ledger, planned, phase=state.phase, work_subjects=work_subjects,
                            decisions=decisions, terminal=frozen, report=report),
            *self._hold_rows(run_id, ledger),
            *self._proposal_rows(run_id, ledger, item_id, decisions),
        ]
        vocabulary = queue_descriptor.vocabulary()
        history = collections.defaultdict(list)
        for receipt in ledger.operator_requests:
            history[receipt.item_id].append(
                QueueReceiptView.model_validate(receipt.model_dump(exclude={"fingerprint"})),
            )
        position = queue_presentation.RunPosition(
            current=shown_phase(state.phase), terminal=frozen,
            arising=frozenset() if frozen else self._phases_work_arises_in(run_id))
        entries = [row.model_copy(update={
            "phase": shown_phase(row.phase),
            "history": history[row.item_id][-MAX_ROW_HISTORY:],
            "history_total": len(history[row.item_id]),
            "presentation": row.presentation.model_copy(update={
                "facets": {**row.presentation.facets,
                           queue_presentation.Facet.KIND: queue_presentation.collections_of(row.type)},
            }),
        }) for row in entries]
        selected = [
            _without_frozen_actions(row, frozen=frozen)
            for row in entries
            if (include_planned or row.type != QueueRowKind.PLANNED)
            and (not status or row.status == status)
            and (not item_id or row.item_id == item_id)
        ]
        return QueuePage(
            run_id=run_id,
            revision=ledger.revision,
            state=queue_state(ledger),
            run_state=run_state,
            mutations_frozen=frozen,
            presentation=queue_presentation.build(entries, position=position, vocabulary=vocabulary, report=report),
            items=selected[offset : offset + limit if limit is not None else None],
            total=len(selected),
            counts=_counts(selected),
            next_offset=offset + limit if limit is not None and offset + limit < len(selected) else None,
            context_revision=len(ledger.annotations),
            history=history[item_id][-(limit or MAX_ROW_HISTORY):] if item_id else [],
            uncovered=sum(row.status in UNCOVERED_JOB_STATUSES for row in ledger.jobs),
        )


    def _job_rows(self, run_id, ledger, planned, *, phase, work_subjects, decisions, terminal, report):
        execution = session_registry.execution_by_job(self.runs_dir, run_id)
        measured = report.session_usage()
        jobs_by_id = {job.job_id: job for job in (*ledger.jobs, *planned)}
        blocked = self.queue_blocked(run_id, ledger=ledger)
        running = running_agent_jobs(ledger.jobs)
        capacity = facts.execution_capacity(self.runs_dir, run_id)
        now = self.now()
        rows = []
        vocabulary = queue_descriptor.vocabulary()
        reruns = not self.reruns_refused(run_id, ledger, phase)
        for job in (*ledger.jobs, *planned):
            row = job.model_dump(mode="json", include=set(self._PUBLIC_JOB_FIELDS))
            allowed = self._allowed_actions(job, ledger, work_subjects[job.job_id], reruns=reruns)
            row.update(
                item_id=job.job_id,
                type=QueueRowKind.PLANNED if job in planned else QueueRowKind.JOB,
                revision=ledger.revision,
                lead_depth=_lead_depth(job, jobs_by_id),
                dependent_jobs=[other.job_id for other in jobs_by_id.values()
                                if other.parent_job_id == job.job_id],
                allowed_actions=allowed,
                actions=queue_descriptor.job_affordances(run_id, job, allowed),
                wait_reason=self._wait_reason(ledger, job, now=now, blocked=blocked,
                                              running=running, capacity=capacity),
                work_subjects=work_subjects[job.job_id],
                presentation=queue_presentation.job_presentation(
                    job, work_subjects[job.job_id], vocabulary, terminal=terminal,
                    spend=report.by_job.get(job.job_id),
                    sections=queue_card.job_sections(
                        job, work_subjects[job.job_id], vocabulary, decisions=decisions.for_job(job)),
                ),
                **_spend(job, execution.get(job.job_id, []), run_over=terminal, report=report,
                         measured=measured).fields(),
            )
            rows.append(QueueRow.model_validate(row))
        return rows

    def enum_values(self, run_id):
        """The admissible values of each enum field an edit offers, for this run.

        A property of the run rather than of a row — a directory listing and the run's permitted
        surface — so the descriptor carries them once and each row's field names the key it uses.
        """
        resolve = {
            queue_edit_fields.SKILL.name: lambda: check_namespace.check_skill_names(self.project_root),
            queue_edit_fields.SCOPE.name: lambda: self.permitted_assets(run_id)[
                :check_namespace.MAX_ADVERTISED_CHECKS
            ],
            queue_edit_fields.ASSET.name: lambda: self._asset_names(run_id),
            queue_edit_fields.REPOSITORY.name: lambda: self._declared_repositories(run_id),
        }
        missing = [field.name for field in queue_edit_fields.ENUM_FIELDS if field.name not in resolve]
        if missing:
            raise JobInvalid(f"no admissible values are resolved for {', '.join(missing)}")
        return {field.name: resolve[field.name]() for field in queue_edit_fields.ENUM_FIELDS}

    def _asset_names(self, run_id):
        """Where a check of this run can look for its defect: a declared name, or a host the run may reach."""
        hosts = (host_scope.scope_host(asset) for asset in self.permitted_assets(run_id))
        return list(dict.fromkeys((
            *facts.job_target(self.runs_dir, run_id).declared_names, *(host for host in hosts if host))))

    def _declared_repositories(self, run_id):
        """The repositories a check of this run may read, as the spec it was launched with declares them."""
        try:
            spec = targets.launch_spec(self.runs_dir, run_id)
        except targets.LaunchSpecUnavailable:
            return []
        return list(spec.source_repository_names())

    def _allowed_actions(self, job, ledger, subjects, *, reruns):
        """What the state of this job permits, named by the same rules the command path applies.

        An edit is offered whenever the command path would accept one, which `editable_fields`
        decides: bound work accepts context and nothing else, so it is editable rather than closed.
        The run's own lifecycle narrows this further, where the row is built.
        """
        if not self._operator_editable(job) or job.disposition:
            return []
        if job.status == JobStatus.PENDING:
            editable = not job.attempt and editable_fields(job)
            return [*self._disposition_actions(job), *([QueueAction.EDIT] if editable else [])]
        if job.status in (JobStatus.RUNNING, JobStatus.WAITING, JobStatus.FAILED) and not job.restart_blocked:
            return self._disposition_actions(job)
        return [QueueAction.RERUN] if reruns and not self.rerun_refused(ledger, job, subjects) else []

    @staticmethod
    def _hold_rows(run_id, ledger):
        """Each pause, and the one action a pause that still stands offers."""
        rows = []
        for row in ledger.holds:
            released = bool(row.released_at)
            rows.append(QueueRow.model_validate({
                **row.model_dump(mode="json"),
                "item_id": row.hold_id,
                "type": QueueRowKind.HOLD,
                "status": (
                    QueueRowStatus.HOLD_RELEASED if released else QueueRowStatus.HOLD_ACTIVE
                ),
                "revision": ledger.revision,
                "presentation": QueueRowPresentation(sections=queue_card.pause_sections()),
                "allowed_actions": [] if released else [QueueAction.RESUME],
                "actions": queue_descriptor.hold_affordances(run_id, row.hold_id, released=released),
            }))
        return rows

    def _proposal_rows(self, run_id, ledger, item_id, decisions):
        """Retained leads. The authored bytes travel only when the operator asked for that one lead."""
        return [
            QueueRow.model_validate({
                "item_id": row.proposal.job_id,
                "type": QueueRowKind.PROPOSAL,
                "status": (status := QueueRowStatus.QUESTION_WAITING if row.is_waiting
                           else QueueRowStatus.PROPOSAL_RETAINED),
                "phase": row.proposal.phase,
                "parent_job_id": row.proposal.parent_job_id,
                "presentation": queue_presentation.proposal_presentation(
                    status, queue_card.proposal_sections(decisions.for_question(row))),
                "reason": row.reason,
                "objective": row.proposal.objective,
                "skill": row.proposal.skill,
                "scope": row.proposal.scope,
                "inputs": row.proposal.inputs,
                "revision": ledger.revision,
                "allowed_actions": [QueueAction.EDIT],
                "actions": queue_descriptor.proposal_affordances(run_id, row.proposal),
                **({"raw_proposal": row.raw_proposal} if item_id == row.proposal.job_id else {}),
            })
            for row in ledger.rejected_proposals
            if not row.resolved_at
        ]

    def _wait_reason(self, ledger, job, *, now, blocked, running, capacity):
        """Name why this queue item is not running, in the engine's own wait vocabulary.

        The statuses are this view's own to read; every reason a *pending* job is not handed out
        comes from the claim path, so the queue cannot name a condition the engine does not apply or
        miss one it does.
        """
        if job.status == JobStatus.WAITING:
            return WaitReason.OPERATION_WAIT
        if job.status == JobStatus.PUBLICATION_PENDING:
            return WaitReason.PUBLICATION_PENDING
        if not job_is_due(job, now):
            return WaitReason.RETRY_BACKOFF
        if job.status != JobStatus.PENDING:
            return job.disposition
        obstacle = claim_obstacle(ledger, job, blocked=blocked, running=running, capacity=capacity)
        return obstacle if obstacle is not None else job.disposition

