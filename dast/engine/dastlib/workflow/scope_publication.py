"""Publish admitted scope relations and their child jobs as one workflow change."""

from __future__ import annotations

import json
import os
import uuid

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.queue_review_models import QuestionHistory
from dastlib.domain.workflow_models import (
    EventLevel,
    RejectedProposal,
    ScopeRelations,
    WorkflowEvent,
    WorkflowJob,
    WorkflowOperation,
    is_agent_proposed_check,
)
from dastlib.scenarios import base as scenarios_base_mod
from dastlib.workflow import facts as facts_mod, store_transitions as store_transitions_mod
from dastlib.workflow.errors import JobConflict, JobInvalid


class ScopePublisher:
    """Apply one admitted-scope publication inside the caller's lifecycle lock."""

    def __init__(
        self,
        runs_dir,
        *,
        now,
        redact,
        short,
        read_json,
        declared_state,
        validate_job,
        record_transition,
        write_ledger,
    ):
        self.runs_dir = runs_dir
        self.now = now
        self.redact = redact
        self.short = short
        self.read_json = read_json
        self.declared_state = declared_state
        self.validate_job = validate_job
        self.record_transition = record_transition
        self.write_ledger = write_ledger

    def publish(self, run_id, ledger, publication, *, granted):
        """Persist a `ScopePublication`'s accepted and refused relations and child jobs, rolling back the
        relation file on failure."""
        relations, jobs, refused = publication.relations, publication.jobs, publication.refused
        relation_path = run_folder.workflow_scope_relations_file(self.runs_dir, run_id)
        stored = ScopeRelations.model_validate(self.read_json(relation_path, {}) or {})
        stored.run_id = run_id
        added_relations, known_assets = self._add_relations(stored, relations)
        added_refusals = self._add_refusals(stored, refused)
        # Deliberately not `permitted_assets`: that reads the persisted relations, and these jobs
        # may scope an asset this same publication is admitting, which is not on disk yet.
        admitted = (
            *facts_mod.armed_assets(self.runs_dir, run_id),
            *known_assets,
        )
        added_jobs, waiting = self._add_jobs(ledger, jobs, granted=granted, admitted=admitted)
        rejected = (*publication.rejected, *waiting)
        known_rejections = {row.proposal.job_id for row in ledger.rejected_proposals}
        additions = [row for row in rejected if row.proposal.job_id not in known_rejections]
        for row in additions:
            ledger.rejected_proposals.append(row)
            ledger.events.append(WorkflowEvent(
                event_id=uuid.uuid4().hex, timestamp=self.now(),
                level=EventLevel.INFO if row.admissible else EventLevel.WARN,
                operation=(WorkflowOperation.QUESTION_WAITING if row.admissible
                           else WorkflowOperation.ADMISSION_REJECTED),
                job_id=row.proposal.job_id, phase=row.proposal.phase,
                message=self.short(self.redact(
                    f"proposed check: {row.reason}" if row.admissible else f"lead retained, not admitted: {row.reason}"
                ), 900),
            ))
        if not added_relations and not added_refusals and not added_jobs and not additions:
            return
        self._record_relation_events(ledger, added_relations)
        self._record_refusal_events(ledger, added_refusals)
        self._persist(
            run_id, ledger, stored, relation_path, relations_changed=bool(added_relations or added_refusals),
        )

    def _add_refusals(self, stored, refused):
        known = {(row.asset, row.parent_job_id) for row in stored.refused}
        added = []
        for refusal in refused:
            candidate = refusal.model_copy()
            if (candidate.asset, candidate.parent_job_id) in known:
                continue
            candidate.recorded_at = self.now()
            stored.refused.append(candidate)
            known.add((candidate.asset, candidate.parent_job_id))
            added.append(candidate)
        return added

    def _record_refusal_events(self, ledger, added_refusals):
        for refusal in added_refusals:
            ledger.events.append(WorkflowEvent(
                event_id=uuid.uuid4().hex, timestamp=self.now(), level=EventLevel.WARN,
                operation=WorkflowOperation.ADMISSION_REJECTED, job_id=refusal.parent_job_id,
                message=self.short(self.redact(
                    f"related asset kept outside the engagement: {refusal.asset} from seed "
                    f"{refusal.seed_asset} — {refusal.refused_because}"
                ), 900),
            ))

    def _add_relations(self, stored, relations):
        known_assets = {row.asset for row in stored.relations}
        added = []
        for relation in relations:
            candidate = relation.model_copy()
            if not str(candidate.asset or "").strip():
                raise JobInvalid("a scope relation names the asset it admits")
            if candidate.asset in known_assets:
                continue
            candidate.recorded_at = self.now()
            stored.relations.append(candidate)
            known_assets.add(candidate.asset)
            added.append(candidate)
        return added, known_assets

    def _add_jobs(self, ledger, jobs, *, granted, admitted):
        """Add each job, except a check an agent proposed: that one waits for the queue review."""
        added = []
        waiting = []
        for value in jobs:
            candidate = WorkflowJob.model_validate(
                value.model_dump(by_alias=True, exclude_unset=True) if isinstance(value, WorkflowJob) else value
            )
            store_transitions_mod.grant_authority(candidate, granted)
            self._validate_scope(candidate, admitted)
            existing = next((row for row in ledger.jobs if row.job_id == candidate.job_id), None)
            if existing is not None:
                if self.declared_state(existing) != self.declared_state(candidate):
                    raise JobConflict(f"job id {candidate.job_id!r} already names different work")
                continue
            self.validate_job(candidate, ledger, enforce_budget=False)
            if is_agent_proposed_check(candidate):
                waiting.append(RejectedProposal.waiting_for_review(candidate, QuestionHistory(recorded_at=self.now())))
                continue
            candidate.updated_at = self.now()
            ledger.jobs.append(candidate)
            self.record_transition(ledger, WorkflowOperation.ADDED, candidate)
            added.append(candidate)
        return added, waiting

    @staticmethod
    def _validate_scope(candidate, admitted):
        for asset in candidate.scope:
            accepted, because = scenarios_base_mod.asset_is_within(asset, admitted)
            if not accepted:
                raise JobInvalid(f"job {candidate.job_id!r} scopes {asset!r}, which this run may not reach: {because}")

    def _record_relation_events(self, ledger, added_relations):
        for relation in added_relations:
            parent = next((row for row in ledger.jobs if row.job_id == relation.parent_job_id), None)
            message = self.short(
                self.redact(
                    f"related asset admitted: {relation.asset} from seed {relation.seed_asset} — "
                    f"{relation.accepted_because} (job {relation.parent_job_id})"
                ),
                900,
            )
            ledger.events.append(
                WorkflowEvent(
                    event_id=uuid.uuid4().hex,
                    timestamp=self.now(),
                    level=EventLevel.INFO,
                    operation=WorkflowOperation.SCOPE_ADMITTED,
                    message=message,
                    job_id=relation.parent_job_id,
                    phase=parent.phase if parent is not None else "",
                )
            )

    def _persist(self, run_id, ledger, stored, relation_path, *, relations_changed):
        previous = None
        had_relation_file = os.path.exists(relation_path)
        if had_relation_file:
            with open(relation_path, encoding="utf-8") as handle:
                previous = handle.read()
        try:
            if relations_changed:
                stored.updated_at = self.now()
                os.makedirs(os.path.dirname(relation_path), exist_ok=True)
                relation_payload = stored.model_dump(by_alias=True, exclude_unset=False)
                kernel_mod.atomic_write(
                    relation_path,
                    json.dumps(self.redact(relation_payload), indent=2) + "\n",
                )
            self.write_ledger(run_id, ledger)
        except Exception:
            if relations_changed:
                if had_relation_file:
                    kernel_mod.atomic_write(relation_path, previous)
                elif os.path.exists(relation_path):
                    os.unlink(relation_path)
            raise
