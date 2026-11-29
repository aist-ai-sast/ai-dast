"""Publish admitted scope relations and their child jobs as one workflow change."""

from __future__ import annotations

import json
import os
import uuid

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain.workflow_models import (
    RejectedProposal,
    ScopeRelation,
    ScopeRelations,
    WorkflowEvent,
    WorkflowJob,
)
from dastlib.scenarios import base as scenarios_base_mod
from dastlib.workflow import facts as facts_mod
from dastlib.workflow.errors import JobBudgetExceeded, JobConflict, JobInvalid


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

    def publish(self, run_id, ledger, relations, jobs, *, granted, rejected=()):
        """Persist accepted relations and child jobs, rolling back the relation file on failure."""
        relation_path = run_folder.workflow_scope_relations_file(self.runs_dir, run_id)
        stored = ScopeRelations.model_validate(self.read_json(relation_path, {}) or {})
        stored.run_id = run_id
        added_relations, known_assets = self._add_relations(stored, relations)
        # Deliberately not `permitted_assets`: that reads the persisted relations, and these jobs
        # may scope an asset this same publication is admitting, which is not on disk yet.
        admitted = (
            *facts_mod.armed_assets(self.runs_dir, run_id),
            *known_assets,
        )
        added_jobs, budget_rejections = self._add_jobs(ledger, jobs, granted=granted, admitted=admitted)
        rejected = (*rejected, *budget_rejections)
        known_rejections = {row.proposal.job_id for row in ledger.rejected_proposals}
        additions = [row for row in rejected if row.proposal.job_id not in known_rejections]
        for row in additions:
            ledger.rejected_proposals.append(row)
            ledger.events.append(WorkflowEvent(
                event_id=uuid.uuid4().hex, timestamp=self.now(), level="WARN", operation="admission-rejected",
                job_id=row.proposal.job_id, phase=row.proposal.phase,
                message=self.short(self.redact(f"lead retained, not admitted: {row.reason}"), 900),
            ))
        if not added_relations and not added_jobs and not additions:
            return
        self._record_relation_events(ledger, added_relations)
        self._persist(run_id, ledger, stored, relation_path, added_relations=added_relations)

    def _add_relations(self, stored, relations):
        known_assets = {row.asset for row in stored.relations}
        added = []
        for relation, accepted_because in relations:
            candidate = ScopeRelation.model_validate(relation)
            if not str(candidate.asset or "").strip():
                raise JobInvalid("a scope relation names the asset it admits")
            if candidate.asset in known_assets:
                continue
            candidate.accepted_because = str(accepted_because or "")
            candidate.recorded_at = self.now()
            stored.relations.append(candidate)
            known_assets.add(candidate.asset)
            added.append(candidate)
        return added, known_assets

    def _add_jobs(self, ledger, jobs, *, granted, admitted):
        added = []
        rejected = []
        for value in jobs:
            candidate = WorkflowJob.model_validate(
                value.model_dump(by_alias=True, exclude_unset=True) if isinstance(value, WorkflowJob) else value
            )
            self._grant_authority(candidate, granted)
            self._validate_scope(candidate, admitted)
            existing = next((row for row in ledger.jobs if row.job_id == candidate.job_id), None)
            if existing is not None:
                if self.declared_state(existing) != self.declared_state(candidate):
                    raise JobConflict(f"job id {candidate.job_id!r} already names different work")
                continue
            try:
                self.validate_job(candidate, ledger)
            except JobBudgetExceeded as error:
                rejected.append(RejectedProposal(proposal=candidate, reason=str(error), recorded_at=self.now()))
                continue
            candidate.updated_at = self.now()
            ledger.jobs.append(candidate)
            self.record_transition(ledger, "added", candidate)
            added.append(candidate)
        return added, rejected

    @staticmethod
    def _grant_authority(candidate, granted):
        for field, granted_value in granted.items():
            declared = getattr(candidate, field, "")
            if declared and declared != granted_value:
                raise JobInvalid(
                    f"job {candidate.job_id!r} declares {field}={declared!r}; this run grants {granted_value!r}"
                )
            setattr(candidate, field, granted_value)

    @staticmethod
    def _validate_scope(candidate, admitted):
        for asset in candidate.scope:
            accepted, because = scenarios_base_mod.host_is_within(asset, admitted)
            if not accepted and asset not in admitted:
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
                    level="INFO",
                    operation="scope-admitted",
                    message=message,
                    job_id=relation.parent_job_id,
                    phase=parent.phase if parent is not None else "",
                )
            )

    def _persist(self, run_id, ledger, stored, relation_path, *, added_relations):
        previous = None
        had_relation_file = os.path.exists(relation_path)
        if had_relation_file:
            with open(relation_path, encoding="utf-8") as handle:
                previous = handle.read()
        try:
            if added_relations:
                stored.updated_at = self.now()
                os.makedirs(os.path.dirname(relation_path), exist_ok=True)
                relation_payload = stored.model_dump(by_alias=True, exclude_unset=False)
                kernel_mod.atomic_write(
                    relation_path,
                    json.dumps(self.redact(relation_payload), indent=2) + "\n",
                )
            self.write_ledger(run_id, ledger)
        except Exception:
            if added_relations:
                if had_relation_file:
                    kernel_mod.atomic_write(relation_path, previous)
                elif os.path.exists(relation_path):
                    os.unlink(relation_path)
            raise
