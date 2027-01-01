"""Workflow scope, runbook, and queue publication methods."""

import hashlib
import json
import os

from dastlib import run_folder
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.runbook_artifact_models import RunbookArtifact
from dastlib.domain.workflow_models import (
    AgentContractName,
    JobOrigin,
    ScopePublication,
    ScopeRelation,
    ScopeRelations,
    is_agent_proposed_check,
)
from dastlib.layout import document_reference
from dastlib.registry import targets as targets_mod
from dastlib.registry.target_bundles import reviewed_document_roots
from dastlib.scenarios import base as scenarios_base_mod
from dastlib.workflow import facts as facts_mod, launch_authority
from dastlib.workflow.errors import (
    JobConflict as JobConflict,
    JobFieldInvalid,
    JobInvalid as JobInvalid,
    JobNotFound as JobNotFound,
    JobOutsideEngagement,
    WorkflowRunInvalid as WorkflowRunInvalid,
    WorkflowRunNotFound as WorkflowRunNotFound,
)
from dastlib.workflow.queue_updates import (
    QUEUE_NAMES as QUEUE_NAMES,
    validate_queue_names,
)
from dastlib.workflow.result_identity import (
    expected_result_check_ids as expected_result_check_ids,
    registered_check_mismatch as registered_check_mismatch,
    registered_check_source as registered_check_source,
)
from dastlib.workflow.store_core import (
    _VOLATILE_JOB_FIELDS,
    _json_if_present,
)
from dastlib.workflow.store_persistence import ensure_empty_ledger


class WorkflowScopeMixin:
    @staticmethod
    def agent_job_id(payload):
        """Mint the stable public id for one agent-authored work declaration."""
        declared = {
            key: value
            for key, value in dict(payload or {}).items()
            if key not in {"job_id", "origin", *_VOLATILE_JOB_FIELDS}
        }
        canonical = json.dumps(
            declared,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return "agent-" + hashlib.sha256(canonical.encode()).hexdigest()[:24]

    def _phase_for(self, run_id, parent_job_id):
        """Resolve an omitted phase from the parent job, then from current run state."""
        if parent_job_id:
            ledger = self._load_ledger(run_id)
            parent = ledger.job(parent_job_id)
            if parent is not None and parent.phase:
                return parent.phase
        return self.strict_state(run_id).phase

    #: Origins the engine itself mints: a plan row, a scenario step, a queue item, a stage. Their scope is
    #: whatever the run was armed with and the plan already resolved, so re-judging it here would refuse a
    #: run for the target it was armed against.
    _ENGINE_ORIGINS = frozenset((JobOrigin.ENGINE, JobOrigin.FLOOR, JobOrigin.SCENARIO))

    def _names_its_asset(self, run_id, job):
        """Settle where the defect a proposed check looks for would be, by the name its author gave.

        Asked where the work is created, while its author knows: an address read back later names whatever is
        served there by then.
        """
        if not is_agent_proposed_check(job):
            return
        target = facts_mod.job_target(self.runs_dir, run_id)
        address = next(iter(job.scope), "")
        if not target.asset_names and job.asset not in target.dependency_names:
            # The asset of such a target is the host itself, so it follows a scope an operator moves.
            job.asset = facts_mod.discovered_asset(self.runs_dir, run_id, address)
            return
        if fault := target.asset_fault(job.asset, address):
            raise JobFieldInvalid(f"job {job.job_id!r}: {fault}", field="asset", allowed=target.declared_names)
        job.asset = target.asset_at(job.asset, address)

    def _within_engagement(self, run_id, job, *, force=False, additional_scope=()):
        """Refuse an AGENT-added job whose scope names an asset this run is not permitted to reach.

        The same question `workflow-add-scope` answers, asked where the work is created: an asset admitted
        by neither the armed surface nor an accepted relation, or one the engagement excludes, would
        otherwise reach an agent inside a work order carrying this run's authority, which reads as
        authorised.

        `additional_scope` carries relations the active scenario accepted in the same terminal result
        and has not persisted yet, which a publication's own child jobs may already scope.
        """
        if not job.scope or (not force and job.origin in self._ENGINE_ORIGINS):
            return
        permitted = (*self.permitted_assets(run_id), *(str(asset) for asset in additional_scope))
        try:
            boundary = facts_mod.engagement_boundary(self.runs_dir, run_id)
        except targets_mod.EngagementSpecUnreadable as unreadable:
            raise JobInvalid(
                f"job {job.job_id!r} cannot be judged against this run's engagement: {unreadable}"
            ) from unreadable
        for asset in job.scope:
            if not host_scope_mod.normalised_host(host_scope_mod.scope_head(asset)):
                raise JobFieldInvalid(
                    f"job {job.job_id!r} scopes {asset!r}, which names no host: a check works on one host or URL",
                    field="scope", allowed=permitted,
                )
            entry = boundary.exclusion_of(host_scope_mod.scope_head(asset))
            accepted, because = (
                (False, f"the target's exclude entry {entry!r} puts it outside this engagement")
                if entry else scenarios_base_mod.asset_is_within(asset, permitted)
            )
            if not accepted:
                raise JobOutsideEngagement(
                    f"job {job.job_id!r} scopes {asset!r}, which this run may not reach: {because}. "
                    "An asset an agent proved related is admitted with `workflow-add-scope`.",
                    field="scope",
                    allowed=permitted,
                )

    def add_scope_relation(self, run_id, relation, *, accepted_because):
        """Record one related asset through the same publication owner used by typed results."""
        candidate = relation if isinstance(relation, ScopeRelation) else ScopeRelation.model_validate(relation)
        self.add_scope_relations_and_jobs(run_id, ScopePublication(
            relations=(candidate.model_copy(update={"accepted_because": accepted_because}),)))
        stored = ScopeRelations.model_validate(
            _json_if_present(run_folder.workflow_scope_relations_file(self.runs_dir, run_id), {}) or {}
        )
        return next(
            ScopeRelation.model_validate(row.model_dump(by_alias=True, exclude_unset=True))
            for row in stored.relations
            if row.asset == candidate.asset
        )

    def add_scope_relations_and_jobs(self, run_id, publication):
        """Publish one `ScopePublication` — admitted relations (each saying why it was accepted), the relations
        the engagement refused (each saying why), the proposals it did not admit and its child work — under the
        lifecycle lock.

        The applicator has already validated the complete result. This owner repeats the ledger checks at
        the write boundary and writes one workflow revision, so a child on a newly admitted asset cannot
        race ahead of its relation or be published by a second queue mechanism.
        """
        self.require_run(run_id)
        # A relation-only publication is the existing operator admission path. It does not mint
        # executable work and therefore does not need the Phase-0 driver lease. Child jobs do: their
        # copied authority becomes part of the work order a session will execute.
        if publication.jobs and self._authority_validator is not None:
            self._authority_validator(run_id)
        granted = facts_mod.authority(self.runs_dir, run_id)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            self._scope_publisher.publish(run_id, ledger, publication, granted=granted)

    def permitted_assets(self, run_id):
        """Every asset this run may reach: its armed surface plus the relations it has accepted.

        One answer, because the check that refuses an asset and the enum that offers one have to be
        the same set — an enum wider than the check is a form that invites a refusal.
        """
        return (*facts_mod.armed_assets(self.runs_dir, run_id), *self.scope_relations(run_id))

    def scope_relations(self, run_id):
        """The related assets this run has accepted, as the addresses an agent may work."""
        return facts_mod.accepted_relations(self.runs_dir, run_id)

    def require_run(self, run_id):
        """Refuse a run id that names no run folder, so a mistyped id cannot mint one."""
        self._run_dir(run_id)

    def ensure_ledger(self, run_id):
        """Create the run's empty ledger, so the artifact exists from the moment the run is armed."""
        self._run_dir(run_id)
        ensure_empty_ledger(
            self.runs_dir,
            run_id,
            redactor=self._require_redactor(),
            now=self.now,
        )

    def cleanup_runbook_reference(self, value, *, run_id):
        """The one reference for a reviewed cleanup document, or empty when `value` names none.

        A relative path is read from the engine and then from the instance: the two are separate
        directories when the engine is a dependency, and the targets belong to the instance.
        """
        if not self.project_root or not isinstance(value, str) or not value.strip():
            return ""
        bundle = launch_authority.bundle_for_run(self.runs_dir, run_id, database_path=self.database_path)
        if bundle is not None:
            bundle.verify()
        allowed = reviewed_document_roots(
            bundle, project_root=self.project_root, targets_dir=self.target_specs_dir)
        roots = (self.project_root, self.layout.instance_root if self.layout else self.project_root)
        for root in dict.fromkeys(roots):
            candidate = os.path.realpath(os.path.join(root, os.path.normpath(value.strip())))
            if (
                candidate.endswith(".md")
                and any(os.path.commonpath((root, candidate)) == root for root in allowed)
                and os.path.isfile(candidate)
            ):
                return document_reference(self.project_root, candidate)
        return ""

    def validate_environment_runbook(self, job, artifact, *, run_id=""):
        """Whether the run's recorded preparation holds what this job had to leave."""
        prepares = run_id and job.agent_contract == AgentContractName.ENVIRONMENT_PREPARATION
        return not RunbookArtifact.model_validate(artifact).problems_when_prepared(
            env_rules=job.env_rules,
            dependencies=facts_mod.declared_dependencies(self.runs_dir, run_id) if prepares else (),
            is_cleanup_document=lambda value: bool(self.cleanup_runbook_reference(value, run_id=run_id)),
        )

    def update_queues(
        self,
        run_id,
        updates,
        *,
        origin=JobOrigin.AGENT,
        report_tracker_required=False,
        target="",
        source_verdict_id="",
    ):
        """Apply one queue state set atomically through first-class workflow jobs."""
        validate_queue_names(updates)
        with self._ledger_lock(run_id):
            ledger = self._load_ledger(run_id)
            changed = self._queue_updater.apply(
                run_id,
                ledger,
                updates,
                origin=origin,
                report_tracker_required=report_tracker_required,
                target=target,
                source_verdict_id=source_verdict_id,
            )
            if changed:
                self._write_ledger(run_id, ledger)
        return tuple(job.detached() for job in changed)
