"""Build the fixed mechanical stage callables used by workflow dispatch."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import io
import os
import sys
from collections.abc import Callable, Mapping

from dastlib import (
    aist_export as aist_export_mod,
    kernel as kernel_mod,
    report_tree,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.credentials_store import (
    CredentialsStoreState,
    CredentialsUnavailable,
    absent_credentials,
    retire_credentials,
)
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.workflow_models import (
    EventLevel,
    JobStatus,
    WorkflowOperation,
)
from dastlib.run import (
    access_preflight as access_preflight_mod,
    artifact_facts as artifact_facts_mod,
    check_backlog,
    host_release as host_release_mod,
    operator_actions as operator_actions_mod,
    plan_state as plan_state_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    application as workflow_application_mod,
    engine as workflow_engine_mod,
    facts as workflow_facts_mod,
    handlers as handlers_mod,
    report_withdrawal as report_withdrawal_mod,
    store as workflow_store_mod,
)
from dastlib.workflow.stage_facts import SkillGrowthOutcome


@dataclasses.dataclass(frozen=True, slots=True)
class StageCommands:
    """Registry-owned CLI handlers invoked by mechanical workflow stages."""

    workflow_store: Callable
    scenario_context: Callable
    state_set_args: Callable
    changeset: Callable
    tracker_sync: Callable
    plan_build: Callable
    export_findings: Callable
    reindex: Callable
    audit: Callable
    publish: Callable
    selftest: Callable
    sync: Callable
    state_set: Callable
    plan_build_top: int


def build_stage_callables(runtime, run_id, target_name, *, spec=None, commands):
    """Return handler callables and the mutable facts their postconditions consume."""
    return StageCallableBuilder(
        runtime,
        run_id,
        target_name,
        spec=spec,
        commands=commands,
    ).build()


class StageCallableBuilder:
    """Bind one run's mechanical operations without exposing arbitrary import paths."""

    def __init__(self, runtime, run_id, target_name, *, spec, commands):
        self.runtime = runtime
        self.run_id = run_id
        self.target_name = target_name
        self.commands = commands
        self.layout = runtime.layout
        self.event_store = commands.workflow_store(runtime, writes=True)
        self.spec = spec if spec is not None else (
            runtime.load_spec(target_name) if target_name else None
        )
        self.scenario = self._resolve_scenario()
        # Seeded only once the scenario is known: two of these facts are derived from it.
        self.facts = workflow_facts_mod.seeded(
            self.layout.runs_dir, run_id, self.scenario, spec=self.spec
        )

    def reconcile_backlog(self):
        if not self.facts.owes_research:
            return
        database = self.runtime.history_db()
        check_backlog.offer_carried(database, self.event_store, self.run_id)
        check_backlog.accept_carried(database, self.event_store, self.run_id)

    def withdraw_reports(self):
        report_withdrawal_mod.withdraw_replaced(self.event_store, self.run_id, layout=self.layout)

    def _resolve_scenario(self):
        """This run's scenario, or nothing when its spec names one this engine does not have."""
        if self.spec is None:
            return None
        try:
            return scenarios_registry_mod.resolve(
                scenarios_registry_mod.scenario_type_for(self.spec.to_dict())
            )
        except scenarios_registry_mod.UnknownScenario:
            return None

    def refresh_artifact_facts(self, target):
        """Take the artifact half again, into the structure the dispatch loop reads.

        The target is handed in rather than taken from this builder: the loop selects each phase's
        stages from the structure it was given, so refreshing the one this object happens to hold
        would be a silent no-op for any caller whose two arguments are not the same object.
        """
        target.refresh(
            workflow_facts_mod.initial(self.layout.runs_dir, self.run_id, self.scenario)
        )

    def build(self):
        stage = handlers_mod.StageCallable
        callables = {
            stage.ACCOUNT_PRECONDITIONS: self.account_preconditions,
            stage.RESTORE_PREPARE: lambda: workflow_application_mod.restore_and_prepare(
                self.runtime, self.run_id
            ),
            stage.SNAPSHOT: lambda: workflow_application_mod.arm_snapshot(
                self.runtime, self.run_id
            ),
            stage.SELFTEST: lambda: self.commands.selftest(
                argparse.Namespace(), self.runtime
            ),
            stage.SKILL_GROWTH_APPLY: self.skill_growth_apply,
            stage.CHANGESET: self.changeset,
            stage.TRACKER_SYNC: self.tracker_sync,
            stage.PLAN_BUILD: self.plan_build,
            stage.RECORD_COVERAGE: self.record_coverage,
            stage.EXPORT_FINDINGS: self.export_findings,
            stage.REINDEX_AND_AUDIT: self.reindex_and_audit,
            stage.PUBLISH: self.publish,
            workflow_engine_mod.WAVE_BARRIER: lambda: self.commands.sync(
                argparse.Namespace(run=self.run_id), self.runtime
            ),
            stage.TEARDOWN: self.teardown,
            workflow_engine_mod.ANNOUNCE_PHASE: lambda phase: self.commands.state_set(
                self.commands.state_set_args(self.run_id, phase=phase), self.runtime
            ),
        }
        self._add_scenario_handlers(callables)
        wrapped = self._wrap(callables)
        # Installed after `_wrap`, so a stage declaring one of these names would be replaced by the
        # operation and run outside `run_operator` — the wrong work, with no stage event, judged by
        # the stage's postcondition. Refused instead.
        for name, operation in (
            (workflow_engine_mod.REFRESH_ARTIFACT_FACTS, self.refresh_artifact_facts),
            (workflow_engine_mod.RECONCILE_BACKLOG, self.reconcile_backlog),
            (workflow_engine_mod.WITHDRAW_REPORTS, self.withdraw_reports),
        ):
            if name in wrapped:
                raise ValueError(f"stage callable {name!r} collides with an engine-owned operation")
            wrapped[name] = operation
        return wrapped, self.facts

    def args(self, **fields):
        return argparse.Namespace(run_id=self.run_id, **fields)

    def current_phase(self):
        return workflow_store_mod.WorkflowStore(
            self.layout.runs_dir
        ).strict_state(self.run_id).phase

    def record_coverage(self):
        record = plan_state_mod.record_coverage(
            self.run_id,
            runs_dir=self.layout.runs_dir,
            load_spec=self.runtime.load_spec,
            operator_workspace_dir=self.layout.operator_workspace_dir,
        )
        if record is None:
            print(
                f"workflow-next: target of run {self.run_id!r} not found/invalid",
                file=sys.stderr,
            )
            return 3
        self.facts.scenario_counts_surface = record != plan_state_mod.COUNTS_NO_SURFACE
        return 0

    def account_preconditions(self):
        missing = self.facts.missing_account_refs
        unresolved, store = absent_credentials(
            missing, str(self.runtime.settings.org.get("creds_path") or ""))
        self.facts.account_preconditions_ready = not unresolved
        if unresolved:
            print(
                "workflow-next: credential refs remain unresolved after account preparation"
                + (" because the credentials store cannot be read" if store == CredentialsStoreState.UNREADABLE else "")
                + ": " + ", ".join(unresolved),
                file=sys.stderr,
            )
            return 4
        print(f"workflow-next: verified {len(missing)} provisioned credential ref(s)")
        return 0

    def export_findings(self):
        path = run_folder.run_file(
            self.layout.runs_dir, self.run_id, aist_export_mod.REPORT_FILENAME
        )
        before = _file_identity(path)
        status = self.commands.export_findings(
            self.args(format=aist_export_mod.ExportFormat.GENERIC_AIST), self.runtime
        )
        after = _file_identity(path)
        self.facts.envelope_assembled = after is not None and after != before
        return status

    def reindex_and_audit(self):
        indexed = self.commands.reindex(self.args(), self.runtime)
        if indexed not in (None, 0):
            return indexed
        stdout, stderr = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = self.commands.audit(
                    self.args(target=self.target_name), self.runtime
                )
        except SystemExit as refusal:
            status = refusal.code if isinstance(refusal.code, int) else 1
        lines = [
            line.strip()
            for stream in (stdout, stderr)
            for line in stream.getvalue().splitlines()
            if line.strip()
        ]
        self._record_audit(status, lines)
        return status

    def _record_audit(self, status, lines):
        agent_markers = (
            "NO PER-CHECK RECORDS",
            "UNVERIFIED",
            "FLOOR FAIL",
            "DECISION-TRACE FAIL",
            "INCONCLUSIVE-REPORT FAIL",
            "CVE-RESEARCH FAIL",
            "PROD-VALIDATION FAIL",
            "ASSET FAIL",
            "AIST-REPORT FAIL",
        )
        blocker_markers = (
            "SPEC-DRIFT FAIL",
            "TARGET UNRESOLVED FAIL",
            "SEQUENCE",
            "SEQ-GAPS",
            "TRANSCRIPT",
        )
        agent_fixes = [
            line
            for line in lines
            if any(marker in line.upper() for marker in agent_markers)
        ]
        blockers = [
            line
            for line in lines
            if any(marker in line.upper() for marker in blocker_markers)
        ]
        payload = secret_scrub_mod.project_redactor(
            self.layout.project_root, self.layout.database_path
        ).payload(
            {
                "version": 1,
                "run_id": self.run_id,
                "ok": status in (None, 0),
                "exit_status": int(status or 0),
                "lines": lines,
                "agent_fixes": agent_fixes,
                "blockers": blockers,
                "recorded_at": kernel_mod.now_iso(),
            }
        )
        kernel_mod.jdump(
            run_folder.artifact_file(
                self.layout.runs_dir, self.run_id, "audit-result.json"
            ),
            payload,
        )
        for line in lines:
            self.event_store.record_event(
                self.run_id,
                WorkflowOperation.STAGE_PROGRESS if status in (None, 0) else WorkflowOperation.STAGE_DEGRADED,
                f"audit: {line}",
                level=EventLevel.INFO if status in (None, 0) else EventLevel.WARN,
                phase=RunPhase.AUDIT,
            )

    def changeset(self):
        status = self.commands.changeset(self.args(), self.runtime)
        self.facts.changeset_built = os.path.exists(
            run_folder.change_intelligence_file(self.layout.runs_dir, self.run_id)
        )
        return status

    def tracker_sync(self):
        status = self.commands.tracker_sync(
            self.args(refresh=False, assets_file=""), self.runtime
        )
        self.facts.tracker_status = artifact_facts_mod.tracker_status(
            self.layout.runs_dir, self.run_id
        )
        return status

    def plan_build(self):
        assets_file = run_folder.scoped_assets_file(
            self.layout.runs_dir, self.run_id
        )
        status = self.commands.plan_build(
            self.args(
                target=self.target_name,
                top=self.commands.plan_build_top,
                assets_file=assets_file if os.path.exists(assets_file) else "",
            ),
            self.runtime,
        )
        workflow_facts_mod.record_plan_rows(self.facts, self.layout.runs_dir, self.run_id)
        return status

    def _event(self, operation, message, level=EventLevel.INFO):
        """Publish one stage event on this run's ledger, at the phase the run is in."""
        self.event_store.record_event(self.run_id, operation, message, level=level, phase=self.current_phase())

    def teardown(self):
        if host_release_mod.settled(self.layout.runs_dir, self.run_id):
            self.facts.teardown_complete = True
            return 0
        closer = next(
            (job for job in self.event_store.ledger(self.run_id).jobs
             if job.job_id == workflow_engine_mod.SKILL_GROWTH_JOB),
            None,
        )
        if closer is not None:
            # Before the outcome is judged: a close that failed over one resource may have removed an account.
            self._retire_accounts(closer)
        if closer is None or closer.status != JobStatus.COMPLETED:
            # A separate fact, because the exit status cannot say whether Phase 9's closer completed,
            # and the postcondition needs that to word the shortfall.
            self.facts.teardown_complete = False
            self.facts.phase_nine_closed = False
            return 4
        self.facts.phase_nine_closed = True
        record = host_release_mod.close_down(
            self.layout.runs_dir,
            self.run_id,
            services_dir=self.layout.run_services_dir,
            job_id=closer.job_id,
            attempt=closer.attempt,
            event=self._event,
            owe=lambda outcome: self._owe_cleanup(closer, outcome),
        )
        self.facts.teardown_complete = record.ok
        return 0 if record.ok else 4

    def _retire_accounts(self, closer):
        """Free the credential keys of the accounts proved removed, so the next run provisions ones that work.

        Only keys the target declares: any other name is the agent's own and says nothing about the store. A
        store that refuses leaves the cleanup standing, and a person is handed the stale keys. The launch
        names the accounts the run was to provision, for a run that closes before its target was resolved.
        """
        declared = {
            *workflow_facts_mod.job_target(self.layout.runs_dir, self.run_id).account_refs,
            *workflow_facts_mod.missing_account_refs(self.layout.runs_dir, self.run_id),
        }
        removed = teardown_mod.removed_accounts(self.layout.runs_dir, self.run_id, job_id=closer.job_id)
        keys = tuple(key for key in removed if key in declared)
        if not keys:
            return
        try:
            retire_credentials(self.runtime.settings.org.get("creds_path"), keys, run_id=self.run_id)
        except CredentialsUnavailable as unavailable:
            self.event_store.record_operator_issue(
                self.run_id,
                operator_actions_mod.stale_credentials(keys, str(unavailable), closer.job_id),
                phase=RunPhase.TEARDOWN,
            )

    def _owe_cleanup(self, closer, outcome):
        """Hand a person a run-owned resource the closer recorded `unverified`: not removed.

        The run's cleanup holds without it — nothing was removed — so the run is delivered
        degraded rather than failed, and this action is what makes it degraded. Which access settles it is
        the engine's answer from the declared profiles, never the closer's guess.
        """
        access = (
            access_preflight_mod.aws_access_for(self.runtime.settings.org, outcome.owner_account)
            if outcome.owner_account
            else ""
        )
        self.event_store.record_operator_issue(
            self.run_id,
            operator_actions_mod.cleanup_handoff(outcome.resource, outcome.detail, closer.job_id, access),
            phase=RunPhase.TEARDOWN,
        )

    def publish(self):
        row = next(
            (
                job
                for job in self.event_store.ledger(self.run_id).jobs
                if job.job_id == handlers_mod.PUBLISH_HANDLER_ID
            ),
            None,
        )
        publication_id = ""
        if row is not None:
            publication_id = f"{self.run_id}:{row.job_id}:{row.attempt}"
            self.event_store.record_publication_intent(
                self.run_id,
                row.job_id,
                row.claim_token,
                {"publication_id": publication_id},
            )
        try:
            status = self.commands.publish(
                self.args(
                    target=self.target_name,
                    run=self.run_id,
                    publication_id=publication_id,
                ),
                self.runtime,
            )
        finally:
            # Recorded however `publish` left, because the postcondition tells the two halves apart by
            # it. The durability gate leaves by `SystemExit`, and on that path an assignment after the
            # call never runs: the page would read as missing for a run whose page was written, and the
            # operator would be sent to fix the reports tree instead of the snapshot that failed.
            self.facts.run_report_published = os.path.isfile(
                report_tree.run_index(self.layout.reports_dir, self.run_id)
            )
        return status

    def skill_growth_apply(self):
        """Land what this run's audit accepted, and record which of the two outcomes happened.

        `land` answers both with a result: a run or a tree that may not be written now comes back
        with `skipped_reason` and the proposal preserved. Only a fault leaves by raising, and a fault
        is this stage failing — which is what keeps a broken commit from reading like a landed one.
        """
        result = skill_updates_mod.land(layout=self.layout, run_id=self.run_id, event=self._event)
        self.facts.skill_growth = (
            SkillGrowthOutcome.PRESERVED if result.skipped_reason else SkillGrowthOutcome.APPLIED)
        return 0

    def _add_scenario_handlers(self, callables):
        if self.scenario is None:
            return
        declared_handlers = self.scenario.handlers()
        if not isinstance(declared_handlers, Mapping):
            raise ValueError(
                f"scenario {self.scenario.scenario_type!r} handlers() must return a mapping"
            )
        integration_context = kernel_mod.json_file_or_default(
            run_folder.integration_context_file(self.layout.runs_dir, self.run_id), {}
        )
        context = self.commands.scenario_context(
            self.runtime,
            run_id=self.run_id,
            integration_context=(
                integration_context if isinstance(integration_context, dict) else {}
            ),
            event=self._event,
        )
        for handler_id, scenario_handler in declared_handlers.items():
            if not handler_id or not callable(scenario_handler):
                raise ValueError(
                    f"scenario {self.scenario.scenario_type!r} handler "
                    f"{handler_id!r} is not callable"
                )
            callables[handlers_mod.scenario_callable(handler_id)] = (
                lambda handler=scenario_handler: handler(
                    self.spec, context=context, run_id=self.run_id
                )
            )

    def _wrap(self, callables):
        wrapped = {}
        for name, operation in callables.items():
            if name == workflow_engine_mod.ANNOUNCE_PHASE:
                wrapped[name] = (
                    lambda phase, function=operation: workflow_application_mod.run_operator(
                        self.event_store,
                        self.run_id,
                        self.current_phase(),
                        "phase announcement",
                        lambda: function(phase),
                    )
                )
            else:
                wrapped[name] = (
                    lambda function=operation, operator_name=name: workflow_application_mod.run_operator(
                        self.event_store,
                        self.run_id,
                        self.current_phase(),
                        operator_name,
                        function,
                    )
                )
        return wrapped


def _file_identity(path):
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return stat.st_ino, stat.st_mtime_ns, stat.st_size
