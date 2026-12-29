"""Terminal workflow finalization and durable outcome publication."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from dastlib import aist_export as aist_export_mod, kernel as kernel_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.domain.queue_control_models import mutations_frozen
from dastlib.domain.run_phases import RunPhase
from dastlib.domain.workflow_models import (
    EventLevel,
    FinalizationRecord,
    JobSettlement,
    JobStatus,
    LaunchMode,
    OperatorClassification,
    OperatorImpact,
    SettlementOutcome,
    UnrecoverablePolicy,
    WorkflowOperation,
)
from dastlib.findings.aist_models import ReportValidation
from dastlib.observability import token_usage as token_usage_mod
from dastlib.run import (
    host_release as host_release_mod,
    operator_actions as operator_actions_mod,
    plan_state as plan_state_mod,
)
from dastlib.store import sync_runtime as sync_runtime_mod
from dastlib.workflow import (
    completion as completion_mod,
    engine as workflow_engine_mod,
    handlers as handlers_mod,
    stage_facts as stage_facts_mod,
)


@dataclass(frozen=True, slots=True)
class FinalizationServices:
    """Application-owned seams used by terminal finalization."""

    store_factory: Callable[..., Any]
    run_operator: Callable[..., Any]
    event: Callable[..., None]
    refused: type[RuntimeError]


@dataclass(slots=True)
class ReportState:
    """Facts derived from the terminal report and run artifacts."""

    report: dict[str, Any] | None
    validation: ReportValidation
    audit_done: bool
    audit_state: plan_models_mod.AuditState
    teardown_complete: bool
    has_results: bool
    findings_complete: bool

    @property
    def metadata(self) -> aist_export_mod.RunMetadata | None:
        """The report's run metadata, `None` when there is no report or its metadata cannot be read."""
        try:
            return aist_export_mod.RunMetadata.of_report(self.report)
        except ValueError:
            return None

    @property
    def recorded_quality(self) -> str:
        """The delivery quality the report already states, blank while it states none or there is no report."""
        metadata = self.metadata
        return (metadata.delivery_quality or "") if metadata else ""


class TerminalStageStatus(StrEnum):
    """What became of one stage on the finalizer's single pass over the terminal operations."""

    COMPLETED = "completed"
    FAILED = "failed"
    HELD = "held"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class TerminalStageOutcome:
    """What one terminal stage did, as the finalizer's later steps read it.

    `ok` is derived rather than stored: it is true of exactly one status, and a carrier able to hold
    `held` beside a true `ok` would let a stage that never ran count as a met postcondition.
    """

    status: TerminalStageStatus
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status is TerminalStageStatus.COMPLETED

    @property
    def attempted(self) -> bool:
        """Whether the stage settled on an outcome of its own. A stage the finalizer was refused is
        reported held or uncertain, not failed, and owes an operator a decision rather than a repair."""
        return self.status in (TerminalStageStatus.COMPLETED, TerminalStageStatus.FAILED)


def terminal_stage(store, run_id, handler_id, function, facts):
    """Execute one finalizer stage without creating agent repair work.

    This path runs once, so a stage's retry delay has no later tick to lift it and does not apply
    here. A stage `run_stage` never attempted is reported as held — uncertain when its restart policy
    reserves the decision for a person — because a stage that never ran did not fail.
    """
    handler = dataclasses.replace(
        handlers_mod.HANDLERS_BY_ID[handler_id], failure_work=None, honours_retry_delay=False
    )
    performed = []
    try:
        decision = workflow_engine_mod.run_stage(
            store,
            run_id,
            handler,
            store.now(),
            {handler.callable_name: function},
            facts,
            performed,
            mode=LaunchMode.UNATTENDED,
            load_spec=None,
        )
    except workflow_engine_mod.StageFailed:
        decision = None
    if performed:
        outcome = handlers_mod.HandlerOutcome.from_performed_row(performed[-1])
        return TerminalStageOutcome(
            status=TerminalStageStatus.COMPLETED if outcome.ok else TerminalStageStatus.FAILED,
            detail=outcome.detail,
        )
    row = next((value for value in store.ledger(run_id).jobs if value.job_id == handler_id), None)
    if row is not None and row.status == JobStatus.COMPLETED:
        return TerminalStageOutcome(status=TerminalStageStatus.COMPLETED, detail="already completed")
    holding = "; ".join(tuple(getattr(decision, "reasons", ()) or ()))
    if not holding:
        return TerminalStageOutcome(status=TerminalStageStatus.FAILED, detail="stage did not settle")
    return TerminalStageOutcome(
        status=(
            TerminalStageStatus.UNCERTAIN if row is not None and row.restart_blocked else TerminalStageStatus.HELD
        ),
        detail=f"not attempted: {holding}",
    )


def recover_terminal_publication(runtime, store, run_id):
    """Settle an interrupted publication only when its durable tag proves completion."""
    row = next((job for job in store.ledger(run_id).jobs if job.job_id == handlers_mod.PUBLISH_HANDLER_ID), None)
    if row is None:
        return None
    intent = store.publication_intent(run_id, row.job_id)
    if intent is None or row.status == JobStatus.COMPLETED:
        return None
    if row.status in {JobStatus.RUNNING, JobStatus.FAILED}:
        if sync_runtime_mod.durable_push_required():
            recorded, _detail = sync_runtime_mod.publication_recorded(runtime.settings, intent["publication_id"])
        else:
            recorded = False
        if recorded is None:
            return None
        if recorded is False:
            # A publication that spent its retry bound is a person's; returning it would publish again.
            if not row.spent_its_bound:
                store.requeue(
                    run_id,
                    row.job_id,
                    claim_token=row.claim_token if row.status == JobStatus.RUNNING else "",
                )
            return None
        if row.status == JobStatus.FAILED:
            store.requeue(run_id, row.job_id)
            row = store.claim(run_id, "workflow-engine", job_id=row.job_id)
        store.complete(
            run_id,
            row.job_id,
            row.claim_token,
            JobSettlement(
                outcome=SettlementOutcome.SETTLED,
                outputs=[handlers_mod.HANDLERS_BY_ID[handlers_mod.PUBLISH_HANDLER_ID].postcondition_output],
                ok=True,
                detail="durable repository contains the exact publication tag",
            ),
        )
    return None


def superseded_outcomes(runs_dir, run_id):
    """Return earlier terminal outcomes in durable order."""
    state = plan_models_mod.RunState.model_validate(
        kernel_mod.json_file_or_default(run_folder.run_state_file(runs_dir, run_id), {})
    )
    return [row.model_dump(by_alias=True, exclude_unset=True) for row in state.superseded_outcomes]


def run_has_outgrown_verdict(store, run_id, recorded):
    """Whether work completed since a non-success verdict was filed has made the run complete.

    A run is refiled as what it became once: the refiling is itself filed, so only work completed after
    the last filing can outgrow it again. Ordered by the ledger's own events, not by clocks, because the
    verdict and the work that outgrows it can land within one second. A run whose ledger records no
    filing is judged by its completion alone.
    """
    if recorded is plan_models_mod.DastRunState.SUCCEEDED:
        return False
    events = store.ledger(run_id).events
    filed = max((index for index, event in enumerate(events) if event.operation == WorkflowOperation.RUN_FILED),
                default=None)
    if filed is not None and not any(event.operation == WorkflowOperation.COMPLETED for event in events[filed + 1:]):
        return False
    return bool(store.status(run_id).completion.complete)


#: How each terminal stage outcome reaches the operator's event stream. A stage held or left
#: uncertain is a warning: the run owes a person something, but this pass did not fail it.
_STAGE_EVENTS = {
    TerminalStageStatus.COMPLETED: (WorkflowOperation.STAGE_COMPLETED, EventLevel.INFO),
    TerminalStageStatus.FAILED: (WorkflowOperation.STAGE_FAILED, EventLevel.ERROR),
    TerminalStageStatus.HELD: (WorkflowOperation.STAGE_DEGRADED, EventLevel.WARN),
    TerminalStageStatus.UNCERTAIN: (WorkflowOperation.STAGE_DEGRADED, EventLevel.WARN),
}


class TerminalOperationKey(StrEnum):
    """The operations the finalizer performs, and the keys their outcomes are published under."""

    COVERAGE = "coverage"
    ENVELOPE = "envelope"
    AUDIT = "audit"
    TEARDOWN = "teardown"
    DURABILITY = "durability"
    SKILL_GROWTH = "skill-growth"


#: Local spellings, so the table below reads as the rows it is rather than as the module path repeated
#: twice per row.
_IMPACT = operator_actions_mod.OperatorImpact
_CLASSIFICATION = operator_actions_mod.OperatorClassification
_UNAFFECTED = UnrecoverablePolicy.UNAFFECTED


@dataclass(frozen=True, slots=True)
class TerminalOperation:
    """One operation the finalizer performs on its way out, and how its shortfall reaches an operator."""

    key: TerminalOperationKey
    handler_id: str
    label: str
    impact: operator_actions_mod.OperatorImpact
    classification: operator_actions_mod.OperatorClassification = (
        operator_actions_mod.OperatorClassification.ENGINE_DEFECT
    )


#: Every operation the finalizer performs, in lifecycle order. One row each, so the impact and the
#: classification an issue carries are read off the operation rather than from a table keyed on its name.
#: `DURABILITY` is published after the terminal metadata is written, so it is driven by `_publish`
#: rather than by the prepublication loop — but it is declared here, because an operation the map holds
#: and the table does not is a key no reader can resolve.
TERMINAL_OPERATIONS = {
    operation.key: operation
    for operation in (
        TerminalOperation(
            TerminalOperationKey.COVERAGE, handlers_mod.COVERAGE_HANDLER_ID, "record coverage", _IMPACT.COVERAGE),
        TerminalOperation(
            TerminalOperationKey.ENVELOPE, handlers_mod.EXPORT_HANDLER_ID, "assemble the AIST findings envelope",
            _IMPACT.FINDINGS),
        TerminalOperation(
            TerminalOperationKey.AUDIT, handlers_mod.AUDIT_HANDLER_ID, "audit accumulated evidence and findings",
            _IMPACT.AUDIT),
        TerminalOperation(
            TerminalOperationKey.TEARDOWN, handlers_mod.TEARDOWN_HANDLER_ID, "release cleanup and connection resources",
            _IMPACT.CLEANUP, _CLASSIFICATION.TEARDOWN),
        TerminalOperation(
            TerminalOperationKey.DURABILITY, handlers_mod.PUBLISH_HANDLER_ID,
            "publish terminal run tree", _IMPACT.DELIVERY, _CLASSIFICATION.DELIVERY),
        TerminalOperation(
            TerminalOperationKey.SKILL_GROWTH, handlers_mod.SKILL_GROWTH_HANDLER_ID,
            "land the skill growth this run's audit accepted", _IMPACT.NONE),
    )
}
PREPUBLICATION_OPERATIONS = tuple(
    TERMINAL_OPERATIONS[key] for key in (
        TerminalOperationKey.COVERAGE,
        TerminalOperationKey.ENVELOPE,
        TerminalOperationKey.AUDIT,
        TerminalOperationKey.TEARDOWN,
    )
)


@dataclass
class RunFinalizer:
    """Coordinate terminal stages and publish one durable business outcome."""

    runtime: Any
    run_id: str
    callables: Mapping[str, Callable[[], Any]]
    facts: stage_facts_mod.StageFacts
    stopped: bool
    services: FinalizationServices
    store: Any = field(init=False)
    operations: dict[TerminalOperationKey, TerminalStageOutcome] = field(init=False, default_factory=dict)
    operator_actions_persisted: bool = field(init=False, default=True)

    @property
    def runs_dir(self):
        return self.runtime.layout.runs_dir

    def finalize(self):
        """Run terminal operations in lifecycle order and settle the run."""
        self._require_run()
        self.store = self.services.store_factory(self.runtime, self.run_id, validate_authority=False)
        existing = self._existing_outcome()
        if existing is not None:
            return existing

        recover_terminal_publication(self.runtime, self.store, self.run_id)
        self._run_prepublication_operations()
        report_state = self._read_report_state()
        self._record_findings_gap(report_state)

        preliminary_issues = self._read_terminal_issues()
        preliminary_summary = self._operator_summary()
        preliminary_status = self._terminal_status(
            report_state,
            issues=preliminary_issues,
            durability_complete=True,  # not performed yet; the final status judges it
        )
        self._write_terminal_metadata(report_state, preliminary_status, preliminary_summary)
        self._publish()
        # After the publish, because the corpus may only grow from a run whose own reports reached
        # their durable destination — which is the condition `land` reads, and which nothing before
        # this point can satisfy. Its handler declares the run unaffected by it, so a fault of its own
        # is neither required work that failed nor an operator action, and the terminal status stays
        # the verdict on the run's own work.
        self._run_operation(
            TERMINAL_OPERATIONS[TerminalOperationKey.SKILL_GROWTH],
            self._stage_callable(handlers_mod.SKILL_GROWTH_HANDLER_ID))

        final_issues = self._read_terminal_issues()
        final_summary = self._operator_summary()
        final_status = self._terminal_status(
            report_state,
            issues=final_issues,
            durability_complete=self.operations[TerminalOperationKey.DURABILITY].ok,
        )
        self._write_terminal_metadata(report_state, final_status, final_summary)
        return self._settle(report_state, final_status, final_issues)

    def _require_run(self):
        if not os.path.isdir(run_folder.run_dir(self.runs_dir, self.run_id)):
            raise self.services.refused(f"run {self.run_id!r} does not exist", exit_code=3)

    def _existing_outcome(self):
        existing_state = kernel_mod.json_file_or_default(run_folder.run_state_file(self.runs_dir, self.run_id), {})
        if not isinstance(existing_state, dict) or existing_state.get("terminal_outcome") is None:
            return None
        existing_status, existing_terminal = plan_state_mod.read_terminal_outcome(self.runs_dir, self.run_id)
        if run_has_outgrown_verdict(self.store, self.run_id, existing_status):
            return None
        return self._record(existing_status.value, existing_terminal, {})

    def _record_terminal_issue(self, action):
        try:
            return self.store.record_operator_issue(self.run_id, action, phase=RunPhase.TEARDOWN)
        except Exception as error:
            self.operator_actions_persisted = False
            with contextlib.suppress(Exception):
                self.store.record_event(
                    self.run_id,
                    WorkflowOperation.TERMINAL_ISSUE_STORAGE_FAILED,
                    f"operator action could not be persisted: {type(error).__name__}",
                    level=EventLevel.ERROR,
                    phase=RunPhase.TEARDOWN,
                    once=True,
                )
            return None

    def _read_terminal_issues(self):
        try:
            return operator_actions_mod.records(self.runs_dir, self.run_id)
        except Exception as error:
            self.operator_actions_persisted = False
            with contextlib.suppress(Exception):
                self.store.record_event(
                    self.run_id,
                    WorkflowOperation.TERMINAL_ISSUE_STORAGE_FAILED,
                    f"operator actions could not be read: {type(error).__name__}",
                    level=EventLevel.ERROR,
                    phase=RunPhase.TEARDOWN,
                    once=True,
                )
            return ()

    def _operator_summary(self):
        try:
            summary = operator_actions_mod.compact_summary(self.runs_dir, self.run_id)
        except Exception:
            self.operator_actions_persisted = False
            summary = {}
        if self.operator_actions_persisted:
            return summary
        rows = list(summary.get("operator_actions") or ())
        stored_total = int(summary.get("operator_actions_total") or len(rows))
        return {
            "operator_actions": rows,
            "operator_actions_total": max(stored_total + 1, 1),
            "operator_actions_truncated": True,
            "operator_actions_persisted": False,
        }

    def _stage_callable(self, handler_id):
        """The run's callable for one stage, named by the handler that declares it.

        One traversal for every path that needs it, so a renamed stage callable moves the handler and
        all of them together, and an undeclared handler id raises here rather than at whichever of the
        finalizer's methods happens to reach it.
        """
        return self.callables[handlers_mod.HANDLERS_BY_ID[handler_id].callable_name]

    def _teardown(self):
        """Release the host on a terminal path while preserving cleanup failure, a raised one included."""
        released_by_stage = False
        try:
            status = self._stage_callable(TERMINAL_OPERATIONS[TerminalOperationKey.TEARDOWN].handler_id)()
            released_by_stage = status in (None, 0)
        finally:
            if not released_by_stage:
                host_release_mod.release_host(
                    self.runs_dir,
                    self.run_id,
                    services_dir=self.runtime.layout.run_services_dir,
                    event=lambda operation, message: self.store.record_event(
                        self.run_id, operation, message, phase=RunPhase.TEARDOWN,
                    ),
                )
        if released_by_stage:
            return status
        # `release_host` composes the services, the connection and the verified cleanup, and persists the
        # answer as the artifact's own `ok`. Recomputing it here from the same file is a second place for
        # them to be combined, and the one that drifts is the terminal verdict.
        released = host_release_mod.settled(self.runs_dir, self.run_id)
        self.facts.teardown_complete = released
        return 0 if released else 4

    def _run_prepublication_operations(self):
        for operation in PREPUBLICATION_OPERATIONS:
            if operation.key is TerminalOperationKey.COVERAGE and not self.facts.owes_coverage:
                continue
            self._run_operation(operation, self._operation_callable(operation))

    def _operation_callable(self, operation):
        """The callable for one terminal operation, which is the stage's own but for one override:
        `teardown`, which the finalizer wraps to release the host.
        """
        if operation.key is TerminalOperationKey.TEARDOWN:
            return self._teardown
        return self._stage_callable(operation.handler_id)

    def _run_operation(self, operation, function):
        key, handler_id, label = operation.key, operation.handler_id, operation.label
        self.services.event(
            self.store,
            self.run_id,
            WorkflowOperation.STAGE_STARTED,
            f"Terminal finalization · {label} started",
            phase=RunPhase.AUDIT,
        )
        started_at = time.monotonic()
        self.operations[key] = terminal_stage(
            self.store,
            self.run_id,
            handler_id,
            lambda: self.services.run_operator(
                self.store,
                self.run_id,
                handlers_mod.HANDLERS_BY_ID[handler_id].phase,
                label,
                function,
            ),
            self.facts,
        )
        outcome = self.operations[key]
        event_name, level = _STAGE_EVENTS[outcome.status]
        self.services.event(
            self.store,
            self.run_id,
            event_name,
            f"Terminal finalization · {label} {'completed' if outcome.ok else outcome.detail}",
            level=level,
            phase=RunPhase.AUDIT,
            duration_ms=max(int((time.monotonic() - started_at) * 1000), 1),
        )
        if outcome.ok or handlers_mod.HANDLERS_BY_ID[handler_id].on_unrecoverable is _UNAFFECTED:
            # The handler already states whether the run depends on this stage, and both consequences
            # follow from that one statement: the row is not required work, and the fault raises no
            # operator action. Reading it here is what keeps the two from being decided separately.
            return
        self._record_terminal_issue(
            operator_actions_mod.OperatorAction(
                classification=(
                    operation.classification if outcome.attempted else _CLASSIFICATION.AUTHORITY_REQUIRED
                ),
                impact=operation.impact,
                action_summary=(
                    f"Review and resolve the failed terminal {label} operation"
                    if outcome.attempted
                    else f"Decide what the terminal {label} operation still owes, which the finalizer may not"
                ),
                error=outcome.detail or f"{label} did not complete",
                phase=handlers_mod.HANDLERS_BY_ID[handler_id].phase,
                stage=handler_id,
                authority_boundary=("The finalizer cannot invent evidence or repeat an uncertain external effect"),
            )
        )

    def _read_report_state(self):
        state_payload = kernel_mod.json_file_or_default(run_folder.run_state_file(self.runs_dir, self.run_id), {})
        audit_done = isinstance(state_payload, dict) and state_payload.get("audit_done") is True
        audit = self.operations[TerminalOperationKey.AUDIT]
        # `attempted`, not `ok`: a stage the finalizer was refused did not fail, and "incomplete" is the
        # state this field already has for work that did not happen. Published in the terminal outcome and
        # in the AIST envelope, so saying "failed" here reinstates the invented failure through the report.
        states = plan_models_mod.AuditState
        audit_state = (states.COMPLETE if audit_done
                       else states.FAILED if audit.attempted and not audit.ok else states.INCOMPLETE)
        # The teardown artifact owns this question. `self.facts.teardown_complete` only mirrors it when
        # the stage ran on this pass, and defaults to False when it did not — so the two are not
        # interchangeable and the artifact is the one that answers for the run.
        teardown_complete = host_release_mod.settled(self.runs_dir, self.run_id)
        report_path = run_folder.run_file(self.runs_dir, self.run_id, aist_export_mod.REPORT_FILENAME)
        report = kernel_mod.json_file_or_default(report_path, None)
        validation = aist_export_mod.validate_report(report)
        has_results = aist_export_mod.carries_results(report) and validation.schema_valid
        findings_complete = validation.findings_complete and self.operations[TerminalOperationKey.ENVELOPE].ok
        return ReportState(
            report=report if isinstance(report, dict) else None,
            validation=validation,
            audit_done=audit_done,
            audit_state=audit_state,
            teardown_complete=teardown_complete,
            has_results=has_results,
            findings_complete=findings_complete,
        )

    def _record_findings_gap(self, state):
        if state.findings_complete or state.report is None:
            return
        metadata = state.metadata
        excluded = metadata.excluded_findings_total if metadata else None
        self._record_terminal_issue(
            operator_actions_mod.OperatorAction(
                classification=OperatorClassification.ENGINE_DEFECT,
                impact=OperatorImpact.FINDINGS,
                action_summary="Package and re-deliver the findings this run's envelope excluded",
                error=(
                    f"{excluded} finding(s) the run recorded are absent from the integration envelope"
                    if excluded
                    else "the integration envelope is short of the findings the run recorded"
                ),
                phase=RunPhase.AUDIT,
                stage=handlers_mod.EXPORT_HANDLER_ID,
                authority_boundary="The finalizer cannot author a finding the run did not package",
            )
        )

    def _terminal_status(self, state, *, issues, durability_complete):
        terminal_postconditions_complete = (
            state.validation.schema_valid
            and state.findings_complete
            and state.audit_done
            and state.teardown_complete
            and self.operator_actions_persisted
            and durability_complete
        )
        return completion_mod.terminal_state(
            self.store.status(self.run_id).completion,
            stopped=self.stopped,
            has_partial_results=state.has_results,
            degraded=bool(issues),
            terminal_postconditions_complete=terminal_postconditions_complete,
        ).value

    def _write_terminal_metadata(self, state, status, operator_summary):
        if state.report is None:
            return
        # Every session has ended here, the closing phase's included, before the report is published; the run
        # is over by the status being filed, before the lifecycle records it. Spend that cannot be read is
        # published as none rather than failing the filing.
        try:
            token_usage = aist_export_mod.published_token_usage(
                self.runs_dir, self.run_id, run_over=mutations_frozen(status),
            )
        except Exception as error:
            print(f"workflow-finalize: token usage not published: {type(error).__name__}: {error}", file=sys.stderr)
            token_usage = {}
        state.report = aist_export_mod.with_terminal_metadata(
            state.report,
            delivery_quality=self._quality(status, state.recorded_quality),
            audit_state=state.audit_state,
            findings_complete=state.findings_complete,
            operator_summary=operator_summary,
            token_usage=token_usage,
        )
        aist_export_mod.write_report(self.runs_dir, self.run_id, state.report)

    def _publish(self):
        operation = TERMINAL_OPERATIONS[TerminalOperationKey.DURABILITY]
        self.operations[operation.key] = terminal_stage(
            self.store,
            self.run_id,
            operation.handler_id,
            lambda: self.services.run_operator(
                self.store,
                self.run_id,
                handlers_mod.HANDLERS_BY_ID[operation.handler_id].phase,
                operation.label,
                self._stage_callable(operation.handler_id),
            ),
            self.facts,
        )
        if self.operations[operation.key].ok:
            return
        self._record_terminal_issue(
            operator_actions_mod.OperatorAction(
                classification=operation.classification,
                impact=operation.impact,
                action_summary="Verify the durable destination and publish the finalized run if needed",
                error=(
                    self.operations[operation.key].detail or "terminal durability did not complete"
                ),
                phase=handlers_mod.HANDLERS_BY_ID[operation.handler_id].phase,
                stage=operation.handler_id,
                authority_boundary="An uncertain non-repeatable publish cannot be retried autonomously",
            )
        )

    @classmethod
    def _quality(cls, status, recorded=""):
        """The delivery this run publishes: `DeliveryQuality` owns both halves of the rule, so the
        vocabulary, its weakest-first order and what a status implies are stated once."""
        quality = plan_models_mod.DeliveryQuality
        return quality.weaker_of(quality.for_status(status), recorded).value

    def _settle(self, state, status, issues):
        terminal = plan_models_mod.TerminalOutcome(
            delivery_quality=self._quality(status, state.recorded_quality),
            audit_state=state.audit_state,
            source_verified=state.audit_done,
            findings_complete=state.findings_complete,
            report_ref=aist_export_mod.REPORT_FILENAME if state.report is not None else "",
            teardown_state=plan_models_mod.TeardownState.of(state.teardown_complete),
            operator_action_ids=[str(row.get("issue_id") or "") for row in issues if row.get("issue_id")],
            finalized_at=kernel_mod.now_iso(),
        )
        plan_state_mod.settle_completed_run(self.runs_dir, self.run_id, status=status, outcome=terminal)
        self.store.record_event(
            self.run_id, WorkflowOperation.RUN_FILED, f"run filed as {status}", phase=RunPhase.TEARDOWN,
        )
        # Once the run is filed, nothing samples it again, so the queue's token figures are taken once more, as
        # of a run that is over. A failed sample costs those figures, never the filing; it is reported on
        # stderr, because stdout carries this command's record.
        try:
            token_usage_mod.write(self.runs_dir, self.run_id)
        except Exception as error:
            print(f"workflow-finalize: token usage not refreshed: {type(error).__name__}: {error}", file=sys.stderr)
        return self._record(
            status,
            terminal,
            {key: dataclasses.asdict(value) | {"ok": value.ok} for key, value in self.operations.items()},
        )

    def _record(self, status, terminal, operations):
        """What `workflow-finalize` publishes, built here for both the run this call settled and the
        run it found already settled — one place the published keys are named."""
        return FinalizationRecord(
            run_id=self.run_id,
            status=status,
            terminal_outcome=terminal.model_dump(by_alias=True, exclude_unset=True),
            superseded_outcomes=superseded_outcomes(self.runs_dir, self.run_id),
            operations=operations,
        ).model_dump(mode="json")


def finalize_run(runtime, run_id, *, callables, facts, stopped, services):
    """Finalize a run through the application-provided composition seams."""
    return RunFinalizer(
        runtime=runtime,
        run_id=run_id,
        callables=callables,
        facts=facts,
        stopped=stopped,
        services=services,
    ).finalize()
