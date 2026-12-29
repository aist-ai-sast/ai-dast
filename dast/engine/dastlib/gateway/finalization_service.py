"""Settle a finished run: validate the engine's terminal artifacts and record what an integrator reads."""

from __future__ import annotations

import functools
import json
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

from dastlib import aist_export as aist_export_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.findings import check_publication
from dastlib.gateway import run_records as run_records_mod, supervisor as supervisor_mod
from dastlib.gateway.stand_resolution import StandResolution, UnselectedStand
from dastlib.gateway.supervisor_stream import ProcessExit
from dastlib.integration_contract import (
    ContractErrorCode,
    DastContractError,
    DastRunState,
    DastTerminalResult,
    DastTriggerResolution,
    RunEventCode,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import plan_state as plan_state_mod
from dastlib.stand_selection import StandSelection, ranked_selection

if TYPE_CHECKING:
    from dastlib.gateway.admission import AdmissionRuntime

MAX_REPORT_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class TerminalProjection:
    """What the gateway records of a run that ended."""

    state: DastRunState
    report: dict
    selection: dict
    source_commits: dict
    trigger_resolution: DastTriggerResolution | None
    source_verified: bool
    error_code: ContractErrorCode | None = None
    failure: str = ""


def read_report(
    runtime,
    run_id,
    *,
    expected_source_commits=None,
    terminal_status="",
    source_verified=False,
):
    runs_dir = runtime.layout.runs_dir
    path = run_folder.run_file(runs_dir, run_id, aist_export_mod.REPORT_FILENAME)
    if not os.path.exists(path):
        raise DastContractError(ContractErrorCode.REPORT_MISSING, "validated report is missing")
    if os.path.getsize(path) > MAX_REPORT_BYTES:
        raise DastContractError(ContractErrorCode.RESPONSE_TOO_LARGE, "report exceeds size limit")
    try:
        with open(path, encoding="utf-8") as handle:
            report = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise DastContractError(ContractErrorCode.REPORT_INVALID, "report is not valid JSON") from exc
    if aist_export_mod.envelope_findings(report) is None:
        raise DastContractError(ContractErrorCode.REPORT_INVALID, "report envelope is invalid")
    metadata = report.get("dast_run_metadata")
    if not isinstance(metadata, dict):
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "report audit metadata is missing")
    source_commits = metadata.get("source_commits")
    # expected_source_commits is None for dynamic runs (no gateway-side pre-selection to compare
    # against — the scan session resolved the stand live and its own source-pin gate asserted it).
    if expected_source_commits is not None:
        # Both sides on the basis that travels. A report publishes the declared repository keys only,
        # so a stand pinning a repository the integration does not declare would mismatch on a
        # difference the report cannot express — failing a run whose selected commits never moved.
        declared = aist_export_mod.declared_repository_keys(runs_dir, run_id)
        expected = (
            aist_export_mod.RunMetadata(
                run_id=run_id, source_commits=expected_source_commits
            ).published_source_commits(declared)
            if declared
            else expected_source_commits
        )
        if source_commits != expected:
            raise DastContractError(
                ContractErrorCode.SOURCE_DRIFT, "report source commits do not match selected stand"
            )
    validation = aist_export_mod.validate_report(
        report, terminal_status=terminal_status, source_verified=source_verified
    )
    if not validation.valid:
        raise DastContractError(
            ContractErrorCode.REPORT_INVALID,
            "report quality is invalid: " + "; ".join(validation.errors),
        )
    state_path = run_folder.run_state_file(runs_dir, run_id)
    try:
        with open(state_path, encoding="utf-8") as handle:
            run_state = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "run audit state is missing") from exc
    if not terminal_status and run_state.get("audit_done") is not True:
        raise DastContractError(ContractErrorCode.AUDIT_INCOMPLETE, "run audit is incomplete")
    return report


def terminal_message(runtime, run_id, state, report, failure):
    """Render terminal outcome, failure, verdict tally, and how many findings or re-test answers were delivered."""
    tally = check_publication.projected_recorded_results(runtime.layout.runs_dir, run_id).counts_by_status()
    parts = [f"run {state.value}"]
    if failure:
        parts.append(failure)
    if tally:
        parts.append("verdicts " + ", ".join(f"{count} {status}" for status, count in sorted(tally.items())))
    delivered = len(aist_export_mod.envelope_findings(report) or ())
    answered = report.get("retests")
    if answered is None:
        parts.append(f"{delivered} finding{'' if delivered == 1 else 's'} reported")
    else:
        parts.append(f"{len(answered)} re-test{'' if len(answered) == 1 else 's'} answered")
    return " — ".join(parts)


@dataclass(frozen=True, slots=True)
class RunFinalization:
    """One started run and the selection it was started with, waiting for its process to end."""

    runtime: AdmissionRuntime
    run_id: str
    correlation_id: str
    target_id: str
    selection: StandSelection | UnselectedStand

    @classmethod
    def of_stored_run(cls, runtime, run_id) -> RunFinalization | None:
        """The finalization a previous worker's start installed, rebuilt from the run's row. None for a run
        with no stored selection, which then settles to the lifecycle its engine recorded."""
        row = run_records_mod.run_snapshot(runtime, run_id)
        if row is None or not row["selection_json"]:
            return None
        record = json.loads(row["selection_json"])
        selection = UnselectedStand.from_wire(record) or StandSelection.from_wire(
            record,
            source_commits=json.loads(row["source_commits_before_json"]) if row["source_commits_before_json"] else {},
            trigger_resolution=run_records_mod.trigger_resolution_from_json(row["trigger_resolution_json"]),
        )
        return cls(runtime, run_id, row["correlation_id"], row["target"], selection)

    def settle(self, process_status: ProcessExit) -> DastRunState:
        """Finalize without raising to the supervisor; an unexpected failure is recorded as the run's own."""
        try:
            return self.finalize(process_status)
        except Exception as error:
            run_records_mod.fail_run(self.runtime, self.run_id, self.correlation_id, error, release_capacity=False)
            return DastRunState.FAILED

    def finalize(self, process_status: ProcessExit) -> DastRunState:
        """Persist one projected engine-owned terminal decision."""
        projection = self._projection(process_status)
        result = DastTerminalResult(
            run_id=self.run_id,
            status=projection.state,
            selection=projection.selection,
            source_commits=projection.source_commits,
            report=projection.report,
            trigger_resolution=projection.trigger_resolution,
            audit={
                "correlation_id": self.correlation_id,
                "source_verified": projection.source_verified,
            },
        )
        run_records_mod.set_state(
            self.runtime,
            self.run_id,
            self.correlation_id,
            projection.state,
            code=projection.error_code.value if projection.error_code else RunEventCode.RUN_TERMINAL.value,
            message=terminal_message(
                self.runtime, self.run_id, projection.state, projection.report, projection.failure),
            source_commits_after_json=json.dumps(projection.source_commits, sort_keys=True),
            terminal_result_json=json.dumps(result.to_wire(), sort_keys=True),
            error_code=projection.error_code.value if projection.error_code else None,
            error_detail=projection.failure if projection.error_code else None,
        )
        return projection.state

    @property
    def _ranked(self) -> StandSelection | None:
        """The stand the gateway ranked before launch, whose commits the report has to match."""
        return self.selection if isinstance(self.selection, StandSelection) else None

    def _projection(self, process_status) -> TerminalProjection:
        """Validate engine outcome and report data without publishing gateway state."""
        ranked = self._ranked
        trigger_resolution = ranked.trigger_resolution if ranked else None
        try:
            state, outcome = self._terminal_outcome()
            report = self._terminal_report(state, outcome)
            source_commits, selection = self._sources(report, source_verified=outcome.source_verified)
            if ranked and outcome.source_verified:
                self._refuse_drift(ranked)
        except DastContractError as error:
            return TerminalProjection(
                DastRunState.FAILED,
                {"findings": []},
                self.selection.to_wire(),
                ranked.winner.source_commits if ranked else {},
                trigger_resolution,
                source_verified=False,
                error_code=error.code,
                failure=error.message,
            )
        ended = process_status in {ProcessExit.FINISHED, ProcessExit.STOPPED}
        return TerminalProjection(
            state,
            report,
            selection,
            source_commits,
            trigger_resolution,
            source_verified=outcome.source_verified,
            failure="" if ended else
            f"process ended as {process_status}; engine finalized the run as {state.value}",
        )

    def _terminal_outcome(self):
        try:
            return plan_state_mod.read_terminal_outcome(self.runtime.layout.runs_dir, self.run_id)
        except (OSError, ValueError) as error:
            raise DastContractError(ContractErrorCode.INTERNAL_ERROR, str(error)) from error

    def _terminal_report(self, state, outcome):
        # An importable outcome that names no report is refused by `TerminalOutcome.validate_for`, on the
        # write as well as on this read, so an outcome without one delivers nothing.
        if not outcome.report_ref:
            return {"findings": []}
        report = read_report(
            self.runtime,
            self.run_id,
            expected_source_commits=self._ranked.winner.source_commits if self._ranked else None,
            terminal_status=state.value,
            source_verified=outcome.source_verified,
        )
        # Both halves read the group from its one declaration, so a field added to it is compared by
        # both sides. The envelope's half stays a mapping read: an older envelope would fail model
        # validation with a `ValidationError`, which `_projection` does not catch.
        metadata = report.get("dast_run_metadata") or {}
        published = tuple(metadata.get(field) for field in plan_models_mod.QUALITY_FIELDS)
        if published != outcome.quality():
            raise DastContractError(
                ContractErrorCode.INTERNAL_ERROR,
                "engine outcome and report quality metadata disagree",
            )
        return report

    def _sources(self, report, *, source_verified) -> tuple[dict, dict]:
        """The commits the run tested and the selection record, with a stand resolved live read from its report."""
        selection = self.selection.to_wire()
        if self._ranked:
            return self._ranked.winner.source_commits, selection
        if self.selection.resolution is StandResolution.NONE:
            return {}, selection
        metadata = report.get("dast_run_metadata") or {}
        reported = metadata.get("source_commits")
        if source_verified and not isinstance(reported, dict):
            raise DastContractError(
                ContractErrorCode.INTERNAL_ERROR,
                "verified live-source outcome has no source commits",
            )
        return (
            reported if isinstance(reported, dict) else {},
            {**selection, **ranked_selection(metadata.get("stand_selection"))},
        )

    def _refuse_drift(self, ranked):
        drift = ranked.drift(
            targets_mod.integration_stand_candidates(self.runtime.load_spec(self.target_id)),
            moment="during the scan",
        )
        if drift:
            raise DastContractError(ContractErrorCode.SOURCE_DRIFT, drift)


def _stored_settlement(runtime, run_id):
    finalization = RunFinalization.of_stored_run(runtime, run_id)
    return finalization.settle if finalization else None


def _fail_unreconcilable(runtime, run_id, reason):
    """Fail a run a restarted gateway cannot carry on with, saying why."""
    row = run_records_mod.run_snapshot(runtime, run_id)
    run_records_mod.fail_run(
        runtime,
        run_id,
        row["correlation_id"] if row else "",
        DastContractError(ContractErrorCode.INTERNAL_ERROR, reason),
        release_capacity=False,
    )


def reconcile_on_startup(runtime):
    """Rebuild the run registry from every run a previous worker left in flight, each settled by the
    finalization its own start installed; a run never handed to the host runner is failed."""
    supervisor_mod.reconcile_on_startup(
        runs_dir=runtime.layout.runs_dir,
        history_dir=runtime.layout.history_dir,
        history_db=runtime.history_db,
        now=runtime.now,
        reports_dir=runtime.layout.reports_dir,
        terminal_callback_for=functools.partial(_stored_settlement, runtime),
        fail_unreconcilable=functools.partial(_fail_unreconcilable, runtime),
    )
