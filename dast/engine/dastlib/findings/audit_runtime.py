"""Audit run findings against the executable plan and evidence."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from typing import NamedTuple

from dastlib import (
    aist_export as aist_export_mod,
    finding_sidecar as finding_sidecar_mod,
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    report_models as report_models_mod,
)
from dastlib.domain.check_result_models import NOT_DERIVED_VERDICT_SQL, VerdictStatus
from dastlib.findings import (
    agent_attribution as agent_attribution_mod,
    audit_operational_commands as operational_commands_mod,
    audit_query_commands as query_commands_mod,
    audit_rendering as audit_rendering_mod,
    check_publication as check_publication_mod,
    production_gate as production_gate_mod,
    report_lookup as report_lookup_mod,
    run_insights as run_insights_mod,
    transcript_reconciliation as transcript_reconciliation_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    activity_writer as activity_writer_mod,
    command_assets as command_assets_mod,
    lifecycle as lifecycle_mod,
    plan_persistence as plan_persistence_mod,
)
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry
from dastlib.store import indexing as indexing_mod
from dastlib.workflow import launch_authority as launch_authority_mod

_transcript_epoch = transcript_reconciliation_mod._transcript_epoch
_run_window_start = transcript_reconciliation_mod._run_window_start
_run_window_end = transcript_reconciliation_mod._run_window_end
transcript_reconciliation = transcript_reconciliation_mod.transcript_reconciliation
cmd_reconcile = operational_commands_mod.cmd_reconcile
cmd_canary = operational_commands_mod.cmd_canary
canary_selfcheck_marker_path = operational_commands_mod.canary_selfcheck_marker_path
cmd_canary_selfcheck = operational_commands_mod.cmd_canary_selfcheck
_activity_logger_module = operational_commands_mod._activity_logger_module
_with_stdin = operational_commands_mod._with_stdin
_line_count = operational_commands_mod._line_count
selftest_ignores_nonbash = operational_commands_mod.selftest_ignores_nonbash
cmd_selftest = operational_commands_mod.cmd_selftest
cmd_verdict = query_commands_mod.cmd_verdict
cmd_decision = query_commands_mod.cmd_decision
cmd_recorded = query_commands_mod.cmd_recorded


def _recorded_check_rows(db_connection, run_id):
    return db_connection.execute(
        "SELECT target,item,status,evidence_seqs,evidence_files,check_id,verdict_id FROM check_results WHERE run_id=?",
        (run_id,),
    ).fetchall()


def _logged_sequence_numbers(db_connection, run_id):
    """The trail rows a verdict may cite: commands that ran, never a call the engagement guard refused."""
    return {row[0] for row in db_connection.execute(
        f"SELECT seq FROM activity WHERE run_id=? AND {activity_writer_mod.EXECUTED_SQL}", (run_id,))}


#: Spelled here for this module's readers; declared in the domain because the planner reads the same two sets
#: and must not import the audit to do it. Anything outside both is a value no downstream counter or gate can
#: read, which is what `_normalised_status` is for.
VERDICT_STATUSES = check_result_models_mod.VERDICT_STATUSES
NON_VERDICT_STATUSES = check_result_models_mod.NON_VERDICT_STATUSES
#: Audit-owned status retained across repeated audits and reindexing.
DOWNGRADED_STATUS = "UNVERIFIED"
NO_VERDICT_RECORDED = "no verdict recorded"
NO_BACKING_EVIDENCE = "no logged action/response"
UNREADABLE_STATUS = "status outside the verdict vocabulary"
ALREADY_DOWNGRADED = "downgraded by an earlier audit of this run"


def _normalised_status(status):
    """Normalize a recorded status to the audit vocabulary."""
    candidate = (status or "").strip().lower()
    if candidate in VERDICT_STATUSES or candidate in NON_VERDICT_STATUSES:
        return candidate
    return None


class DowngradedRow(NamedTuple):
    """One verdict row moved to ``UNVERIFIED``, including its prior status and reason."""

    target: str
    item: str
    previous_status: str
    reason: str


#: Declared where the panel is produced; named here because this module's own models carry it.
ProdValidationAssessment = production_gate_mod.ProdValidationAssessment


@dataclass(frozen=True, slots=True)
class AuditAssessment:
    run_id: str
    total_checks: int
    evidence_backed_checks: int
    downgraded_rows: tuple[DowngradedRow, ...]
    not_tested_count: int
    annotation_error: str
    annotated_rows: int
    named_assets: int
    requirements: scenarios_base.AuditRequirements
    exploration_metrics: report_models_mod.ExplorationMetrics | None
    extra_check_count: int
    prod_validation: ProdValidationAssessment
    prod_validation_required: bool
    has_prod_tier: bool
    reconciliation: transcript_reconciliation_mod.TranscriptReconciliation
    logged_count: int
    sequence_gaps: tuple[int, ...]
    target_name: str
    plan_built: bool
    missing_required_check_ids: tuple[str, ...]
    unplaced_items: object
    settled_regression_rows: tuple
    cve_research_evidenced: bool
    vuln_verdict_count: int
    missing_decision_items: tuple[str, ...]
    missing_inconclusive_reports: tuple[dict, ...]
    aist_report_applies: bool
    aist_report_ok: bool
    aist_report_reason: str


@dataclass(frozen=True, slots=True)
class AuditEvidence:
    evidence_backed_checks: int
    not_tested_count: int
    reconciliation: transcript_reconciliation_mod.TranscriptReconciliation
    logged_count: int
    sequence_gaps: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class AuditTargetAssessment:
    plan_built: bool
    missing_required_check_ids: tuple[str, ...]
    unplaced_items: object
    settled_regression_rows: tuple
    exploration_metrics: report_models_mod.ExplorationMetrics | None
    cve_research_evidenced: bool
    prod_validation_required: bool
    has_prod_tier: bool


@dataclass(frozen=True, slots=True)
class AuditRemainingGates:
    extra_check_count: int
    vuln_verdict_count: int
    prod_validation: ProdValidationAssessment
    missing_decision_items: tuple[str, ...]
    missing_inconclusive_reports: tuple[dict, ...]
    aist_report_applies: bool
    aist_report_ok: bool
    aist_report_reason: str


def _downgrade_unbacked_verdicts(
    db_connection, run_id, recorded_rows, attributed_sequences_of, logged_sequences, *, evidence_required
):
    """Downgrade verdicts that lack supporting command evidence."""
    downgraded_rows = []
    for target_name, item, status, evidence_seqs, evidence_files, check_id, verdict_id in recorded_rows:
        cited_sequences = check_result_models_mod.cited_evidence_seqs(evidence_seqs)
        cited_and_logged = any(sequence_number in logged_sequences for sequence_number in cited_sequences)
        attributed_sequences = attributed_sequences_of(target_name, item, check_id)
        if cited_and_logged:
            # The recorder named the commands that settled it, and those are narrower than anything derived
            # here: a citation is the confirming probe, while attribution answers only which probes could
            # have been. Overwriting it costs the report and the decision trace their best steps, and the
            # resolver now answers for nearly every asset-scoped row, so this arm has to come first.
            has_backing_evidence = True
        elif attributed_sequences:
            has_backing_evidence = True
            indexing_mod.set_check_evidence_seqs(
                db_connection,
                run_id,
                verdict_id,
                ",".join(str(sequence_number) for sequence_number in attributed_sequences[:25]),
            )
        else:
            has_backing_evidence = bool((evidence_files or "").strip())

        normalised = _normalised_status(status)
        if (status or "").strip() == DOWNGRADED_STATUS:
            downgraded_rows.append(DowngradedRow(target_name, item, status, ALREADY_DOWNGRADED))
            indexing_mod.mark_check_audited(db_connection, run_id, verdict_id, status=None)
        elif not (status or "").strip():
            downgraded_rows.append(DowngradedRow(target_name, item, status, NO_VERDICT_RECORDED))
            indexing_mod.mark_check_audited(db_connection, run_id, verdict_id, status=DOWNGRADED_STATUS)
        elif normalised is None:
            downgraded_rows.append(DowngradedRow(target_name, item, status, UNREADABLE_STATUS))
            indexing_mod.mark_check_audited(db_connection, run_id, verdict_id, status=DOWNGRADED_STATUS)
        elif evidence_required and normalised in VERDICT_STATUSES and not has_backing_evidence:
            downgraded_rows.append(DowngradedRow(target_name, item, status, NO_BACKING_EVIDENCE))
            indexing_mod.mark_check_audited(db_connection, run_id, verdict_id, status=DOWNGRADED_STATUS)
        else:
            # Written back under the normalised spelling, so a row recorded `"SAFE"` becomes one every gate
            # keyed on `safe` can see rather than one that survived the arm above by being nearly right.
            indexing_mod.mark_check_audited(
                db_connection, run_id, verdict_id, status=normalised if normalised != status else None
            )
    return downgraded_rows


def _live_activity_sequence_numbers(runs_dir, run_id):
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(activity_log_path):
        return []
    sequence_numbers = []
    for row, _line in kernel_mod.jsonl_rows(activity_log_path):
        try:
            sequence_numbers.append(int(row.get("seq")))
        except (AttributeError, TypeError, ValueError):
            continue
    return sorted(sequence_number for sequence_number in sequence_numbers if isinstance(sequence_number, int))


def _sequence_gaps(sequence_numbers):
    if not sequence_numbers:
        return []
    return [value for value in range(1, sequence_numbers[-1] + 1) if value not in sequence_numbers]


_count_extra_checks = run_insights_mod.agent_raised_verdict_count


_print_exploration_summary = audit_rendering_mod._print_exploration_summary
_print_run_economy = audit_rendering_mod._print_run_economy
_print_extra_check_summary = audit_rendering_mod._print_extra_check_summary
_print_prod_validation_summary = audit_rendering_mod._print_prod_validation_summary
_print_unverified_rows = audit_rendering_mod._print_unverified_rows
_print_integrity_summary = audit_rendering_mod._print_integrity_summary
_transcript_shortfall = audit_rendering_mod._transcript_shortfall
_print_integrity_failures = audit_rendering_mod._print_integrity_failures
_print_required_floor_summary = audit_rendering_mod._print_required_floor_summary
_print_prod_validation_gate_summary = audit_rendering_mod._print_prod_validation_gate_summary
_sample = audit_rendering_mod._sample


class UnplacedVerdicts(NamedTuple):
    """Unplaced verdicts split into recorder-controlled program names and other unresolved assets."""

    named_the_program: tuple[str, ...]
    unplaceable: tuple[str, ...]


def _unplaced_verdicts(db_connection, run_id, target_name, target_spec, requirements, *, workspace_dir):
    """Return verdicts the active scenario cannot place on a required concrete asset."""
    if not (requirements.assets_named and target_spec):
        return None
    rows = [
        row
        for row in db_connection.execute(
            "SELECT check_id, item, target, status FROM check_results WHERE run_id=?", (run_id,)
        )
        if _normalised_status(row[3]) in VERDICT_STATUSES
    ]
    assets = agent_attribution_mod.verdict_assets(
        [(row[2], row[0]) for row in rows], target_spec=target_spec, workspace_dir=workspace_dir
    )
    unplaced = [row for row in rows if ((row[2] or ""), (row[0] or "")) not in assets]
    return UnplacedVerdicts(
        named_the_program=tuple(str(row[0] or row[1] or "") for row in unplaced if (row[2] or "") == target_name),
        unplaceable=tuple(str(row[0] or row[1] or "") for row in unplaced if (row[2] or "") != target_name),
    )


def _settled_regression_rows(runs_dir, run_id):
    """Return settled regression rows as ``(id, asset, reason)`` tuples."""
    plan = plan_persistence_mod.load_plan(runs_dir, run_id)
    return [
        (row.id, row.target or "?", row.rationale or "no reason recorded")
        for row in plan.regression
        if row.status in plan_models_mod.SETTLED_PLAN_ROW_STATUSES
    ]


_print_unplaced_verdict_summary = audit_rendering_mod._print_unplaced_verdict_summary
_print_settled_regression_summary = audit_rendering_mod._print_settled_regression_summary
_print_cve_research_summary = audit_rendering_mod._print_cve_research_summary
_print_known_issues_warning = audit_rendering_mod._print_known_issues_warning


def _decision_traces_for_run(runs_dir, run_id):
    """Canonical decision traces; damaged publication data is not an empty successful read."""
    from dastlib.findings import check_publication

    return analysis_models_mod.DecisionTraceSet.from_dict(check_publication.load_decisions(runs_dir, run_id))


def _findings_missing_decision(runs_dir, db_connection, run_id):
    """Return confirmed findings lacking an authored, conclusive, sequence-anchored decision trace."""
    traces = _decision_traces_for_run(runs_dir, run_id)
    missing = []
    for _target_host, item, verdict_id in db_connection.execute(
        "SELECT target,item,verdict_id FROM check_results WHERE run_id=? AND status=? "
        f"AND {NOT_DERIVED_VERDICT_SQL}",
        (run_id, VerdictStatus.VULN),
    ).fetchall():
        trace = traces.get(verdict_id)
        if trace is None or not trace.is_adequate_for_finding():
            missing.append(item)
    return missing


def row_identity(target, item, check_id=""):
    """Return the exact finding lookup identity."""
    return str(item or "")


def _qualifying_inconclusive_items(db_connection, run_id):
    """Return stable identities for inconclusive rows with hypothesis or reasoning."""
    items = []
    for target, item, check_id, hypothesis, reasoning, verdict_id in db_connection.execute(
        "SELECT target,item,check_id,hypothesis,reasoning,verdict_id "
        "FROM check_results WHERE run_id=? AND status=?",
        (run_id, VerdictStatus.INCONCLUSIVE),
    ).fetchall():
        # The row-level predicate, not a second SQL filter: the two disagreeing is a gate asking for a
        # report that nothing queues — the audit then cannot pass and no work exists that would satisfy it.
        if run_insights_mod.qualifies_for_report(
            VerdictStatus.INCONCLUSIVE, check_id, hypothesis, reasoning, item=item
        ):
            items.append(
                {
                    "row_id": row_identity(target, item, check_id or ""),
                    "target": target,
                    "item": item,
                    "check_id": check_id or "",
                    "verdict_id": verdict_id,
                }
            )
    return items


def _report_candidate_families(db_connection, run_id, *, runs_dir, load_spec, known_families):
    run_target_names = {row[0]: row[1] for row in db_connection.execute("SELECT run_id,target FROM runs").fetchall()}
    # Legacy runs predating the one-run-per-target convention (or multi-host runs) can have no
    # resolved target at all — defaulting to "misc" would miss a report actually filed under
    # whatever program the report-writer resolved for that item. Search every known program
    # folder in that case rather than guessing wrong.
    family = targets_mod.program_for_run(
        run_id,
        load_spec=load_spec,
        runs_dir=runs_dir,
        target_names=(run_target_names.get(run_id) or "",),
        default="",
    )
    return [family] if family else known_families()


def _inconclusive_missing_reports(db_connection, run_id, *, runs_dir, reports_dir, load_spec, known_families):
    """Return reasoned inconclusive verdicts without a rendered report."""
    families = _report_candidate_families(
        db_connection,
        run_id,
        runs_dir=runs_dir,
        load_spec=load_spec,
        known_families=known_families,
    )
    # Refusing: the audit attests to this answer, and a torn verdicts file must not read as "all rendered".
    results = check_publication_mod.recorded_results(runs_dir, run_id)
    published = finding_sidecar_mod.for_run(reports_dir, run_id)
    return [
        candidate
        for candidate in _qualifying_inconclusive_items(db_connection, run_id)
        if not any(
            report_lookup_mod.reported_finding(
                published, reports_dir, family, run_id, candidate["item"], candidate["target"],
                verdict_id=candidate["verdict_id"], results=results,
            )
            for family in families
        )
    ]


def _validate_aist_envelope(envelope):
    findings = aist_export_mod.envelope_findings(envelope)
    if not (envelope.get("type") or "").strip() or findings is None:
        return True, False, "wrong envelope shape (expected a non-empty 'type' and findings or results)"
    metadata = envelope.get("dast_run_metadata")
    if not isinstance(metadata, dict) or not isinstance(metadata.get("source_commits"), dict):
        return True, False, "dast_run_metadata.source_commits is missing"

    required = {"title", "severity", "description", "unique_id_from_tool", "references"}
    for index, finding in enumerate(findings):
        missing = required - set(finding if isinstance(finding, dict) else {})
        if missing:
            return True, False, f"finding[{index}] missing required field(s): {sorted(missing)}"
    # Checking only the findings that ARE here answers "is each one well formed", never "are they all
    # here". The exporter records what it could not package, so the gate reads that rather than counting
    # owed rows a second time. Reported, not failed: the run already delivered what it could, and failing
    # it here would cost the operator the audit as well as the missing findings.
    excluded = metadata.get("excluded_findings_total")
    if excluded:
        return (
            True,
            True,
            (
                f"{excluded} finding(s) the run recorded are absent from the envelope — see "
                "dast_run_metadata.excluded_findings for the validation code per finding"
            ),
        )
    return True, True, ""


def _aist_report_gate(runs_dir, run_id):
    """Require an AIST report for qualifying gateway-triggered runs."""
    context_path = run_folder.integration_context_file(runs_dir, run_id)
    if not os.path.exists(context_path):
        return False, True, ""
    report_path = run_folder.run_file(runs_dir, run_id, aist_export_mod.REPORT_FILENAME)
    if not os.path.exists(report_path):
        return True, False, f"{aist_export_mod.REPORT_FILENAME} is missing"
    try:
        with open(report_path, encoding="utf-8") as handle:
            envelope = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        return True, False, f"{aist_export_mod.REPORT_FILENAME} is not valid JSON ({error})"
    return _validate_aist_envelope(envelope)


def cmd_list_inconclusive_candidates(args, *, layout, history_db, load_spec, known_families):
    """Print exact inconclusive-report candidates; ``--all`` includes already rendered items."""
    run_id = args.run_id
    db_connection = history_db.connect()
    try:
        items = (
            _qualifying_inconclusive_items(db_connection, run_id)
            if getattr(args, "all", False)
            else _inconclusive_missing_reports(
                db_connection,
                run_id,
                runs_dir=layout.runs_dir,
                reports_dir=layout.reports_dir,
                load_spec=load_spec,
                known_families=known_families,
            )
        )
    finally:
        db_connection.close()
    print(json.dumps(items, indent=2))


def _record_audit_outcome(runs_dir, run_id, *, passed):
    """Persist the audit outcome used by terminal delivery."""
    state_path = run_folder.run_state_file(runs_dir, run_id)
    try:

        def update(payload):
            run_state = plan_models_mod.RunState.model_validate(payload)
            run_state.run_id = run_state.run_id or run_id
            run_state.audit_done = bool(passed)
            run_state.updated_at = kernel_mod.now_iso()
            return run_state.model_dump(by_alias=True, exclude_unset=True)

        lifecycle_mod.mutate_json(runs_dir, run_id, state_path, {}, update)
    except OSError as error:
        print(f"  (could not record the audit outcome in run-state.json: {error})")


def _audit_requirements_for(target_spec):
    """Return active scenario requirements, using strict defaults for an unresolved target."""
    payload = target_spec.to_dict() if target_spec is not None else {}
    return scenarios_registry.resolve(scenarios_registry.scenario_type_for(payload)).audit_requirements()


def prod_validation_applies(requirements, target_spec):
    """Return whether the scenario requires and the target supports a production verdict."""
    return bool(requirements.prod_validation) and bool(
        target_spec is not None and target_spec.capabilities().has_prod_tier
    )


_render_assessment = audit_rendering_mod.render_assessment


def _render_authority_gates(assessment, *, layout, load_spec):
    spec_drift, spec_drift_status, spec_drift_detail = launch_authority_mod.spec_authority_drift(
        layout.runs_dir,
        assessment.run_id,
        assessment.target_name,
        load_spec=load_spec,
        database_path=layout.database_path,
    )
    if spec_drift:
        print(
            f"  SPEC-DRIFT FAIL: {len(spec_drift)} fact(s) authorising this run changed since it was "
            f"launched, so it stopped being the run that was reviewed: " + "; ".join(spec_drift[:8])
        )
    elif spec_drift_status == launch_authority_mod.DriftCheck.UNUSABLE:
        print(f"  SPEC-DRIFT FAIL: the gate could not run — {spec_drift_detail}.")
    elif spec_drift_status == launch_authority_mod.DriftCheck.COMPARED:
        print("  SPEC-DRIFT OK: every spec fact authorising this run is what it was launched with.")
    elif assessment.target_name:
        print("  SPEC-DRIFT NOT APPLICABLE: this run has no baseline spec to compare against.")
    if assessment.aist_report_applies:
        if assessment.aist_report_ok and not assessment.aist_report_reason:
            print(
                f"  AIST-REPORT OK: {aist_export_mod.REPORT_FILENAME} exists, is schema-valid,"
                " and complete."
            )
        elif assessment.aist_report_ok:
            print(f"  AIST-REPORT PARTIAL: {assessment.aist_report_reason}")
        else:
            print(
                f"  AIST-REPORT FAIL: {assessment.aist_report_reason} "
                "(the envelope's field contract is `dast report-format`)."
            )
    # Any plan file, the placeholder a run is created with included: a run the workflow created and whose target
    # cannot be resolved attests nothing, whether or not it reached plan-build.
    target_unresolved = not assessment.target_name and os.path.exists(
        run_folder.check_plan_file(layout.runs_dir, assessment.run_id))
    if target_unresolved:
        print(
            "  TARGET UNRESOLVED FAIL: this run has a check plan but no resolvable target, so the "
            "required-floor, exploration/CVE-sweep and spec-drift gates did not run."
        )
    return spec_drift, spec_drift_status, target_unresolved


def _assessment_failed(assessment, *, integrity_failed, spec_drift, spec_drift_status, target_unresolved):
    return (
        bool(assessment.downgraded_rows)
        or target_unresolved
        or bool(assessment.sequence_gaps)
        or integrity_failed
        or bool(assessment.missing_required_check_ids)
        or not assessment.plan_built
        or bool(assessment.unplaced_items and assessment.unplaced_items.named_the_program)
        or bool(assessment.missing_decision_items)
        or bool(assessment.missing_inconclusive_reports)
        or (bool(assessment.target_name) and not assessment.cve_research_evidenced)
        or (assessment.prod_validation_required and bool(assessment.prod_validation.gaps))
        or (assessment.aist_report_applies and not assessment.aist_report_ok)
        or bool(spec_drift)
        or spec_drift_status == launch_authority_mod.DriftCheck.UNUSABLE
    )


def _audit_evidence(runs_dir, run_id, recorded_rows, downgraded_rows):
    normalised_statuses = [_normalised_status(row[2]) for row in recorded_rows]
    evidence_backed_checks = sum(1 for status in normalised_statuses if status in VERDICT_STATUSES) - sum(
        1 for row in downgraded_rows if _normalised_status(row.previous_status) in VERDICT_STATUSES
    )
    live_sequence_numbers = _live_activity_sequence_numbers(runs_dir, run_id)
    return AuditEvidence(
        evidence_backed_checks=evidence_backed_checks,
        not_tested_count=sum(1 for status in normalised_statuses if status == VerdictStatus.NOT_TESTED),
        reconciliation=transcript_reconciliation(runs_dir, run_id),
        logged_count=len(live_sequence_numbers),
        sequence_gaps=tuple(_sequence_gaps(live_sequence_numbers)),
    )


def _audit_target(db_connection, run_id, target_name, target_spec, requirements, *, layout):
    from dastlib.workflow.result_identity import missing_published_results

    lost = missing_published_results(layout.runs_dir, run_id)
    if not target_name:
        return AuditTargetAssessment(
            plan_built=True, missing_required_check_ids=lost, unplaced_items=None, settled_regression_rows=(),
            exploration_metrics=None, cve_research_evidenced=True, prod_validation_required=False,
            has_prod_tier=False,
        )
    required_check_ids = run_insights_mod.floor_check_ids(layout.runs_dir, run_id)
    covered_check_ids = run_insights_mod.recorded_check_ids(db_connection, run_id)
    unplaced_items = _unplaced_verdicts(
        db_connection,
        run_id,
        target_name,
        target_spec,
        requirements,
        workspace_dir=layout.operator_workspace_dir,
    )
    settled_regression_rows = tuple(_settled_regression_rows(layout.runs_dir, run_id))
    exploration_metrics = run_insights_mod.exploration_metrics(db_connection, run_id, runs_dir=layout.runs_dir)
    return AuditTargetAssessment(
        plan_built=required_check_ids is not None,
        missing_required_check_ids=tuple(dict.fromkeys([
            *lost, *(check_id for check_id in required_check_ids or () if check_id not in covered_check_ids),
        ])),
        unplaced_items=unplaced_items,
        settled_regression_rows=settled_regression_rows,
        exploration_metrics=exploration_metrics,
        cve_research_evidenced=exploration_metrics.cve_research_evidenced,
        prod_validation_required=prod_validation_applies(requirements, target_spec),
        has_prod_tier=bool(target_spec and target_spec.capabilities().has_prod_tier),
    )


def _audit_remaining_gates(db_connection, run_id, *, layout, load_spec, known_families):
    extra_check_count = _count_extra_checks(layout.runs_dir, run_id)
    vuln_verdict_count = sum(
        1 for row in _recorded_check_rows(db_connection, run_id) if _normalised_status(row[2]) == VerdictStatus.VULN
    )
    prod_validation = production_gate_mod.prod_validation(
        db_connection, run_id, production=targets_mod.production_surface_for_run(layout.runs_dir, run_id)
    )
    missing_decision_items = _findings_missing_decision(layout.runs_dir, db_connection, run_id)
    missing_inconclusive_reports = _inconclusive_missing_reports(
        db_connection,
        run_id,
        runs_dir=layout.runs_dir,
        reports_dir=layout.reports_dir,
        load_spec=load_spec,
        known_families=known_families,
    )
    aist_report_applies, aist_report_ok, aist_report_reason = _aist_report_gate(layout.runs_dir, run_id)
    return AuditRemainingGates(
        extra_check_count,
        vuln_verdict_count,
        prod_validation,
        tuple(missing_decision_items),
        tuple(missing_inconclusive_reports),
        aist_report_applies,
        aist_report_ok,
        aist_report_reason,
    )


def _evaluate_audit(args, *, layout, history_db, load_spec, known_families):
    """Apply audit mutations and return the closed-database assessment."""
    runs_dir = layout.runs_dir
    db_connection = history_db.connect()
    run_id = args.run_id
    recorded_rows = _recorded_check_rows(db_connection, run_id)
    if not recorded_rows:
        print(f"AUDIT {run_id}: NO per-check records found — cannot attest any coverage. FAIL.")
        db_connection.close()
        _record_audit_outcome(runs_dir, run_id, passed=False)
        sys.exit(2)

    # The armed run supplies the target; ``--target`` is an explicit override.
    target_name = getattr(args, "target", None) or (run_folder.meta(runs_dir, run_id).get("target") or "")
    target_spec = load_spec(target_name) if target_name else None
    requirements = _audit_requirements_for(target_spec)

    logged_sequences = _logged_sequence_numbers(db_connection, run_id)
    # Which assets each logged command visited, derived here because this is the step that has what deriving
    # it needs — the spec, the workspace, and a trail no longer being written to. Both readers that come after
    # the audit (the run report and the decision trace) then look up what this recorded, and `agent_index` below
    # reads it for this audit's own gate. Cheap to repeat: a re-audit rewrites the same answer from the same trail.
    annotated_rows, named_assets, annotation_error = command_assets_mod.annotate_run(
        run_id,
        runs_dir=runs_dir,
        load_spec=load_spec,
        workspace_dir=layout.operator_workspace_dir,
        target_spec=target_spec,
    )
    raw_agent_index = agent_attribution_mod.agent_index(runs_dir, run_id)
    # Asked once for the whole run, because the scenario answers a batch: the same call `_unplaced_verdicts`
    # makes, so the gate that credits a verdict's asset and the gate that refuses a verdict naming none cannot
    # disagree about which asset a row is on.
    verdict_assets = agent_attribution_mod.verdict_assets(
        [(row[0], row[5]) for row in recorded_rows],
        target_spec=target_spec,
        workspace_dir=layout.operator_workspace_dir,
    )
    def attributed_sequences_of(target, item, check_id):
        return agent_attribution_mod.verdict_evidence_seqs(
            verdict_assets.get(((target or ""), (check_id or "")), ""), item, None, raw_agent_index)

    downgraded_rows = _downgrade_unbacked_verdicts(
        db_connection,
        run_id,
        recorded_rows,
        attributed_sequences_of,
        logged_sequences,
        evidence_required=requirements.evidence_backed_verdicts,
    )
    db_connection.commit()

    evidence = _audit_evidence(runs_dir, run_id, recorded_rows, downgraded_rows)
    target = _audit_target(
        db_connection,
        run_id,
        target_name,
        target_spec,
        requirements,
        layout=layout,
    )
    try:
        remaining = _audit_remaining_gates(
            db_connection,
            run_id,
            layout=layout,
            load_spec=load_spec,
            known_families=known_families,
        )
    except targets_mod.ArmedSpecUnreadable as error:
        # The audit attests; it does not guess. Production standing it cannot read is not production
        # standing it may call settled, and passing here green-lights findings `set-finding` then refuses.
        db_connection.close()
        # Recorded before leaving, like every other FAIL path: terminal delivery reads `audit_done`, so
        # an attempt that ends here without writing it hands the run over on an EARLIER attempt's pass.
        _record_audit_outcome(runs_dir, run_id, passed=False)
        # Labelled `TARGET UNRESOLVED FAIL`, the class the stage's own classifier already sorts into
        # `blockers` and `phase-8.md` already assigns to a person: an armed spec this engine cannot read
        # is a target that did not resolve. Printed under a label of its own it matched no marker, and
        # `artifacts/audit-result.json` recorded the one failure that is unambiguously a person's with
        # both `blockers` and `agent_fixes` empty.
        print(f"AUDIT {run_id}: TARGET UNRESOLVED FAIL: {error} — cannot attest production validation.")
        sys.exit(2)
    db_connection.close()
    assessment = AuditAssessment(
        run_id=run_id,
        total_checks=len(recorded_rows),
        evidence_backed_checks=evidence.evidence_backed_checks,
        downgraded_rows=tuple(downgraded_rows),
        not_tested_count=evidence.not_tested_count,
        annotation_error=annotation_error,
        annotated_rows=annotated_rows,
        named_assets=named_assets,
        requirements=requirements,
        exploration_metrics=target.exploration_metrics,
        extra_check_count=remaining.extra_check_count,
        prod_validation=remaining.prod_validation,
        prod_validation_required=target.prod_validation_required,
        has_prod_tier=target.has_prod_tier,
        reconciliation=evidence.reconciliation,
        logged_count=evidence.logged_count,
        sequence_gaps=evidence.sequence_gaps,
        target_name=target_name,
        plan_built=target.plan_built,
        missing_required_check_ids=target.missing_required_check_ids,
        unplaced_items=target.unplaced_items,
        settled_regression_rows=target.settled_regression_rows,
        cve_research_evidenced=target.cve_research_evidenced,
        vuln_verdict_count=remaining.vuln_verdict_count,
        missing_decision_items=remaining.missing_decision_items,
        missing_inconclusive_reports=remaining.missing_inconclusive_reports,
        aist_report_applies=remaining.aist_report_applies,
        aist_report_ok=remaining.aist_report_ok,
        aist_report_reason=remaining.aist_report_reason,
    )
    return assessment


def cmd_audit(args, *, layout, history_db, load_spec, known_families):
    """Reconcile verdicts against ground-truth activity and downgrade unbacked verdicts."""
    assessment = _evaluate_audit(
        args,
        layout=layout,
        history_db=history_db,
        load_spec=load_spec,
        known_families=known_families,
    )
    integrity_failed = _render_assessment(assessment, runs_dir=layout.runs_dir)
    spec_drift, spec_drift_status, target_unresolved = _render_authority_gates(
        assessment, layout=layout, load_spec=load_spec
    )
    hard_fail = _assessment_failed(
        assessment,
        integrity_failed=integrity_failed,
        spec_drift=spec_drift,
        spec_drift_status=spec_drift_status,
        target_unresolved=target_unresolved,
    )
    _record_audit_outcome(layout.runs_dir, assessment.run_id, passed=not hard_fail)
    if hard_fail:
        print(
            "RESULT: FAIL — unbacked verdicts, lost log entries, unmet required-check floor, "
            "no evidenced CVE sweep, missing white-box decision trace, missing Inconclusive Finding "
            "Report(s), an unanswered prod-validation verdict, a verdict naming the target instead of an "
            "asset, a mid-run change to a spec fact authorising this run, "
            "and/or a missing/malformed AIST report. "
            "Report cannot render 'clear'."
        )
        sys.exit(1)
    print(
        "RESULT: PASS — required-check floor met; every verdict evidence-backed; "
        "log intact & reconciles with transcript."
    )
