"""Index run artifacts into queryable storage."""

import json
import os
import sys

from dastlib import (
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    resolved_target_models as resolved_target_models_mod,
    target_context_models as target_context_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.report_models import FindingDisplayStatus
from dastlib.run import artifact_facts as artifact_facts_mod
from dastlib.store.index_projections import (
    artifact_records_for_run,
    decision_rows_for_run,
    iter_plan_rows,
    iter_queue_items,
    json_text,
)

PROJECTION_TABLES = (
    "runs",
    "endpoints",
    "endpoint_changes",
    "code_changes",
    "mitigations",
    "mitigation_changes",
    "findings",
    "finding_status",
    "test_plan",
    "activity",
    "check_results",
    "run_context",
    "run_state_index",
    "plan_rows",
    "run_queue_items",
    "artifact_records",
    "decision_traces",
)

def _clear_projection_tables(c):
    for table_name in PROJECTION_TABLES:
        c.execute(f"DELETE FROM {table_name}")


def _snapshot_dir(runs_dir, run_id):
    return run_folder.snapshot_dir(runs_dir, run_id)


def _baseline_path(runs_dir, run_id):
    return os.path.join(_snapshot_dir(runs_dir, run_id), "baseline.json")


def _load_baseline_or_none(runs_dir, run_id):
    baseline_path = _baseline_path(runs_dir, run_id)
    if not os.path.exists(baseline_path):
        return None
    return json.load(open(baseline_path))


def _insert_run_row(c, run_id, baseline_meta):
    source_heads = baseline_meta.get("source_heads", {}) or {}
    # Named columns (not positional) so this works whether the runs table is the current
    # schema or a legacy DB that still carries the old src_* columns.
    c.execute(
        "INSERT OR REPLACE INTO runs "
        "(run_id, run_date, stand, run_type, type_basis, connection, "
        "prev_run_id, created_at, target) VALUES (?,?,?,?,?,?,?,?,?)",
        (
            baseline_meta["run_id"],
            baseline_meta["run_date"],
            baseline_meta.get("stand"),
            baseline_meta.get("run_type"),
            baseline_meta.get("type_basis"),
            baseline_meta.get("connection"),
            None,
            baseline_meta.get("created_at"),
            baseline_meta.get("target"),
        ),
    )
    # Record each repository's head as its own row, independent of organization-specific names.
    run_key = baseline_meta["run_id"]
    c.execute("DELETE FROM run_source_heads WHERE run_id=?", (run_key,))
    for repo_name, head in source_heads.items():
        if repo_name:
            c.execute(
                "INSERT OR REPLACE INTO run_source_heads (run_id, repo, head) VALUES (?,?,?)",
                (run_key, str(repo_name), head),
            )


def _insert_endpoint_rows(c, snapshot_dir, run_id):
    endpoints_path = os.path.join(snapshot_dir, "endpoints.json")
    if not os.path.exists(endpoints_path):
        return
    with open(endpoints_path) as f:
        endpoints_data = json.load(f)
    for api_name, endpoint_rows in endpoints_data.items():
        for endpoint in endpoint_rows:
            c.execute(
                "INSERT OR REPLACE INTO endpoints "
                "(run_id, api, method, path, auth_required, params_hash) VALUES (?,?,?,?,?,?)",
                (
                    run_id,
                    api_name,
                    endpoint["method"],
                    endpoint["path"],
                    int(endpoint.get("auth", False)),
                    endpoint.get("params_hash"),
                ),
            )


def _insert_mitigation_rows(c, snapshot_dir, run_id):
    headers_path = os.path.join(snapshot_dir, "headers.json")
    if not os.path.exists(headers_path):
        return
    with open(headers_path) as f:
        headers_data = json.load(f)
    for host, headers in headers_data.items():
        for header_name, header_value in headers.items():
            c.execute(
                "INSERT INTO mitigations (run_id, host, header, value) VALUES (?,?,?,?)",
                (run_id, host, header_name, header_value),
            )


def _resolved_run_context_row(runs_dir, run_id, baseline_meta):
    resolved_target = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    if not resolved_target.model_dump(by_alias=True, exclude_unset=True):
        return None
    return (
        run_id,
        resolved_target.target_name or baseline_meta.get("target", ""),
        resolved_target.stand or baseline_meta.get("stand", ""),
        resolved_target.run_type or baseline_meta.get("run_type", ""),
        resolved_target.tier,
        resolved_target.target_host,
        resolved_target.env_rules,
        resolved_target.component_type,
        resolved_target.source_pin.repo,
        resolved_target.source_pin.commit,
        json_text(resolved_target.source_pin.reference_payload()),
        resolved_target.generated_at,
    )


def _snapshot_run_context_row(runs_dir, run_id, baseline_meta):
    target_context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    if not target_context.model_dump(by_alias=True, exclude_unset=True):
        return None
    return (
        run_id,
        target_context.name or baseline_meta.get("target", ""),
        target_context.environment.stand or baseline_meta.get("stand", ""),
        baseline_meta.get("run_type", ""),
        target_context.environment.tier,
        target_context.environment.host,
        target_context.environment.rules,
        target_context.component_type,
        target_context.source_pin.repo,
        target_context.source_pin.commit,
        json_text(target_context.source_pin.resolved_from),
        baseline_meta.get("created_at", ""),
    )


def _insert_run_context_row(runs_dir, c, run_id, baseline_meta):
    row = _resolved_run_context_row(runs_dir, run_id, baseline_meta) or _snapshot_run_context_row(
        runs_dir, run_id, baseline_meta
    )
    if row:
        c.execute(
            "INSERT OR REPLACE INTO run_context "
            "(run_id, target_name, stand, run_type, tier, target_host, env_rules, component_type, "
            "source_pin_repo, source_pin_commit, source_pin_resolved_from, generated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            row,
        )


def _insert_run_state_row(runs_dir, c, run_id, baseline_meta):
    run_state = kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), {})
    if run_state:
        c.execute(
            "INSERT OR REPLACE INTO run_state_index "
            "(run_id, target_name, phase, wave, runbook_done, change_analysis_done, audit_done, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                run_id,
                run_state.get("target_name", "") or baseline_meta.get("target", ""),
                str(run_state.get("phase", "")),
                run_state.get("wave", 0),
                int(bool(run_state.get("runbook_done"))),
                int(bool(run_state.get("change_analysis_done"))),
                int(bool(run_state.get("audit_done"))),
                run_state.get("updated_at", ""),
            ),
        )


def _insert_plan_projection_rows(runs_dir, c, run_id):
    plan = kernel_mod.jload(run_folder.check_plan_file(runs_dir, run_id), {})
    for row in iter_plan_rows(run_id, plan):
        c.execute(
            "INSERT OR REPLACE INTO plan_rows "
            "(run_id, section, row_id, check_id, item, skill, scope, rationale, status, "
            "source_run, source_date, last_tested, origin) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                row.run_id,
                row.section,
                row.row_id,
                row.check_id,
                row.item,
                row.skill,
                row.scope,
                row.rationale,
                row.status,
                row.source_run,
                row.source_date,
                row.last_tested,
                row.origin,
            ),
        )
    for row in iter_queue_items(runs_dir, run_id):
        c.execute(
            "INSERT OR REPLACE INTO run_queue_items (run_id, queue, item) VALUES (?,?,?)",
            (row.run_id, row.queue, row.item),
        )


def _insert_artifact_rows(runs_dir, c, run_id):
    for row in artifact_records_for_run(runs_dir, run_id):
        c.execute(
            "INSERT OR REPLACE INTO artifact_records (run_id, artifact_type, item, status, detail) VALUES (?,?,?,?,?)",
            (row.run_id, row.artifact_type, row.item, row.status, row.detail),
        )
    for row in decision_rows_for_run(runs_dir, run_id):
        c.execute(
            "INSERT OR REPLACE INTO decision_traces "
            "(run_id, decision_key, verdict, summary, conclusion, step_count) VALUES (?,?,?,?,?,?)",
            (row.run_id, row.decision_key, row.verdict, row.summary, row.conclusion, row.step_count),
        )


def _insert_activity_rows(runs_dir, c, run_id):
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(activity_log_path):
        return
    for activity_row, _line in kernel_mod.jsonl_rows(activity_log_path):
        if activity_row is None:
            continue
        c.execute(
            "INSERT OR REPLACE INTO activity "
            "(run_id, seq, ts, tool, command, exit_code, out_bytes, out_sha1, evidence_file, source, failed) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                run_id,
                activity_row.get("seq"),
                activity_row.get("ts"),
                activity_row.get("tool"),
                activity_row.get("command"),
                str(activity_row.get("exit_code")),
                activity_row.get("out_bytes"),
                activity_row.get("out_sha1"),
                activity_row.get("evidence_file"),
                str(activity_row.get("source") or ""),
                int(bool(activity_row.get("failed"))),
            ),
        )


def _insert_check_result_rows(runs_dir, c, run_id):
    check_results_path = run_folder.check_results_file(runs_dir, run_id)
    if not os.path.exists(check_results_path):
        return
    with open(check_results_path) as f:
        check_results_data = json.load(f)
    recorded_results = check_result_models_mod.RecordedCheckResults.from_list(check_results_data)
    unverified = set(plan_models_mod.RunState.model_validate(
        kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), {})).unverified_verdicts)
    for row in recorded_results.rows:
        c.execute(
            "INSERT INTO check_results "
            "(run_id,target,item,status,hypothesis,reasoning,evidence_seqs,evidence_files,check_id,audited,"
            "verdict_id,finding_key,fixed_part,audit_status) "
            "VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?,?)",
            (
                run_id,
                row.target,
                row.item,
                row.status,
                row.hypothesis,
                row.reasoning,
                row.evidence_seqs,
                row.evidence_files,
                row.check_id,
                row.identity,
                row.finding_key,
                row.fixed_part,
                check_result_models_mod.UNVERIFIED_STATUS if row.identity in unverified else "",
            ),
        )


def set_check_evidence_seqs(c, run_id, verdict_id, evidence_seqs):
    """Replace a recorded verdict's cited evidence sequence numbers."""
    c.execute(
        "UPDATE check_results SET evidence_seqs=? WHERE run_id=? AND verdict_id=?",
        (evidence_seqs, run_id, verdict_id),
    )


def mark_check_audited(c, run_id, verdict_id, *, status=None, unverified=False):
    """Mark a verdict row as audited: whether it was ruled unverified, and its status respelled when given."""
    c.execute(
        "UPDATE check_results SET status=COALESCE(?,status), audit_status=?, audited=1 WHERE run_id=? AND verdict_id=?",
        (status, check_result_models_mod.UNVERIFIED_STATUS if unverified else "", run_id, verdict_id),
    )


def _insert_change_analysis_rows(runs_dir, c, run_id):
    change_analysis_path = run_folder.change_analysis_file(runs_dir, run_id)
    if not os.path.exists(change_analysis_path):
        return
    change_analysis = analysis_models_mod.ChangeAnalysis.model_validate(kernel_mod.jload(change_analysis_path, {}))
    for security_change in change_analysis.security_relevant:
        c.execute(
            "INSERT INTO code_changes (run_id,repo,commit_sha,category,file,summary,test_recommendation) "
            "VALUES (?,?,?,?,?,?,?)",
            (run_id, "", "", security_change.risk, security_change.area, security_change.change, security_change.why),
        )
    for prioritized_check in change_analysis.prioritized_checks:
        c.execute(
            "INSERT INTO test_plan (run_id,item,decision,reason,skill) VALUES (?,?,?,?,?)",
            (
                run_id,
                prioritized_check.scope,
                f"test:{prioritized_check.target}",
                prioritized_check.rationale,
                prioritized_check.skill,
            ),
        )


def _index_single_run(runs_dir, c, run_id):
    baseline_meta = _load_baseline_or_none(runs_dir, run_id)
    if not baseline_meta:
        return
    snapshot_dir = _snapshot_dir(runs_dir, run_id)
    _insert_run_row(c, run_id, baseline_meta)
    _insert_endpoint_rows(c, snapshot_dir, run_id)
    _insert_mitigation_rows(c, snapshot_dir, run_id)
    _insert_run_context_row(runs_dir, c, run_id, baseline_meta)
    _insert_run_state_row(runs_dir, c, run_id, baseline_meta)
    _insert_plan_projection_rows(runs_dir, c, run_id)
    _insert_artifact_rows(runs_dir, c, run_id)
    _insert_activity_rows(runs_dir, c, run_id)
    _insert_check_result_rows(runs_dir, c, run_id)
    _insert_change_analysis_rows(runs_dir, c, run_id)


def _insert_endpoint_change_rows(runs_dir, c, current_run_id, previous_run_id):
    current_snapshot = run_folder.snapshot(runs_dir, current_run_id)
    previous_snapshot = run_folder.snapshot(runs_dir, previous_run_id)
    current_endpoints = run_folder.snapshot_endpoints(current_snapshot)
    previous_endpoints = run_folder.snapshot_endpoints(previous_snapshot)
    if previous_endpoints:
        for endpoint in sorted(current_endpoints - previous_endpoints):
            c.execute(
                "INSERT INTO endpoint_changes (run_id,change_type,api,method,path,detail) VALUES (?,?,?,?,?,?)",
                (current_run_id, "added", "", "", "", endpoint),
            )
        for endpoint in sorted(previous_endpoints - current_endpoints):
            c.execute(
                "INSERT INTO endpoint_changes (run_id,change_type,api,method,path,detail) VALUES (?,?,?,?,?,?)",
                (current_run_id, "removed", "", "", "", endpoint),
            )


def _insert_mitigation_change_rows(runs_dir, c, current_run_id, previous_run_id):
    current_headers = run_folder.snapshot(runs_dir, current_run_id).get("headers", {})
    previous_headers = run_folder.snapshot(runs_dir, previous_run_id).get("headers", {})
    for host in sorted(set(current_headers) | set(previous_headers)):
        current_host_headers = current_headers.get(host, {})
        previous_host_headers = previous_headers.get(host, {})
        for header_name in sorted(set(current_host_headers) | set(previous_host_headers)):
            if current_host_headers.get(header_name) != previous_host_headers.get(header_name):
                change_type = (
                    "added"
                    if header_name not in previous_host_headers
                    else "removed"
                    if header_name not in current_host_headers
                    else "changed"
                )
                c.execute(
                    "INSERT INTO mitigation_changes (run_id,host,header,change_type,old_value,new_value) "
                    "VALUES (?,?,?,?,?,?)",
                    (
                        current_run_id,
                        host,
                        header_name,
                        change_type,
                        str(previous_host_headers.get(header_name, "")),
                        str(current_host_headers.get(header_name, "")),
                    ),
                )


def _rebuild_delta_tables(runs_dir, c):
    all_run_ids = [row[0] for row in c.execute("SELECT run_id FROM runs ORDER BY run_date, created_at")]
    c.execute("DELETE FROM endpoint_changes")
    c.execute("DELETE FROM mitigation_changes")
    assessments = artifact_facts_mod.assessments(runs_dir, all_run_ids)
    for previous_run_id, current_run_id in zip(assessments, assessments[1:], strict=False):
        _insert_endpoint_change_rows(runs_dir, c, current_run_id, previous_run_id)
        _insert_mitigation_change_rows(runs_dir, c, current_run_id, previous_run_id)
    return all_run_ids


def _findings_projection_inputs(c):
    verdict_rows = c.execute(
        "SELECT run_id,item,status,evidence_seqs,finding_key,verdict_id,fixed_part FROM check_results "
        f"WHERE {check_result_models_mod.NOT_PRODUCTION_VALIDATION_SQL}"
    ).fetchall()
    statuses_by_finding = {}
    titles_by_finding = {}
    evidence_by_finding_run = {}
    fixed_part_by_finding_run = {}
    for run_id, item, status, evidence_seqs, finding_key, verdict_id, fixed_part in verdict_rows:
        finding_key = finding_key or verdict_id
        statuses_by_finding.setdefault(finding_key, {})[run_id] = status
        titles_by_finding[finding_key] = item
        evidence_by_finding_run[(finding_key, run_id)] = evidence_seqs or ""
        fixed_part_by_finding_run[(finding_key, run_id)] = fixed_part
    return statuses_by_finding, titles_by_finding, evidence_by_finding_run, fixed_part_by_finding_run


def _rebuild_findings_projection(c, all_run_ids):
    c.execute("DELETE FROM findings")
    c.execute("DELETE FROM finding_status")
    statuses_by_finding, titles_by_finding, evidence_by_finding_run, fixed_parts = _findings_projection_inputs(c)
    vulnerable_finding_keys = sorted(
        finding_key
        for finding_key, statuses_by_run in statuses_by_finding.items()
        if any(status == VerdictStatus.VULN for status in statuses_by_run.values())
    )
    for finding_key in vulnerable_finding_keys:
        first_vulnerable_run_id = next(
            (run_id for run_id in all_run_ids if statuses_by_finding[finding_key].get(run_id) == VerdictStatus.VULN),
            all_run_ids[-1],
        )
        c.execute(
            "INSERT OR REPLACE INTO findings "
            "(finding_id, title, severity, first_seen_run, prior_report, jira) VALUES (?,?,?,?,?,?)",
            (finding_key, titles_by_finding.get(finding_key, finding_key), "", first_vulnerable_run_id, None, None),
        )
        previous_display_status = None
        for run_id in all_run_ids:
            raw_status = statuses_by_finding[finding_key].get(run_id)
            if raw_status is None:
                continue
            display_status = FindingDisplayStatus.of(
                raw_status, fixed_part=fixed_parts[(finding_key, run_id)], after=previous_display_status)
            c.execute(
                "INSERT OR REPLACE INTO finding_status (finding_id, run_id, status, evidence) VALUES (?,?,?,?)",
                (
                    finding_key,
                    run_id,
                    display_status,
                    evidence_by_finding_run.get((finding_key, run_id), ""),
                ),
            )
            previous_display_status = display_status


def cmd_reindex(_args, *, runs_dir, history_db):
    # Refused before anything is cleared, because this command REPLACES the projection: a run folder the
    # caller cannot read contributes nothing, and the rebuild would then drop that run's whole recorded
    # history while reporting the runs it did read as a success. Run directories are group-shared with the
    # spool group (mode 2770) and only the gateway and host-runner identities are in it, so an operator
    # outside that group — or whose session predates being added to it — cannot read them.
    unreadable = [
        run_id
        for run_id in run_folder.run_ids(runs_dir)
        if not os.access(os.path.join(runs_dir, run_id), os.R_OK | os.X_OK)
    ]
    # `run_ids` answers "none" for a tree it cannot list, which would otherwise clear the projection and
    # report zero runs — the same loss one directory up.
    if not unreadable and os.path.isdir(runs_dir) and not os.access(runs_dir, os.R_OK | os.X_OK):
        unreadable = [runs_dir]
    if unreadable:
        print(
            f"reindex: {len(unreadable)} run folder(s) cannot be read, and reindexing would drop them from "
            f"the history: {kernel_mod.named_with_remainder(unreadable, 6)}"
            "\n  Re-run as a user that can read every run folder.",
            file=sys.stderr,
        )
        return 3
    c = history_db.connect()
    _clear_projection_tables(c)
    for run_id in run_folder.run_ids(runs_dir):
        _index_single_run(runs_dir, c, run_id)
    all_run_ids = _rebuild_delta_tables(runs_dir, c)
    _rebuild_findings_projection(c, all_run_ids)
    c.commit()
    indexed_run_count = c.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    c.close()
    print(f"reindexed {indexed_run_count} run(s) into {history_db.path}")
