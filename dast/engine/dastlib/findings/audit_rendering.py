"""Operator-facing rendering for run-audit assessments."""

from __future__ import annotations

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import artifact_models as artifact_models_mod, spend_models as spend_models_mod
from dastlib.domain.check_result_models import PRODVAL_PREFIX
from dastlib.findings import production_gate as production_gate_mod


def _print_exploration_summary(metrics):
    if metrics:
        floor = f"{metrics.floor.done}/{metrics.floor.total}" if metrics.floor.planned else "unplanned"
        print(
            f"EXPLORATION: floor {floor} · explore-menu {metrics.explore.done}/{metrics.explore.total} · "
            f"novel {metrics.novel} · CVE-sweep {'yes' if metrics.cve_swept else 'NO'}"
        )
        if metrics.explore.untouched:
            print(
                f"  explore not yet tested ({len(metrics.explore.untouched)}): "
                f"{', '.join(metrics.explore.untouched[:30])}"
            )
        for row in metrics.questions:
            ended = " · ".join(f"{count} {status}" for status, count in sorted(row.verdicts.items())) or "no verdict"
            print(f"  proposed checks, {row.grounds}: {row.checked}/{row.asked} ran · {ended}")
        if metrics.explore.done == 0 and metrics.novel == 0:
            print("  ⚠ run stayed at the floor — work the explore menu, run the CVE sweep, chase novel chains.")


def _print_run_economy(runs_dir, run_id):
    """Render the economy artifact shared by audit, metrics, logs, and export."""
    spend = kernel_mod.jload(run_folder.token_usage_file(runs_dir, run_id), {}) or {}
    economy = spend_models_mod.RunEconomy.model_validate(spend.get("economy"))
    if not economy.measured():
        return
    print(
        f"RUN ECONOMY: {economy.tokens_per_check:,} tokens/check ({economy.checks} checks) | "
        f"{economy.commands} logged commands · {economy.waits} wait loops · "
        f"{economy.artifact_reads} hand-reads of artifacts a query answers for · "
        f"{economy.contract_reads} contract files opened rather than carried in a spawn"
    )
    if economy.waits:
        print(
            f"  {economy.waits} wait loop(s): each turn is a model call that does no work — block instead "
            f"(Monitor, a backgrounded command, or a blocking engine query)."
        )
    if economy.by_artifact:
        named = " · ".join(f"{row.artifact} ×{row.reads}" for row in economy.by_artifact[:5])
        print(f"  hand-read artifacts (each has a query the run wrote a parse of instead): {named}")
    if economy.by_contract:
        named = " · ".join(f"{row.artifact} ×{row.reads}" for row in economy.by_contract[:5])
        print(
            f"  contract files opened (each is a whole file where the spawn could have carried the "
            f"lines that bind this agent): {named}"
        )


def _print_extra_check_summary(extra_check_count):
    print(
        f"BEYOND-FLOOR: {extra_check_count} extra check(s) above the required floor"
        + ("" if extra_check_count else " — run stayed at the floor; drive discovery (CVE sweep + novel approaches).")
    )


def _print_prod_validation_summary(prod_validation, prod_validation_required, has_prod_tier):
    if prod_validation and prod_validation.findings:
        counts = prod_validation.counts
        print(
            f"PROD-VALIDATION: {prod_validation.findings} confirmed finding(s) — "
            + " · ".join(f"{answer} {counts.get(answer, 0)}" for answer in production_gate_mod.PROD_ANSWERS)
        )
        for entry in prod_validation.items:
            if entry.reason:
                print(f"  {entry.finding}: {entry.prod} — {entry.reason}")
        pending = counts.get(production_gate_mod.PENDING, 0)
        if not pending:
            return
        if prod_validation_required:
            print(
                f"  ⚠ {pending} confirmed finding(s) not yet validated on prod — "
                f"Phase 7b requires a prod verdict "
                f"(record {PRODVAL_PREFIX}<id> vuln|safe, or not-tested with reason)."
            )
        elif not has_prod_tier:
            print(
                f"  {pending} confirmed finding(s), but the target declares no production "
                "endpoint; no separate prod validation is available."
            )
        else:
            print(
                f"  {pending} confirmed finding(s) with no prod verdict — this run's "
                "scenario does not require one, so they are final as recorded."
            )


def _print_unverified_rows(downgraded_rows):
    for row in downgraded_rows:
        print(f"  UNVERIFIED  [{row.target}] {row.item}  (was '{row.previous_status}', {row.reason})")


def _print_integrity_summary(run_id, reconciliation, logged_count, sequence_gaps):
    print(
        f"INTEGRITY: logger entries={logged_count}; seq-gaps={sequence_gaps or 'none'}; "
        f"transcript Bash calls (run-window)={reconciliation.calls if reconciliation.countable else 'n/a'}"
    )


def _transcript_shortfall(reconciliation, logged_count):
    return reconciliation.countable and logged_count < reconciliation.calls - 2


def _print_integrity_failures(reconciliation, logged_count, sequence_gaps):
    """Print the integrity verdict lines and answer whether the section failed.

    A reconciliation that was PREVENTED fails as surely as one that found a shortfall: the audit's
    `RESULT: PASS` says in so many words that the log reconciles with the transcript, and a run where
    nothing reconciled it must not be able to print that.
    """
    transcript_shortfall = _transcript_shortfall(reconciliation, logged_count)
    if sequence_gaps:
        print(f"  FAIL: seq-gaps {sequence_gaps} — entries lost WITHIN the run log.")
    if transcript_shortfall:
        print(
            f"  FAIL: transcript has {reconciliation.calls} run-window Bash calls but only {logged_count} "
            f"logged — the hook missed firings and transcript reconciliation did not record them; "
            f"coverage cannot be trusted."
        )
    if reconciliation.unwritten:
        print(
            f"  no transcript written: {reconciliation.unwritten_summary()} — a spawn that stopped "
            f"before its first turn logs no command, so this reconciles nothing and withholds nothing."
        )
    if reconciliation.unreadable:
        print(
            f"  FAIL: {reconciliation.unreadable_summary()} — the log was not checked against this "
            f"run's own transcript, so coverage is unverified rather than clean."
            f"{reconciliation.counted_clause()}"
        )
    elif not transcript_shortfall and reconciliation.countable:
        print(
            f"  reconcile OK: logged {logged_count} ≈ transcript run-window {reconciliation.calls} "
            f"(within timing tolerance)."
        )
    return transcript_shortfall or bool(reconciliation.unreadable)


def _print_required_floor_summary(target_name, missing_required_check_ids, *, plan_built):
    if not target_name:
        return
    if not plan_built:
        print(f"  FLOOR UNKNOWN FAIL [{target_name}]: this run never built its check plan, so the floor it owed is "
              "unknown and none is attested.")
        return
    if not missing_required_check_ids:
        print(f"  FLOOR OK [{target_name}]: every floor check has a verdict.")
        return
    sample_size = 12
    shown = ", ".join(missing_required_check_ids[:sample_size])
    remainder = len(missing_required_check_ids) - sample_size
    if remainder > 0:
        shown += f", … (+{remainder} more; full list in plan/check-plan.json)"
    print(f"  FLOOR FAIL [{target_name}]: {len(missing_required_check_ids)} floor check(s) with NO verdict: {shown}")


def _print_prod_validation_gate_summary(prod_validation_required, prod_validation_gaps):
    if not prod_validation_required:
        return
    if prod_validation_gaps:
        print(
            f"  PROD-VALIDATION FAIL: {len(prod_validation_gaps)} confirmed finding(s) on a target with a "
            f"prod tier have no answered {PRODVAL_PREFIX}<check-id> verdict — record "
            "vuln/safe/inconclusive, or "
            "not-tested with a reason (prod genuinely unreachable): "
            + "; ".join(item[:60] for item in prod_validation_gaps)
        )
    else:
        print(
            "  PROD-VALIDATION OK: every finding that needs cross-environment validation has an answered prod verdict."
        )


def _sample(items, limit=6, width=48):
    shown = ", ".join(str(item)[:width] for item in items[:limit])
    return shown + (f", … (+{len(items) - limit} more)" if len(items) > limit else "")


def _print_unplaced_verdict_summary(target_name, unplaced):
    if not target_name or unplaced is None:
        return
    if unplaced.named_the_program:
        print(
            f"  ASSET FAIL [{target_name}]: {len(unplaced.named_the_program)} verdict(s) name the target "
            f"itself instead of the asset the finding is on — record `dast check --target <asset>`: "
            f"{_sample(unplaced.named_the_program)}"
        )
    elif not unplaced.unplaceable:
        print(f"  ASSET OK [{target_name}]: every verdict names the asset it is about.")
    if unplaced.unplaceable:
        print(
            f"  ASSET UNPLACED [{target_name}]: {len(unplaced.unplaceable)} verdict(s) name an asset this "
            f"target's discovered pool does not hold — or this run built no pool, having been given its "
            f"scope — so every future run re-tests them: "
            f"{_sample(unplaced.unplaceable)}"
        )


def _print_settled_regression_summary(target_name, settled_rows):
    if not target_name or not settled_rows:
        return
    print(
        f"  REGRESSION SETTLED [{target_name}]: {len(settled_rows)} prior finding(s) NOT re-tested — asset "
        f"outside this run's selected scope, or rested less than the regression cooldown (full list with "
        f"the reason per row in plan/check-plan.json): "
        + _sample([f"{row_id} ({asset}: {why})" for row_id, asset, why in settled_rows], width=120)
    )


def _print_cve_research_summary(target_name, cve_research_evidenced):
    if not target_name:
        return
    if cve_research_evidenced:
        print(
            f"  CVE-RESEARCH OK [{target_name}]: discovery sweep evidenced "
            "(an established version, or a documented n/a escape)."
        )
    else:
        print(
            f"  CVE-RESEARCH FAIL [{target_name}]: no evidenced CVE sweep for this run — discovery.json is "
            "missing, empty, or has nothing pinned. Run dast-discovery's sweep (it writes discovery.json "
            "itself), or record a `cves_checked` entry with status 'n/a' and a reason for a genuinely "
            "component-less target."
        )


def _print_known_issues_warning(runs_dir, run_id, target_name, vuln_count):
    if not target_name or not vuln_count:
        return
    payload = kernel_mod.jload(run_folder.known_issues_file(runs_dir, run_id), {})
    issues = payload.get("issues") if isinstance(payload, dict) else None
    status = payload.get("status") if isinstance(payload, dict) else None
    if status == artifact_models_mod.TrackerSyncStatus.COMPLETE.value and isinstance(issues, list):
        print(f"  KNOWN-ISSUES OK [{target_name}]: {len(issues)} tracker issue(s) available for dedup.")
        return
    if status == artifact_models_mod.TrackerSyncStatus.PARTIAL.value and isinstance(issues, list):
        print(
            f"  KNOWN-ISSUES WARN [{target_name}]: partial tracker snapshot; {len(issues)} issue(s) are "
            "available, but one or more configured JQL queries failed."
        )
        return
    print(
        f"  KNOWN-ISSUES WARN [{target_name}]: {vuln_count} vuln verdict(s) recorded but no tracker "
        "snapshot completed, so nothing could be de-duplicated against it. Run "
        "`dast tracker-sync <run_id> --refresh` and resolve the recorded source failure."
    )


def render_assessment(assessment, *, runs_dir):
    print(
        f"AUDIT {assessment.run_id}: {assessment.total_checks} checks | "
        f"backed-by-evidence: {assessment.evidence_backed_checks} | "
        f"downgraded to UNVERIFIED: {len(assessment.downgraded_rows)} | "
        f"not-tested: {assessment.not_tested_count}"
    )
    if assessment.annotation_error:
        print(f"  (could not derive this run's asset annotation: {assessment.annotation_error})")
    if assessment.annotated_rows and not assessment.named_assets and assessment.requirements.assets_named:
        print(
            f"  ASSET-ANNOTATION EMPTY: {assessment.annotated_rows} logged command(s) named none of this "
            "target's assets. On a target whose verdicts must name an asset, that points at an unpopulated "
            "discovery pool rather than at unprobed checks — every asset-scoped verdict below falls back to "
            "its recorder's own probes."
        )
    _print_run_economy(runs_dir, assessment.run_id)
    if assessment.exploration_metrics:
        _print_exploration_summary(assessment.exploration_metrics)
    else:
        _print_extra_check_summary(assessment.extra_check_count)
    _print_prod_validation_summary(
        assessment.prod_validation,
        assessment.prod_validation_required,
        assessment.has_prod_tier,
    )
    _print_prod_validation_gate_summary(assessment.prod_validation_required, assessment.prod_validation.gaps)
    _print_unverified_rows(assessment.downgraded_rows)
    _print_integrity_summary(
        assessment.run_id,
        assessment.reconciliation,
        assessment.logged_count,
        assessment.sequence_gaps,
    )
    integrity_failed = _print_integrity_failures(
        assessment.reconciliation, assessment.logged_count, assessment.sequence_gaps
    )
    _print_required_floor_summary(
        assessment.target_name, assessment.missing_required_check_ids, plan_built=assessment.plan_built)
    _print_unplaced_verdict_summary(assessment.target_name, assessment.unplaced_items)
    _print_settled_regression_summary(assessment.target_name, assessment.settled_regression_rows)
    _print_cve_research_summary(assessment.target_name, assessment.cve_research_evidenced)
    _print_known_issues_warning(runs_dir, assessment.run_id, assessment.target_name, assessment.vuln_verdict_count)
    if assessment.missing_decision_items:
        print(
            f"  DECISION-TRACE FAIL: {len(assessment.missing_decision_items)} confirmed vuln finding(s) with "
            "NO adequate white-box decision trace — an authored trace (real conclusion + seq-anchored steps) "
            "is required; a backfilled stub does NOT count (record via `dast_engine set-decision`): "
            + "; ".join(item[:60] for item in assessment.missing_decision_items)
        )
    else:
        print("  DECISION-TRACE OK: every confirmed vuln finding has an authored white-box decision trace.")
    if assessment.missing_inconclusive_reports:
        print(
            f"  INCONCLUSIVE-REPORT FAIL: {len(assessment.missing_inconclusive_reports)} inconclusive "
            "verdict(s) with real reasoning have NO Inconclusive Finding Report yet (record via "
            "`dast_engine set-inconclusive-finding` — see dast-report-writer.md): "
            + "; ".join(row["item"][:60] for row in assessment.missing_inconclusive_reports)
        )
    else:
        print("  INCONCLUSIVE-REPORT OK: every reasoned inconclusive verdict has a rendered report.")
    return integrity_failed
