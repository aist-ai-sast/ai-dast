"""Run-level insight helpers used by audit, reporting, and triage.

Each function derives one run-level answer from artifacts that already exist — the plan, the activity
trail, the recorded verdicts, the report tree — and writes nothing. Where those artifacts live and what
this module may not resolve for itself are the package docstring's.
"""

from __future__ import annotations

import collections

from dastlib import kernel as kernel_mod, ledger_view as ledger_view_mod, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    report_models as report_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.domain.queue_review_models import QuestionDecision, QuestionGrounds
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import plan_persistence as plan_persistence_mod
from dastlib.triage import board as triage_mod
from dastlib.workflow import result_identity as result_identity_mod


def _discovery_artifact_payload(runs_dir, run_id):
    """Raw discovery.json payload for this run, or {} if absent/unreadable."""
    return kernel_mod.jload(run_folder.discovery_file(runs_dir, run_id), {})


def floor_check_ids(runs_dir, run_id):
    """The checks THIS run is accountable for — its plan's floor and the findings it
    re-tests — or `None` when the run never built its plan, so what it owed is unknown.

    `plan-build` writes the run's floor into `plan/check-plan.json`: the rows of the assets the run's tier
    addresses, or for a network target the rows generated per selected asset and skill. No spec-wide list
    stands in for an unbuilt plan: it would hold the run to every tier's rows, or to none at all.

    A floor row the per-run budget deferred (`deferred-rotation`) is NOT part of what this run is
    accountable for: the limit outranks the floor, so the deferred rows are left to the next run's own plan
    rather than owed here. Only the planner sets that status — an agent cannot — so excluding them
    relaxes the gate for exactly the rows the engine itself deferred.
    """
    plan = plan_persistence_mod.load_built_plan(runs_dir, run_id)
    if plan is None:
        return None
    settled = plan_models_mod.SETTLED_PLAN_ROW_STATUSES
    return tuple(row.id for row in (*plan.floor, *plan.retest) if row.id and row.status not in settled)


def cve_research_evidence(discovery_payload):
    """Evaluate the CVE-sweep hard gate's evidence bar (monthly-dast Phase 8 / audit CVE-RESEARCH
    gate): a sweep that never ran, or one that established no version, is not evidence. A documented
    n/a escape (a `cves_checked` entry with status 'n/a' and a non-empty reason) passes without a
    version, for a genuinely component-less target.

    Read through the artifact model, so this gate and the run index count the same rows.
    """
    discovery = artifact_models_mod.DiscoveryArtifact.model_validate(discovery_payload or {})
    documented_na_escape = any(row.status == "n/a" and row.reason.strip() for row in discovery.cves_checked)
    evidenced = bool(discovery.cves_checked) and (bool(discovery.version_fingerprints) or documented_na_escape)
    return {"evidenced": evidenced, "cves_checked": discovery.cves_checked}


def recorded_check_ids(db_connection, run_id):
    """The check ids this run recorded any verdict against.

    One owner, because it is the predicate the audit holds the run's floor to AND the one the
    exploration metrics count against: two copies would let a filter added to one disagree with
    the other about what "covered" means.
    """
    return {
        row[0]
        for row in db_connection.execute(
            "SELECT DISTINCT check_id FROM check_results WHERE run_id=? AND check_id IS NOT NULL AND check_id!=''",
            (run_id,),
        )
    }


def agent_raised_verdict_count(runs_dir, run_id):
    """How many of this run's verdicts name work an agent raised rather than the plan.

    One owner for two operator-facing numbers — the audit's beyond-floor line and the report's
    `novel` — which can only ever disagree by one of two copies being changed alone.
    """
    # Lifecycle owns the consistent snapshot used for verdicts and provenance.
    from dastlib.run import lifecycle as lifecycle_mod

    with lifecycle_mod.transaction(runs_dir, run_id):
        verdicts = check_result_models_mod.RecordedCheckResults.from_list(
            lifecycle_mod.load_json(run_folder.check_results_file(runs_dir, run_id), [])
        )
        return sum(
            1
            for row in verdicts.rows
            if (
                (
                    source := result_identity_mod.registered_check_source(
                        runs_dir, run_id, row.check_id, load_json=lifecycle_mod.load_json
                    )
                )
                and source.origin == workflow_models_mod.JobOrigin.AGENT
            )
        )


def question_outcomes(runs_dir, run_id):
    """How the questions a review kept ended, by the grounds that ordered them."""
    ledger = ledger_view_mod.projected_ledger(runs_dir, run_id)
    asked = [row for row in ledger.rejected_proposals
             if row.review is not None and row.review.decision == QuestionDecision.NEW]
    status_by_job = collections.defaultdict(list)
    for verdict in check_publication_mod.projected_recorded_results(runs_dir, run_id).source_verdicts().rows:
        status_by_job[verdict.check_id].append(verdict.status)
    outcomes = []
    for grounds in QuestionGrounds:
        jobs = [row.admitted_job_id for row in asked if row.review.grounds == grounds]
        if jobs:
            verdicts = collections.Counter(status for job in jobs if job for status in status_by_job.get(job, ()))
            outcomes.append(report_models_mod.QuestionOutcomes(
                grounds=grounds, asked=len(jobs), checked=sum(bool(job) for job in jobs), verdicts=dict(verdicts)))
    return outcomes


def exploration_rows(runs_dir, run_id):
    """The exploration menu this run drew from: its materialised plan's menu rows, none before it built one.

    The plan holds only the entries of the assets the run's tier addresses; a stored plan may also hold
    backlog leads, which are not menu rows.
    """
    plan = plan_persistence_mod.load_built_plan(runs_dir, run_id)
    if plan is None:
        return ()
    return tuple(row for row in plan.explore if row.origin == plan_models_mod.PlanRowOrigin.EXPLORATION)


def exploration_metrics(db_connection, run_id, *, runs_dir):
    """Summarize floor, exploration, and novel-check coverage for a run."""
    required_check_ids = floor_check_ids(runs_dir, run_id)
    exploration = exploration_rows(runs_dir, run_id)
    covered_check_ids = recorded_check_ids(db_connection, run_id)

    completed_floor_checks = [check_id for check_id in required_check_ids or () if check_id in covered_check_ids]
    untouched_exploration = [row.id for row in exploration if row.id not in covered_check_ids]
    novel_check_count = agent_raised_verdict_count(runs_dir, run_id)

    discovery_cve_research = cve_research_evidence(_discovery_artifact_payload(runs_dir, run_id))
    return report_models_mod.ExplorationMetrics(
        floor=report_models_mod.FloorCoverage(
            done=len(completed_floor_checks), total=len(required_check_ids or ()),
            planned=required_check_ids is not None),
        explore=report_models_mod.MenuCoverage(
            done=len(exploration) - len(untouched_exploration), total=len(exploration),
            untouched=untouched_exploration),
        novel=novel_check_count,
        cve_swept=bool(discovery_cve_research["cves_checked"]),
        cve_research_evidenced=discovery_cve_research["evidenced"],
        questions=question_outcomes(runs_dir, run_id),
    )


def distinct_vulnerability_count(verdicts):
    """How many distinct vulnerabilities a run confirmed, clustering verdicts by title.

    A run records one verdict per (target x checklist item), so one vulnerability reached through two
    items counts twice in the raw total. Two titles join a cluster when they share two normalized
    tokens — the same normalisation the board keys a finding by, so the report and the board do not
    disagree about how many things a run found.
    """
    token_clusters = []
    for verdict in verdicts:
        if verdict.status != VerdictStatus.VULN:
            continue
        title_tokens = set(triage_mod.norm_title(verdict.item).split())
        if not title_tokens:
            token_clusters.append(title_tokens)
            continue
        matching_cluster = next((cluster for cluster in token_clusters if len(title_tokens & cluster) >= 2), None)
        if matching_cluster is not None:
            matching_cluster |= title_tokens
        else:
            token_clusters.append(title_tokens)
    return len(token_clusters)
