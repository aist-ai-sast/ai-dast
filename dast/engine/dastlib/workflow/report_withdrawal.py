"""Keep in the report tree only what a run still stands behind."""

from __future__ import annotations

from dastlib import report_tree, tracker_publication
from dastlib.domain.workflow_models import WorkflowOperation
from dastlib.findings import authored_artifact_store as artifact_store_mod, check_publication as check_publication_mod
from dastlib.workflow import queue_updates as queue_updates_mod


def withdraw_replaced(store, run_id, *, layout):
    """Take out each report whose finding was cleared, or is now written up in other reports.

    The dispatch loop asks on every pass, between jobs: a report is never taken from under the job that writes it,
    and a pass that was cut short is finished by the next.
    """
    results = check_publication_mod.projected_recorded_results(layout.runs_dir, run_id)
    current = queue_updates_mod.current_reports(store.ledger(run_id).jobs, results)
    for report in artifact_store_mod.replaced_reports(run_id, results, current, layout=layout):
        # The job first: cut short here, the report is still in the tree and is found again.
        store.withdraw_report(run_id, report.source_verdict_id)
        report_tree.remove_finding(layout.reports_dir, report.program, report.base)
        issues = tracker_publication.recorded_issues(layout.runs_dir, run_id, report.source_verdict_id, results)
        store.record_event(
            run_id, WorkflowOperation.FINDING_STORED,
            f"report withdrawn, its finding is cleared or reported elsewhere: {report.title}"
            + (f"; its tracker issue {', '.join(issues)} stays open for a person to settle" if issues else ""),
        )
