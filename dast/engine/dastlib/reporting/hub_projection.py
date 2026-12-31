"""Build the report-hub payload from indexed runs and published reports."""

import os

from dastlib import report_tree
from dastlib.domain import report_models as report_models_mod
from dastlib.domain.check_result_models import AUDITED_STATUS_SQL, VerdictStatus


def _tree_href(reports_dir, path):
    """Return one report-tree path in the browser's root-relative URL form."""
    return os.path.relpath(path, reports_dir).replace(os.sep, "/")


def _severity_of(filename):
    lowered = filename.lower()
    if "critical" in lowered:
        return "Critical"
    if "high" in lowered:
        return "High"
    if "medium" in lowered or "_med" in lowered:
        return "Medium"
    if "low" in lowered:
        return "Low"
    return ""


def build_hub_data(db_connection, *, layout, load_spec, engagement, product_families):
    """Return every indexed run and published report in the browser's hub shape."""
    reports_dir = layout.reports_dir
    runs = db_connection.execute(
        "SELECT run_id,run_date,stand,run_type FROM runs ORDER BY run_date DESC, created_at DESC"
    ).fetchall()
    run_entries = []
    for run_id, run_date, stand, run_type in runs:
        counts = dict(
            db_connection.execute(
                f"SELECT {AUDITED_STATUS_SQL},COUNT(*) FROM check_results WHERE run_id=? GROUP BY 1", (run_id,))
        )
        run_entries.append(
            report_models_mod.HubRunEntry(
                run_id=run_id,
                date=run_date,
                stand=stand,
                type=run_type,
                status=report_models_mod.HubRunStatus(
                    vuln=counts.get(VerdictStatus.VULN, 0),
                    safe=counts.get(VerdictStatus.SAFE, 0),
                    not_tested=counts.get(VerdictStatus.NOT_TESTED, 0),
                ),
                href=_tree_href(reports_dir, report_tree.run_index(reports_dir, run_id)),
            )
        )

    programs = {}
    for product_family in product_families(
        targets_dir=layout.target_specs_dir,
        reports_dir=reports_dir,
        load_spec=load_spec,
    ):
        if not os.path.isdir(report_tree.program_dir(reports_dir, product_family)):
            continue
        programs[product_family] = [
            report_models_mod.ProgramReportLink(
                label=filename[:-5],
                href=_tree_href(
                    reports_dir,
                    report_tree.finding_report(reports_dir, product_family, filename[:-5]),
                ),
                severity=_severity_of(filename),
            )
            for filename in report_tree.program_report_names(reports_dir, product_family)
        ]
    finding_rows = db_connection.execute("SELECT finding_id,title,severity FROM findings ORDER BY severity").fetchall()
    cells = {
        f"{row[0]}|{row[1]}": row[2]
        for row in db_connection.execute("SELECT finding_id,run_id,status FROM finding_status")
    }
    matrix = report_models_mod.MatrixData(
        findings=[
            report_models_mod.MatrixFinding(id=row[0], title=row[1] or row[0], severity=row[2] or "")
            for row in finding_rows
        ],
        runs=[row[0] for row in runs],
        cells=cells,
    )
    return report_models_mod.HubData(
        engagement=engagement,
        runs=run_entries,
        programs=programs,
        matrix=matrix,
    ).model_dump(mode="json", by_alias=True)
