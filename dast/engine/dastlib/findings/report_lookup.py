"""Which published report belongs to a recorded verdict.

One resolver for every reader that links a verdict to its report or shows what the report states, so the link
and the statement come from the same finding.
"""

from __future__ import annotations

import os

from dastlib import finding_sidecar as finding_sidecar_mod, report_tree
from dastlib.triage import board as triage_mod


def reported_finding(stored_findings, reports_dir, program, run_id, item, target="", *, verdict_id="", results=None):
    """The published finding that reports this verdict and has a rendered page, or None.

    `stored_findings` is what the run published (`finding_sidecar.for_run`). A verdict with an assigned identity
    is matched by it, or by its exact item and asset where the report carries no identity, and never by name or
    title. One recorded before identities existed is matched by its label, then by the names and titles reports
    carried then.
    """
    if verdict_id or target:
        exact = _rendered(
            finding_sidecar_mod.for_result_identity(
                stored_findings, item=item, target=target, verdict_id=verdict_id, results=results,
            ),
            reports_dir, program,
        )
        if len(exact) == 1:
            return exact[0]
        if verdict_id:
            return None
    base = _legacy_report_base(reports_dir, program, run_id, item)
    return finding_sidecar_mod.read(report_tree.finding_sidecar(reports_dir, program, base)) if base else None


def told_by(stored_findings, results, verdict):
    """The verdicts whose reports tell this finding now; none when it states none.

    Its own while that is still stored, also after the finding was left to other reports: it is withdrawn only once
    theirs are written with it.
    """
    if verdict.states_a_finding and finding_sidecar_mod.for_result_identity(
        stored_findings, item=verdict.item, target=verdict.target, verdict_id=verdict.identity, results=results,
    ):
        return (verdict,)
    return results.reported_in(verdict)


def report_href(program, finding):
    """The link a run's page opens a published finding by, blank for None."""
    return f"../../{program}/{finding.base}.html" if finding is not None else ""


def _rendered(findings, reports_dir, program):
    return [row for row in findings if os.path.isfile(report_tree.finding_report(reports_dir, program, row.base))]


def _legacy_report_base(reports_dir, program, run_id, item):
    """The base name of the report a verdict without an assigned identity is told by, or `""`."""
    report_dir = report_tree.program_dir(reports_dir, program)
    if not os.path.isdir(report_dir):
        return ""
    prefix = report_tree.finding_base_prefix(run_id, item)
    for base_name in (prefix, f"{prefix}{report_tree.INCONCLUSIVE_SUFFIX}", f"_auto_{prefix}"):
        if os.path.exists(report_tree.finding_report(reports_dir, program, base_name)):
            return base_name
    # The board owns the legacy filename classification shared by report readers.
    candidates = [
        filename
        for filename in sorted(os.listdir(report_dir))
        if filename.endswith(".html") and not triage_mod.ignored_report(filename)
    ]
    wanted_item = (item or "").strip()
    wanted_tokens = set(triage_mod.norm_title(item).split())
    best_overlap = 0
    best_filename = ""
    for filename in candidates:
        report_path = os.path.join(report_dir, filename)
        stored = triage_mod.read_finding_sidecar(triage_mod.sidecar_path_for(report_path))
        if stored and wanted_item and stored.source_item.strip() == wanted_item:
            return filename.removesuffix(".html")
        title = (stored.title if stored else "") or triage_mod.report_meta(report_path, filename)[0]
        overlap = len(wanted_tokens & set(triage_mod.norm_title(title).split()))
        if overlap > best_overlap:
            best_overlap = overlap
            best_filename = filename
    return best_filename.removesuffix(".html") if best_overlap >= 3 else ""
