"""Assemble finding data for reports."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dastlib import report_tree, templating as templating_mod
from dastlib.domain import finding_models as finding_models_mod
from dastlib.findings import check_publication as check_publication_mod
from dastlib.reporting import evidence as evidence_mod
from dastlib.run import activity_writer as activity_writer_mod

#: The class a grade is drawn with, for a curated report's `.sev` and an inconclusive report's dashed
#: `.sev-est` alike — the two differ by the element they sit on, not by what a grade is called. Every
#: grade the field accepts has one, `info` included: guidance says an unconfirmed finding worth no more
#: than informational is not written up, but a value the vocabulary accepts is drawn as itself rather
#: than as some other grade.
_GRADE_CLASSES = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info"}

#: What a report carrying no grade, or one outside the vocabulary, is drawn as — reachable for a report
#: written before the write boundary refused those. `low` would read as a grade the author never assigned.
_UNGRADED_CLASS = "ungraded"

#: How much of a logged command's captured response a finding report inlines under its step.
_RESPONSE_PREVIEW_BYTES = 2500


@dataclass(frozen=True)
class LoggedStep:
    """One activity row a finding step cites: what was run, and what came back."""

    seq: object
    command: str
    response: str


def _logged_steps(db_connection, run_id, runs_dir, steps):
    """Pair steps with existing cited activity rows, preserving citation order."""
    activity = {
        row[0]: row
        for row in db_connection.execute(
            f"SELECT seq,command,evidence_file FROM activity WHERE run_id=? AND {activity_writer_mod.EXECUTED_SQL}",
            (run_id,),
        )
    }

    def logged(seq):
        row = activity.get(int(seq)) if str(seq).isdigit() else None
        if not row:
            return None
        activity_seq, command, evidence_file = row
        response = evidence_mod.cited_response(
            runs_dir, run_id, evidence_file, limit=_RESPONSE_PREVIEW_BYTES)
        return LoggedStep(seq=activity_seq, command=command, response=response)

    return [(step, [row for row in (logged(seq) for seq in step.from_seqs) if row is not None]) for step in steps]


def _run_report_href(reports_dir, run_id, out_dir):
    """The run report's address relative to the directory this finding report is written into."""
    return os.path.relpath(report_tree.run_index(reports_dir, run_id), out_dir)


def _verdict_reasoning(runs_dir, run_id, finding):
    """The reasoning of the verdict this finding was written from, blank when the run records no such verdict."""
    recorded = check_publication_mod.recorded_results(runs_dir, run_id)
    return next((row.reasoning for row in recorded.rows if row.identity == finding.source_verdict_id), "")


def render_finding(db_connection, run_id, finding_payload, out_dir, *, layout):
    """Render a confirmed finding's report."""
    finding = (
        finding_payload
        if isinstance(finding_payload, finding_models_mod.CuratedFinding)
        else finding_models_mod.CuratedFinding.model_validate(finding_payload)
    )
    severity_label = finding.severity.label.strip()
    return templating_mod.render(
        layout.report_templates_dir,
        "finding.html.j2",
        finding=finding,
        reasoning=_verdict_reasoning(layout.runs_dir, run_id, finding),
        severity_label=severity_label,
        severity_class=_GRADE_CLASSES.get(finding.authored_grade.lower(), _UNGRADED_CLASS),
        steps=_logged_steps(db_connection, run_id, layout.runs_dir, finding.steps),
        run_report_href=_run_report_href(layout.reports_dir, run_id, out_dir),
    )


def render_inconclusive_finding(db_connection, run_id, finding_payload, out_dir, *, layout):
    """Render a source-confirmed-but-not-live-verified finding's report."""
    finding = (
        finding_payload
        if isinstance(finding_payload, finding_models_mod.InconclusiveFinding)
        else finding_models_mod.InconclusiveFinding.model_validate(finding_payload)
    )
    return templating_mod.render(
        layout.report_templates_dir,
        "inconclusive.html.j2",
        finding=finding,
        run_id=run_id,
        reasoning=_verdict_reasoning(layout.runs_dir, run_id, finding),
        severity_class=_GRADE_CLASSES.get(finding.authored_grade.lower(), _UNGRADED_CLASS),
        setup_steps=_logged_steps(db_connection, run_id, layout.runs_dir, finding.setup_steps),
        repro_steps=_logged_steps(db_connection, run_id, layout.runs_dir, finding.repro_steps),
        run_report_href=_run_report_href(layout.reports_dir, run_id, out_dir),
    )
