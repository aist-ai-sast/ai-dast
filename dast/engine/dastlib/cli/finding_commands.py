"""CLI adapters for finding, decision, analysis, and recon mutations."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass

from dastlib.domain.analysis_models import ORIGIN_AUTHORED, ORIGINS
from dastlib.domain.check_result_models import PRODVAL_PREFIX, VerdictStatus
from dastlib.domain.finding_models import GRADES, FindingSeverity
from dastlib.domain.plan_models import CHECK_STATUSES
from dastlib.findings import mutation_runtime as mutation_runtime_mod


@dataclass(frozen=True, slots=True)
class FindingCommandServices:
    """Registry-owned report-board callbacks used by finding mutations."""

    triage_refresh: Callable
    triage_export: Callable
    triage_board_write: Callable


def _severity(text):
    severity = FindingSeverity.model_validate_json(text)
    if not severity.label:
        raise argparse.ArgumentTypeError(f"`label` must be one of {', '.join(GRADES)}")
    return severity


def configure_check(parser):
    parser.add_argument("--run-id", dest="run_id", default="")
    parser.add_argument("--target", required=True)
    parser.add_argument("--item", required=True)
    parser.add_argument("--status", required=True, choices=list(CHECK_STATUSES))
    parser.add_argument("--hypothesis", default="")
    parser.add_argument("--reasoning", default="")
    parser.add_argument("--evidence-seqs", dest="evidence_seqs", default="")
    parser.add_argument("--evidence-files", dest="evidence_files", default="")
    parser.add_argument(
        "--severity", type=_severity, default=None,
        help=f"JSON object with {', '.join(FindingSeverity.model_fields)}; the finding's report needs a label",
    )
    parser.add_argument(
        "--check-id",
        dest="check_id",
        required=True,
        help=f"nonblank registered plan-row/workflow-job id; use {PRODVAL_PREFIX}<id> for production validation",
    )


def run_check(args, runtime):
    return mutation_runtime_mod.cmd_check(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        render_finding=render_finding(runtime),
        render_inconclusive_finding=render_inconclusive_finding(runtime),
    )


def configure_run_id_and_file(parser):
    parser.add_argument("run_id")
    parser.add_argument("--file", default="")


def run_set_analysis(args, runtime):
    layout = runtime.layout
    return mutation_runtime_mod.cmd_set_analysis(
        args,
        runs_dir=layout.runs_dir,
        project_root=layout.project_root,
        database_path=layout.database_path,
    )


def run_set_recon(args, runtime):
    layout = runtime.layout
    return mutation_runtime_mod.cmd_set_recon(
        args,
        runs_dir=layout.runs_dir,
        project_root=layout.project_root,
        database_path=layout.database_path,
    )


def configure_retract_finding(parser):
    parser.add_argument(
        "--report",
        required=True,
        help="substring of the rendered report's path under the reports dir (e.g. a slug fragment)",
    )
    parser.add_argument("--reason", required=True, help="why the finding was overturned")
    parser.add_argument("--run-id", dest="run_id", default="", help="the run that overturned it")
    parser.add_argument("--all", action="store_true", help="retract every report the substring matches")


def run_retract_finding(args, runtime):
    return mutation_runtime_mod.cmd_retract_finding(
        args,
        reports_dir=runtime.layout.reports_dir,
        history_db=runtime.history_db(),
    )


def render_finding(runtime):
    from dastlib.reporting import findings as finding_reports_mod

    return lambda c, rid, fj, out_dir: finding_reports_mod.render_finding(
        c, rid, fj, out_dir, layout=runtime.layout
    )


def render_inconclusive_finding(runtime):
    from dastlib.reporting import findings as finding_reports_mod

    return lambda c, rid, fj, out_dir: finding_reports_mod.render_inconclusive_finding(
        c, rid, fj, out_dir, layout=runtime.layout
    )


def run_set_finding(args, runtime):
    return mutation_runtime_mod.cmd_set_finding(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        render_finding=render_finding(runtime),
    )


def run_set_inconclusive_finding(args, runtime, *, services):
    return mutation_runtime_mod.cmd_set_inconclusive_finding(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        render_inconclusive_finding=render_inconclusive_finding(runtime),
        refresh_board=services.triage_refresh(runtime),
        export_board=services.triage_export(runtime),
        write_board=services.triage_board_write(runtime),
    )


def configure_set_decision(parser):
    parser.add_argument("run_id")
    parser.add_argument("--item", required=True)
    parser.add_argument("--target", default="")
    parser.add_argument("--verdict", default=VerdictStatus.VULN)
    parser.add_argument("--summary", default="")
    parser.add_argument("--conclusion", default="")
    parser.add_argument("--flow", default="")
    parser.add_argument(
        "--observed",
        default="",
        help='response excerpts keyed by seq: "463=HTTP 200 uid=997|476=not present". A seq named here '
        "and not in --flow becomes a step of its own, carrying the measurement without a sentence",
    )
    parser.add_argument("--ruled-out", dest="ruled_out", default="", help="why this is not a false positive")
    parser.add_argument("--origin", default=ORIGIN_AUTHORED, choices=ORIGINS)


def run_set_decision(args, runtime):
    layout = runtime.layout
    return mutation_runtime_mod.cmd_set_decision(
        args,
        runs_dir=layout.runs_dir,
        project_root=layout.project_root,
        database_path=layout.database_path,
    )
