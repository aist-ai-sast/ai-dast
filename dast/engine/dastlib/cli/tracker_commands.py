"""CLI adapters for tracker synchronization, lookup, and publication."""

from __future__ import annotations

import argparse

from dastlib import secret_scrub as secret_scrub_mod, tracker as tracker_mod
from dastlib.registry import spec_models


def configure_tracker_sync(parser):
    parser.add_argument("run_id")
    parser.add_argument("--refresh", action="store_true", help="replace an existing run artifact")
    parser.add_argument(
        "--assets-file",
        default="",
        help=(
            "scenario-resolved selected surface; required on first sync when the tracker uses "
            "selected assets"
        ),
    )


def configure_tracker_issues(parser):
    parser.add_argument("run_id")
    parser.add_argument("--key", default="")
    parser.add_argument("--asset", default="")
    parser.add_argument(
        "--purpose", choices=tuple(spec_models.TrackerQueryPurpose), default="",
    )
    parser.add_argument("--candidate", default="", help="rank summaries against this candidate text")
    parser.add_argument("--limit", type=_positive_int, default=20)


def configure_tracker_record(parser):
    parser.add_argument("run_id")
    parser.add_argument("--finding", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--url", required=True)


def run_tracker_sync(args, runtime):
    layout = runtime.layout
    return tracker_mod.cmd_tracker_sync(
        args,
        runs_dir=layout.runs_dir,
        org=runtime.settings.org,
        project_root=layout.project_root,
        database_path=layout.database_path,
    )


def run_tracker_issues(args, runtime):
    return tracker_mod.cmd_tracker_issues(args, runs_dir=runtime.layout.runs_dir)


def run_tracker_record(args, runtime):
    return tracker_mod.cmd_tracker_record(
        args,
        runs_dir=runtime.layout.runs_dir,
        org=runtime.settings.org,
        redactor=secret_scrub_mod.project_redactor(
            runtime.layout.project_root,
            runtime.layout.database_path,
        ),
    )


def _positive_int(value):
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed
