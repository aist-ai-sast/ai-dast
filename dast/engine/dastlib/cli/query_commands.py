"""Read-only CLI queries over schemas and recorded run artifacts."""

from __future__ import annotations

import json
import sys

from dastlib.domain import schemas as schemas_mod
from dastlib.domain.plan_models import CHECK_STATUSES, PLAN_SECTIONS, PlanRowStatus
from dastlib.findings import audit_runtime as audit_runtime_mod
from dastlib.run import inventory as inventory_mod, plan_state as plan_state_mod


def configure_schema(parser):
    parser.add_argument(
        "artifact",
        nargs="?",
        default="",
        choices=["", *sorted(schemas_mod.ARTIFACT_MODELS)],
        help="the run artifact to describe; omit to list the names",
    )


def run_schema(args, _runtime):
    if not args.artifact:
        print("\n".join(sorted(schemas_mod.ARTIFACT_MODELS)))
        return
    print(json.dumps(schemas_mod.ARTIFACT_MODELS[args.artifact].model_json_schema(), indent=2))


def configure_plan_row(parser):
    parser.add_argument("run_id")
    parser.add_argument("--section", required=True, choices=list(PLAN_SECTIONS))
    parser.add_argument("--id", default="", help="the row's id, as the plan holds it")
    parser.add_argument("--skill", default="", help="address a row with no id by its skill")
    parser.add_argument("--scope", default="", help="narrow a --skill match to one scope")


def configure_run_files(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--name",
        default="",
        help=(
            "narrow to one artifact, named as this command prints it "
            "(e.g. artifacts/discovery.json)"
        ),
    )


def run_run_files(args, runtime):
    return inventory_mod.cmd_run_files(args, layout=runtime.layout)


def configure_plan_rows(parser):
    parser.add_argument("run_id")
    parser.add_argument("--section", required=True, choices=list(PLAN_SECTIONS))
    parser.add_argument(
        "--status",
        default="",
        choices=["", *(status.value for status in PlanRowStatus)],
        help="narrow to one row status — omit for every row of the section",
    )


def run_plan_rows(args, runtime):
    return plan_state_mod.cmd_plan_rows(args, layout=runtime.layout)


def run_plan_row(args, runtime):
    if not (args.id or args.skill):
        print("plan-row: pass --id or --skill", file=sys.stderr)
        return 3
    return plan_state_mod.cmd_plan_row(args, layout=runtime.layout)


def configure_decision(parser):
    parser.add_argument("run_id")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--item", default="", help="an unambiguous recorded label")
    selector.add_argument("--verdict-id", default="", help="engine-owned result identity from recorded")
    parser.add_argument(
        "--target",
        default="",
        help=(
            "the asset the decision named; part of the key `set-decision` wrote, so pass what it "
            "was given"
        ),
    )


def run_decision(args, runtime):
    return audit_runtime_mod.cmd_decision(args, runs_dir=runtime.layout.runs_dir)


def configure_verdict(parser):
    parser.add_argument("run_id")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--item", default="", help="an unambiguous recorded label")
    selector.add_argument("--verdict-id", default="", help="engine-owned result identity from recorded")
    parser.add_argument(
        "--target",
        default="",
        help="the asset the verdict named; only narrows an item recorded on multiple assets",
    )


def run_verdict(args, runtime):
    return audit_runtime_mod.cmd_verdict(args, runs_dir=runtime.layout.runs_dir)


def configure_recorded(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--status",
        default="",
        choices=["", *CHECK_STATUSES],
        help="narrow to one recorded status",
    )


def run_recorded(args, runtime):
    return audit_runtime_mod.cmd_recorded(args, runs_dir=runtime.layout.runs_dir)
