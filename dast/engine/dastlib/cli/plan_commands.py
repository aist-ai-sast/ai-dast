"""CLI parser configuration and adapters for plan and gate operations."""

from __future__ import annotations

import json
import sys

from dastlib.domain.plan_models import PLAN_SECTIONS, SETTABLE_PLAN_ROW_STATUSES
from dastlib.domain.policy import AnswerSource
from dastlib.domain.run_phases import PHASES
from dastlib.run import plan_queries, plan_state as plan_state_mod, run_state_mutations
from dastlib.workflow import (
    check_namespace as check_namespace_mod,
    gates as workflow_gates_mod,
    run_operations,
)


def _configure_explore_plan(parser):
    parser.add_argument("target")
    parser.add_argument("--top", type=int, default=8)


def _run_explore_plan(args, runtime):
    return plan_queries.cmd_explore_plan(args, load_spec=runtime.load_spec, history_db=runtime.history_db())


#: How many change-driven candidates `plan-build` takes. Named because the dispatcher issues the same
#: call and a second literal would drift from the flag's own default.
PLAN_BUILD_TOP = 8


def _configure_plan_build(parser):
    parser.add_argument("run_id")
    parser.add_argument("--target", default="")
    parser.add_argument("--top", type=int, default=PLAN_BUILD_TOP)
    parser.add_argument(
        "--assets-file",
        dest="assets_file",
        default="",
        help="network-scenario targets only: assets-scoped.json (from `perimeter-select`) to generate the "
        "floor's (asset x network_checks[].skill) rows for the assets THIS run selected. Not the "
        "discovered pool: a floor built from the pool holds rows for assets nobody selected, and `audit` "
        "fails the run on every one of them",
    )


def _run_plan_build(args, runtime):
    # The CHECK-namespace resolver, not the any-kind skill index: a plan row's skill becomes a check job
    # invoked as `/checks:<name>`, so the planner and the packet builder answer "is this a check" with
    # the same function.
    status = plan_state_mod.cmd_plan_build(
        args,
        layout=runtime.layout,
        load_spec=runtime.load_spec,
        history_db=runtime.history_db(),
        check_skill_path=lambda skill: check_namespace_mod.check_skill_path(runtime.layout.project_root, skill),
    )
    if status:
        return status
    # Leads proposed before this run knew what it can perform were refused for that reason alone; now
    # that the plan has bound it, each is judged again and waits for a place. A run built by hand has no
    # ledger to offer from.
    store = run_operations.existing_run_store(
        runtime, args.run_id, redactor=run_operations.host_redactor(runtime),
    )
    for job_id in store.readmit_retained_proposals(args.run_id):
        print(f"plan-build: retained lead {job_id} now waits for a place")
    return None


def _configure_plan_mark(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--section",
        required=True,
        choices=list(PLAN_SECTIONS),
    )
    parser.add_argument("--id", required=True)
    parser.add_argument(
        "--status", required=True, choices=[status.value for status in SETTABLE_PLAN_ROW_STATUSES],
    )


def _run_plan_mark(args, runtime):
    return plan_state_mod.cmd_plan_mark(args, runs_dir=runtime.layout.runs_dir)


def _configure_state_set(parser):
    parser.add_argument("run_id")
    # Plan models own the phase vocabulary consumed by CLI choices.
    parser.add_argument("--phase", default=None, choices=PHASES)
    parser.add_argument("--wave", type=int, default=None)
    parser.add_argument("--runbook-done", dest="runbook_done", choices=["true", "false"], default=None)
    parser.add_argument(
        "--change-analysis-done",
        dest="change_analysis_done",
        choices=["true", "false"],
        default=None,
    )
    parser.add_argument("--audit-done", dest="audit_done", choices=["true", "false"], default=None)
    parser.add_argument("--verify-add", action="append", default=[])
    parser.add_argument("--verify-remove", action="append", default=[])
    parser.add_argument("--prodval-add", action="append", default=[])
    parser.add_argument("--prodval-remove", action="append", default=[])
    parser.add_argument("--report-add", action="append", default=[])
    parser.add_argument("--report-remove", action="append", default=[])


def _run_state_set(args, runtime):
    layout = runtime.layout
    return run_state_mutations.cmd_state_set(
        args, runs_dir=layout.runs_dir, project_root=layout.project_root, database_path=layout.database_path
    )


def _configure_record_coverage(parser):
    parser.add_argument("run_id")


def _run_record_coverage(args, runtime):
    return run_state_mutations.cmd_record_coverage(
        args,
        runs_dir=runtime.layout.runs_dir,
        load_spec=runtime.load_spec,
        operator_workspace_dir=runtime.layout.operator_workspace_dir,
    )


def _configure_gate_answer(parser):
    parser.add_argument("run_id")
    parser.add_argument("--gate", required=True, help="the gate this answer settles")
    parser.add_argument(
        "--answer", required=True, help="the value it was answered WITH — the stand, the connection mode, the approval"
    )
    parser.add_argument("--detail", default="", help="anything a reader of the run record needs")


def _run_gate_answer(args, runtime):
    """Record the operator's answer to a gate that is passed by a value rather than by degrading.

    Refuses a gate this run's scenario and the core do not declare: an answer recorded against a name
    nothing asks for reads as a settled gate and settles nothing.
    """
    runs_dir = runtime.layout.runs_dir
    declared = workflow_gates_mod.for_run(runs_dir, args.run_id, load_spec=runtime.load_spec)
    gate = workflow_gates_mod.declared_gate(declared, args.gate)
    if gate is None:
        print(
            f"gate-answer: gate {args.gate!r} is not one this run declares ({', '.join(sorted(declared)) or 'none'})",
            file=sys.stderr,
        )
        return 3
    if not gate.takes_value:
        print(
            f"gate-answer: gate {args.gate!r} is passed by degrading, not by an answer — "
            f"`dast gate-degraded` records that",
            file=sys.stderr,
        )
        return 3
    row = workflow_gates_mod.record_answer(
        runs_dir, args.run_id, gate.name, answer=args.answer, source=AnswerSource.OPERATOR, detail=args.detail
    )
    print(json.dumps(row, default=str))
    return 0


def _configure_gate_degraded(parser):
    parser.add_argument("run_id")
    # Named, not free: the gate's own declaration supplies the policy path and the value that authorises
    # the degrade, so the two can never be recorded as something the scenario does not declare.
    parser.add_argument("--gate", required=True, help="the scenario gate that degraded")
    parser.add_argument("--detail", default="", help="what the run lost by continuing")


def _run_gate_degraded(args, runtime):
    layout = runtime.layout
    return run_state_mutations.cmd_gate_degraded(
        args, runs_dir=layout.runs_dir, project_root=layout.project_root, database_path=layout.database_path
    )


# ---------------- the target registry ----------------
