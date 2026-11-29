"""CLI adapters for workflow jobs, claims, and agent-authored work."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from dataclasses import dataclass

import pydantic

from dastlib.domain.workflow_models import SESSION_OPEN_JOB_STATUSES, JobStatus, RestartPolicy
from dastlib.run import repair as repair_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.workflow import (
    agent_result as agent_result_mod,
    engine as workflow_engine_mod,
    engine_jobs as engine_jobs_mod,
    engine_models as workflow_engine_models_mod,
    facts as workflow_facts_mod,
    handlers as workflow_handlers_mod,
    store as workflow_store_mod,
)


@dataclass(frozen=True, slots=True)
class WorkflowJobServices:
    """Registry-owned seams needed by workflow job commands."""

    workflow_store: Callable
    workflow_refusal: Callable
    refusal_types: tuple[type[BaseException], ...]


def configure_workflow_apply(parser):
    parser.add_argument("run_id")
    parser.add_argument("--job", required=True, help="the job id the driver handed out")
    parser.add_argument(
        "--claim", required=True, help="the claim token the driver handed out with the job"
    )
    parser.add_argument("--result", required=True, help="the typed result for this job's contract")
    parser.add_argument("--json", action="store_true")


def run_workflow_apply(args, runtime, *, services):
    """Apply a held job result through its contract owner, then settle its claim."""
    if not str(args.claim).strip():
        print(
            "workflow-apply: --claim is the token the driver printed with the job; "
            "read it back with `dast workflow-job <run_id> --job <job_id> --json`",
            file=sys.stderr,
        )
        return 3
    try:
        result = _job_result_payload(args.result)
    except (OSError, ValueError) as error:
        print(f"workflow-apply: cannot read --result {args.result}: {error}", file=sys.stderr)
        return 3
    try:
        ledger = services.workflow_store(runtime).ledger(args.run_id)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-apply", args.run_id, error)
    row = next((job for job in ledger.jobs if job.job_id == args.job), None)
    if row is None:
        print(f"workflow-apply: run {args.run_id} has no job {args.job!r}", file=sys.stderr)
        return 3
    try:
        decision = agent_result_mod.held_decision_for(
            row,
            runs_dir=runtime.layout.runs_dir,
            run_id=args.run_id,
            claim_token=args.claim,
        )
    except OSError as error:
        print(
            f"workflow-apply: this attempt's prepared packet is unreadable: {error}",
            file=sys.stderr,
        )
        return 3
    try:
        outcome = agent_result_mod.apply_agent_result(
            layout=runtime.layout, decision=decision, raw_result=result
        )
    except agent_result_mod.AgentResultRejected as error:
        try:
            settled = services.workflow_store(runtime, writes=True).fail(
                args.run_id,
                row.job_id,
                args.claim,
                {"outcome": "failed", "detail": str(error)},
                repeat_is_futile=True,
            )
        except services.refusal_types as settle_error:
            return services.workflow_refusal("workflow-apply", args.run_id, settle_error)
        payload = {"run_id": args.run_id, "job_id": row.job_id, "outcome": settled.status}
        print(json.dumps(payload, sort_keys=True) if args.json else f"{row.job_id}: {settled.status}")
        return 0
    except (*services.refusal_types, OSError, ValueError, repair_mod.RepairSandboxUnavailable) as error:
        return services.workflow_refusal("workflow-apply", args.run_id, error)
    payload = {"run_id": args.run_id, "job_id": row.job_id, "outcome": outcome}
    print(json.dumps(payload, sort_keys=True) if args.json else f"{row.job_id}: {outcome}")
    return 0


def configure_workflow_retry_stage(parser):
    parser.add_argument("run_id")
    parser.add_argument("--stage", required=True)
    parser.add_argument(
        "--acknowledge-possible-prior-effect",
        action="store_true",
        help="confirm that the durable destination was inspected and repeating the stage is intended",
    )
    parser.add_argument("--json", action="store_true")


def run_workflow_retry_stage(args, runtime, *, services):
    """Release a non-repeatable stage held by its crash-recovery policy."""
    if not args.acknowledge_possible_prior_effect:
        print(
            "workflow-retry-stage: --acknowledge-possible-prior-effect is required",
            file=sys.stderr,
        )
        return 3
    handler = workflow_handlers_mod.HANDLERS_BY_ID.get(args.stage)
    if not (
        (handler is not None and handler.restart == RestartPolicy.FAIL)
        or workflow_engine_mod.is_wave_barrier_id(args.stage)
    ):
        print(
            f"workflow-retry-stage: {args.stage!r} is not a registered non-repeatable stage",
            file=sys.stderr,
        )
        return 3
    store = services.workflow_store(runtime, writes=True)
    try:
        row = next(
            (job for job in store.ledger(args.run_id).jobs if job.job_id == args.stage),
            None,
        )
        if row is None or row.status != JobStatus.FAILED or not row.restart_blocked:
            raise workflow_store_mod.JobConflict(
                f"stage {args.stage!r} is not held after an interrupted non-repeatable effect"
            )
        retried = store.requeue(args.run_id, args.stage)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-retry-stage", args.run_id, error)
    payload = {"run_id": args.run_id, "stage": args.stage, "status": retried.status}
    print(json.dumps(payload, sort_keys=True) if args.json else f"{args.stage}: {retried.status}")
    return 0


def configure_workflow_job(parser):
    parser.add_argument("run_id")
    parser.add_argument("--job", required=True, help="the job id `workflow-next` handed out")
    parser.add_argument("--json", action="store_true", help="print the job's row as one JSON object")


def run_workflow_job(args, runtime, *, services):
    """Print one job row and the work order used by its supervising caller."""
    store = services.workflow_store(runtime)
    try:
        ledger = store.ledger(args.run_id)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-job", args.run_id, error)
    row = next((job for job in ledger.jobs if job.job_id == args.job), None)
    if row is None:
        print(f"workflow-job: run {args.run_id} has no job {args.job!r}", file=sys.stderr)
        return 3
    work_order = workflow_engine_mod.work_order(
        row,
        caveats=workflow_facts_mod.degradation_caveats(runtime.layout.runs_dir, args.run_id),
    )
    payload = {
        **workflow_engine_models_mod.work_order_payload(work_order),
        "run_id": args.run_id,
        "status": row.status,
        "phase": row.phase,
        "attempt": row.attempt,
        "open": row.status in SESSION_OPEN_JOB_STATUSES,
        "workflow_open": row.status in workflow_store_mod.OPEN_JOB_STATUSES,
        "claim_token": row.claim_token,
        "result_ref": row.result_ref,
        "error_ref": row.error_ref,
    }
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(f"{row.job_id}: {row.status} (phase {row.phase}, attempt {row.attempt})")
    return 0


def configure_workflow_job_result(parser):
    parser.add_argument("run_id")
    parser.add_argument("--job", required=True)
    parser.add_argument("--claim", default="", help="the claim token `workflow-next` handed out")
    parser.add_argument("--result", required=True, help="path to the job's structured result")


def _job_result_payload(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def _settle_job(args, runtime, *, name, settle, services):
    store = services.workflow_store(runtime, writes=True)
    if not args.claim:
        print(f"{name}: --claim is the token `workflow-next` handed out with this job", file=sys.stderr)
        return 3
    try:
        payload = _job_result_payload(args.result)
    except (OSError, ValueError) as error:
        print(f"{name}: cannot read a result from {args.result}: {error}", file=sys.stderr)
        return 3
    try:
        settle(store, args.run_id, args.job, args.claim, payload)
    except services.refusal_types as error:
        return services.workflow_refusal(name, args.run_id, error)
    return None


def run_workflow_complete(args, runtime, *, services):
    return _settle_job(
        args,
        runtime,
        name="workflow-complete",
        settle=lambda store, run_id, job, claim, payload: store.complete(
            run_id, job, claim, payload
        ),
        services=services,
    )


def run_workflow_fail(args, runtime, *, services):
    return _settle_job(
        args,
        runtime,
        name="workflow-fail",
        settle=lambda store, run_id, job, claim, payload: store.fail(
            run_id, job, claim, payload
        ),
        services=services,
    )


def configure_workflow_add_job(parser):
    parser.add_argument("run_id")
    parser.add_argument("--parent", default="", help="the job this one was found while working")
    parser.add_argument("--file", required=True, help="path to the work order to add")


def _first_validation_message(error):
    rows = error.errors()
    return str(rows[0].get("msg") or error) if rows else str(error)


def run_workflow_add_job(args, runtime, *, services):
    """Validate and add one agent-authored check job."""
    store = services.workflow_store(runtime, writes=True)
    try:
        payload = _job_result_payload(args.file)
    except (OSError, ValueError) as error:
        print(f"workflow-add-job: cannot read a work order from {args.file}: {error}", file=sys.stderr)
        return 3
    if not isinstance(payload, dict):
        print("workflow-add-job: a work order is a JSON object", file=sys.stderr)
        return 3
    if args.parent:
        payload["parent_job_id"] = args.parent
    payload["origin"] = "agent"
    declared_job_id = payload.pop("job_id", None)
    try:
        candidate = engine_jobs_mod.check_job(
            job_id="",
            **payload,
        )
        # Public identity hashes the caller's uncoerced declaration plus the command-owned executable
        # fields. The canonical default verdict requirement is not caller-declared, so it is excluded.
        candidate_payload = candidate.model_dump(mode="json", exclude_unset=True)
        identity_payload = dict(payload)
        if declared_job_id is not None:
            identity_payload["job_id"] = declared_job_id
        identity_payload.update(
            {
                field: candidate_payload[field]
                for field in ("purpose", "agent_contract", "agent_execution_version")
            }
        )
        candidate.job_id = store.agent_job_id(identity_payload)
        job = store.add_job(args.run_id, candidate)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-add-job", args.run_id, error)
    except pydantic.ValidationError as error:
        print(
            f"workflow-add-job: this is not a work order: {_first_validation_message(error)}",
            file=sys.stderr,
        )
        return 3
    print(json.dumps({"job_id": job.job_id, "status": job.status}, sort_keys=True))
    return None


def configure_workflow_add_scope(parser):
    parser.add_argument("run_id")
    parser.add_argument("--parent", default="", help="the job this asset was found while working")
    parser.add_argument("--file", required=True, help="path to the relation: asset, seed, evidence")


def run_workflow_add_scope(args, runtime, *, services):
    """Admit an agent-proved related asset when the run's scenario accepts it."""
    layout = runtime.layout
    store = services.workflow_store(runtime, writes=True)
    try:
        payload = _job_result_payload(args.file)
    except (OSError, ValueError) as error:
        print(f"workflow-add-scope: cannot read a relation from {args.file}: {error}", file=sys.stderr)
        return 3
    if not isinstance(payload, dict) or not str(payload.get("asset") or "").strip():
        print("workflow-add-scope: a relation is a JSON object naming an `asset`", file=sys.stderr)
        return 3
    if args.parent:
        payload["parent_job_id"] = args.parent
    try:
        status = store.status(args.run_id)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-add-scope", args.run_id, error)
    if not status.scenario_type:
        print(
            f"workflow-add-scope: run {args.run_id!r} resolves to no scenario, so nothing can judge "
            "whether the asset is inside its engagement",
            file=sys.stderr,
        )
        return 4
    try:
        scenario = scenarios_registry_mod.resolve(status.scenario_type)
    except scenarios_registry_mod.UnknownScenario as unknown:
        print(f"workflow-add-scope: {unknown}", file=sys.stderr)
        return 3
    accepted, because = scenario.accepts_related_asset(
        runtime.load_spec(status.target_name) if status.target_name else None,
        asset=payload["asset"],
        discovered=workflow_facts_mod.engagement_assets(layout.runs_dir, args.run_id),
        workspace_dir="",
    )
    if not accepted:
        print(
            f"workflow-add-scope: {payload['asset']} is outside this run's engagement — {because}",
            file=sys.stderr,
        )
        return 4
    try:
        relation = store.add_scope_relation(args.run_id, payload, accepted_because=because)
    except services.refusal_types as error:
        return services.workflow_refusal("workflow-add-scope", args.run_id, error)
    except pydantic.ValidationError as error:
        print(
            f"workflow-add-scope: this is not a relation: {_first_validation_message(error)}",
            file=sys.stderr,
        )
        return 3
    print(
        json.dumps(
            {"asset": relation.asset, "accepted_because": relation.accepted_because},
            sort_keys=True,
        )
    )
    return None
