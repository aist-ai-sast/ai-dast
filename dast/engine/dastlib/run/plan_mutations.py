"""Plan mutation, gate-degradation, coverage, and run-state commands."""

from __future__ import annotations

import os
import sys

from dastlib import (
    kernel as kernel_mod,
    observability,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    plan_models as plan_models_mod,
    policy as policy_mod,
)
from dastlib.domain.workflow_models import JobStatus, LaunchMode
from dastlib.observability import token_usage as token_usage_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.run.run_state_store import (
    initial_run_state,
    load_run_state,
)
from dastlib.scenarios import registry as scenarios_registry
from dastlib.workflow import store as workflow_store_mod


def mark_row_done_by_check_id(runs_dir, run_id, check_id):
    """E4: `check --check-id <id>` and its plan row completing are the same event — auto-advance
    the row instead of requiring a paired `plan-mark` call. Only floor and explore rows ever have
    an `id` equal to a recorded `check_id` (regression/change-driven rows use their own `REG-`/
    `CHG-` ids, and a minted `REG-` id carries a digest no agent-chosen `--check-id` reproduces), so
    searching every section for an exact `id` match is safe: a miss is a no-op, never a wrong-row mark.
    Silent no-op if there's no plan yet (e.g. a unit test recording a check before plan-build ran)."""
    if not check_id:
        return False
    with lifecycle_mod.transaction(runs_dir, run_id):
        return mark_row_done_by_check_id_unlocked(runs_dir, run_id, check_id)


def mark_row_done_by_check_id_unlocked(runs_dir, run_id, check_id):
    """Mark a plan row while the caller holds the lifecycle transaction."""
    plan_path = run_folder.check_plan_file(runs_dir, run_id)
    if not os.path.exists(plan_path):
        return False
    plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(plan_path, {}))
    matched_row = next((row for row in plan.all_rows() if row.id == check_id), None)
    if not matched_row:
        return False
    matched_row.status = plan_models_mod.PlanRowStatus.DONE
    matched_row.updated_at = kernel_mod.now_iso()
    lifecycle_mod.atomic_store(plan_path, plan.model_dump(by_alias=True, exclude_unset=True))
    return True


def cmd_plan_mark(a, *, runs_dir):
    plan_path = run_folder.check_plan_file(runs_dir, a.run_id)
    if not os.path.exists(plan_path):
        print(f"plan-mark {a.run_id}: no check plan found at {plan_path}")
        sys.exit(2)
    with lifecycle_mod.transaction(runs_dir, a.run_id):
        plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(plan_path, {}))
        section_rows = plan.section_rows(a.section)
        matched_row = next((row for row in section_rows if row.id == a.id), None)
        if not matched_row:
            print(f"plan-mark {a.run_id}: no row id '{a.id}' in section '{a.section}'")
            sys.exit(2)
        matched_row.status = a.status
        matched_row.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(plan_path, plan.model_dump(by_alias=True, exclude_unset=True))
    print(f"plan row -> {a.section}:{a.id} = {a.status}")


#: The one place the ledger's job vocabulary meets the plan's row vocabulary.
_SETTLED_ROW_STATUS = {
    JobStatus.CANCELLED: plan_models_mod.PlanRowStatus.OPERATOR_CANCELLED,
    JobStatus.DELAYED: plan_models_mod.PlanRowStatus.OPERATOR_DELAYED,
}


def apply_job_dispositions(runs_dir, run_id, jobs):
    """Project operator tombstones onto their plan rows, inventing no verdict and no coverage."""
    settled = {
        row_id: (_SETTLED_ROW_STATUS[job.status], job.disposition_reason)
        for job in jobs
        if job.status in _SETTLED_ROW_STATUS
        for row_id in job.plan_rows
    }
    if not settled:
        return
    with lifecycle_mod.transaction(runs_dir, run_id):
        path = run_folder.check_plan_file(runs_dir, run_id)
        plan = plan_models_mod.CheckPlan.model_validate(lifecycle_mod.load_json(path, {}))
        if _settle_rows(plan, settled):
            lifecycle_mod.atomic_store(path, plan.model_dump(by_alias=True, exclude_unset=True))


def _settle_rows(plan, settled):
    """Apply each row's settled status and reason; return whether the plan changed."""
    changed = False
    for row in plan.all_rows():
        if row.id not in settled:
            continue
        status, reason = settled[row.id]
        if row.status != status:
            row.status, row.rationale, changed = status, reason, True
    return changed


def _bool_arg_or_none(value):
    if value is None:
        return None
    return value == "true"


def cmd_gate_degraded(a, *, runs_dir):
    """Record that a gate was passed by degrading, and what the run lost by it.

    The caller names only the gate. Its policy setting and the answer that authorises the degrade come
    from the scenario's own declaration, and for an unattended run the answer is checked against the
    run's policy — one that degrades a gate its policy answers `abort`/`fail` has no authority to do so,
    and recording it would launder that into a warning. An attended run has no policy to check: the
    operator at the keyboard is the authority, which is what the gate's own refusal sends them here for.

    Refusals differ in status, not only in message: `3` is a gate this run cannot degrade — one its
    scenario does not declare, or one declaring no degrade value; `4` is a gate it may not degrade —
    no launch mode on record, or a policy answering something other than the degrade value. `2` stays
    argparse's, so a malformed call is never read as a refusal.
    """
    # Resolve through this run's scenario so shared short names cannot cross scenario boundaries.
    from dastlib.workflow import facts as workflow_facts_mod, gates as workflow_gates_mod

    declared = workflow_gates_mod.for_run(runs_dir, a.run_id)
    gate = workflow_gates_mod.declared_gate(declared, a.gate)
    if gate is None:
        print(f"unknown gate {a.gate!r}; this run declares {tuple(sorted(declared))}", file=sys.stderr)
        return 3
    if not gate.degrades_to:
        print(f"gate {gate.name!r} declares no degrade value: it cannot be passed by degrading", file=sys.stderr)
        return 3

    mode = workflow_facts_mod.launch_mode(runs_dir, a.run_id)
    if mode is None:
        print(
            f"this run's launch record names no mode, so nothing says whether a policy or an operator "
            f"authorises degrading {gate.name!r}",
            file=sys.stderr,
        )
        return 4

    # An attended run's gates are settled by the person the gate's own refusal sent here, so its policy
    # is not consulted; an unattended run's is the only authority there is.
    policy = policy_mod.run_policy(runs_dir, a.run_id)
    attended = mode is LaunchMode.ATTENDED
    if not attended:
        registered, answered = policy.answer(gate)
        if not answered:
            print(
                f"this run registered no policy, so nothing authorises degrading {gate.name!r}",
                file=sys.stderr,
            )
            return 4
        if registered != gate.degrades_to:
            print(
                f"gate {gate.name!r} degrades only on {gate.policy_path}={gate.degrades_to!r}, and this "
                f"run is registered {registered!r}",
                file=sys.stderr,
            )
            return 4

    target_name = run_folder.meta(runs_dir, a.run_id).get("target") or ""
    state_path = run_folder.run_state_file(runs_dir, a.run_id)
    with lifecycle_mod.transaction(runs_dir, a.run_id):
        run_state = load_run_state(
            runs_dir,
            a.run_id,
            target_name=target_name,
            state=lifecycle_mod.load_json(state_path, initial_run_state(a.run_id, target=target_name)),
        )
        if any(row.gate == gate.name for row in run_state.degradations):
            return 0
        run_state.degradations = [
            *run_state.degradations,
            plan_models_mod.GateDegradation(
                gate=gate.name,
                policy_path=gate.policy_path,
                answer=gate.degrades_to,
                answer_source=policy_mod.answer_source(policy, gate, attended=attended),
                detail=a.detail,
                recorded_at=kernel_mod.now_iso(),
            ),
        ]
        run_state.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(state_path, run_state.model_dump(by_alias=True, exclude_unset=True))
    print(f"gate degraded: {gate.name} ({gate.policy_path}={gate.degrades_to})")
    return 0


#: What `record_coverage` answers when the run's scenario counts no enumerable surface: the step ran and
#: there was nothing to record. A caller that needs to tell that from "the step did not run" reads this,
#: because both leave the run state without a coverage record.
COUNTS_NO_SURFACE = "counts-no-surface"


def record_coverage(run_id, *, runs_dir, load_spec, operator_workspace_dir):
    """Record this run's surface coverage and return it, `COUNTS_NO_SURFACE`, or `None` for a bad target.

    Separate from the command so a caller checking a postcondition learns which of the two zero-record
    outcomes it got, which no exit status and no artifact distinguishes. Either way the analysed check ids
    it measured from are recorded, which is what tells a later dispatch whether the answer still holds.
    """
    target_name = run_folder.meta(runs_dir, run_id).get("target") or ""
    target_spec = load_spec(target_name)
    if target_spec is None:
        return None
    scenario = scenarios_registry.scenario_for(target_spec)
    # Imported here: `check_publication` imports `plan_state`, which re-exports this module.
    from dastlib.findings import check_publication

    # Refusing: what is measured here is written into the run state as this run's coverage.
    check_ids = check_publication.recorded_results(runs_dir, run_id).analysed_check_ids()
    plan = plan_models_mod.CheckPlan.model_validate(
        lifecycle_mod.load_json(run_folder.check_plan_file(runs_dir, run_id), {})
    )
    record = scenario.coverage(target_spec, workspace_dir=operator_workspace_dir, check_ids=check_ids, plan=plan)
    state_path = run_folder.run_state_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        run_state = load_run_state(
            runs_dir,
            run_id,
            target_name=target_name,
            state=lifecycle_mod.load_json(state_path, initial_run_state(run_id, target=target_name)),
        )
        if record is not None:
            run_state.coverage = record
        run_state.coverage_counted = list(check_ids)
        run_state.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(state_path, run_state.model_dump(by_alias=True, exclude_unset=True))
    return COUNTS_NO_SURFACE if record is None else record


def cmd_record_coverage(a, *, runs_dir, load_spec, operator_workspace_dir):
    """Record how much of its surface this run analysed, out of how much it found.

    Assembled from the scenario, which owns what a unit is and where its numbers already sit; this command
    only decides WHEN, and hands the scenario the ids this run recorded so `analysed` is this run's and not
    the coverage ledger's history.

    Run late — `analysed` is only known once the waves finish — and safe to run more than once: the record
    is replaced, not appended, and `initialise_run_state` carries an earlier partial one forward, so a run
    that dies after recon still reports the pool it found.

    A scenario that counts no surface records nothing and succeeds. Refusing there would make the step
    conditional on which scenario is running, and every caller would have to know which.
    """
    target_name = run_folder.meta(runs_dir, a.run_id).get("target") or ""
    record = record_coverage(
        a.run_id,
        runs_dir=runs_dir,
        load_spec=load_spec,
        operator_workspace_dir=operator_workspace_dir,
    )
    if record is None:
        print(f"record-coverage: target {target_name!r} not found/invalid", file=sys.stderr)
        return 3
    if record == COUNTS_NO_SURFACE:
        print("record-coverage: this run's scenario counts no surface")
        return 0

    # journald, with the names. This process runs on the host with the credential store, so its logging path
    # applies the project redactor; the gateway's stream carries the same names through its own narrower
    # composition and its shape admission. This is the log where an operator looks up what was checked.
    observability.get_logger().bind(run_id=a.run_id).info(
        "run.coverage",
        code="RUN_COVERAGE",
        target=target_name,
        unit=record.unit,
        discovered=record.discovered,
        reachable=record.reachable,
        analysed=record.analysed,
        planned=record.planned,
        analysed_names=sorted(record.analysed_names),
        beyond_plan_names=sorted(record.beyond_plan_names),
    )

    # The names go to stdout, which is where an operator looks up what was checked. The counts alone answer
    # "how much"; the question this exists for is "which ones", including any the agent added.
    print(
        f"coverage [{target_name}] — {record.unit}s: {record.discovered} discovered, "
        f"{record.reachable} reachable, {record.analysed} analysed of {record.planned} planned"
    )
    print(f"  analysed: {', '.join(sorted(record.analysed_names)) or '(none)'}")
    if record.beyond_plan_names:
        print(f"  beyond the plan: {', '.join(sorted(record.beyond_plan_names))}")
    return 0


def cmd_state_set(a, *, runs_dir, project_root, database_path):
    run_state_path = run_folder.run_state_file(runs_dir, a.run_id)
    # The redactor because settling a queue job writes a result carrying the caller's queue item, and
    # that file leaves the box with the run tree.
    workflow = workflow_store_mod.WorkflowStore(
        runs_dir,
        project_root=project_root,
        redactor=secret_scrub_mod.project_redactor(project_root, database_path),
    )
    queue_updates = {
        queue_name: {
            "add": getattr(a, f"{queue_name}_add") or (),
            "remove": getattr(a, f"{queue_name}_remove") or (),
        }
        for queue_name in workflow_store_mod.QUEUE_NAMES
    }
    try:
        workflow.require_run(a.run_id)
        # Opened only for a call that carries a queue flag: a phase announcement is every phase's first
        # engine call, and an unreadable ledger must not be what stops a run from announcing one.
        if any(update["add"] or update["remove"] for update in queue_updates.values()):
            workflow.update_queues(a.run_id, queue_updates)
    except (workflow_store_mod.WorkflowRunNotFound, workflow_store_mod.WorkflowRunInvalid) as error:
        print(f"state-set: {error}", file=sys.stderr)
        return 3
    target_name = run_folder.meta(runs_dir, a.run_id).get("target") or ""
    left_phase, closed_at = None, ""
    with lifecycle_mod.transaction(runs_dir, a.run_id):
        run_state = load_run_state(
            runs_dir,
            a.run_id,
            target_name=target_name,
            state=lifecycle_mod.load_json(run_state_path, initial_run_state(a.run_id, target=target_name)),
        )
        if a.phase is not None:
            moved = str(a.phase) != str(run_state.phase)
            if moved or not token_usage_mod.has_timeline(runs_dir, a.run_id):
                left_phase = str(run_state.phase) if moved else ""
                closed_at = token_usage_mod.record_phase(runs_dir, a.run_id, str(a.phase))
            run_state.phase = str(a.phase)
        if a.wave is not None:
            run_state.wave = a.wave
        for field_name, value in (
            ("runbook_done", _bool_arg_or_none(a.runbook_done)),
            ("change_analysis_done", _bool_arg_or_none(a.change_analysis_done)),
            ("audit_done", _bool_arg_or_none(a.audit_done)),
        ):
            if value is not None:
                setattr(run_state, field_name, value)
        run_state.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(run_state_path, run_state.model_dump(by_alias=True, exclude_unset=True))
    if left_phase is not None:
        # At the transition the closed phase has its final figure. A failed read costs a log line,
        # never the state change.
        try:
            token_usage_mod.write(runs_dir, a.run_id, closed_phase=left_phase, closed_at=closed_at)
        except Exception as exc:
            print(f"token usage not refreshed at the phase change: {type(exc).__name__}: {exc}")
    print(f"run state -> {run_state_path}  (phase {run_state.phase} wave {run_state.wave})")
