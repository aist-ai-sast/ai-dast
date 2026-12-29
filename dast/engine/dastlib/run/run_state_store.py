"""Canonical initialization and terminal state persistence for a run."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod, run_phases
from dastlib.run import lifecycle as lifecycle_mod


def initial_check_plan(run_id, target="", run_type="", tier="", target_host="", env_rules=""):
    return plan_models_mod.CheckPlan(
        version=1,
        run_id=run_id,
        target_name=target,
        run_type=run_type or "",
        tier=tier or "",
        target_host=target_host or "",
        env_rules=env_rules or "",
        generated_at=kernel_mod.now_iso(),
        # Named even though empty: this artifact is what `dast-discovery` and `dast-check-runner` read as the run's
        # worklist, and a plan with no `floor` key is not a plan with an empty floor. The dump writes fields a
        # caller set, so a writer that means "complete and empty" says so.
        floor=[],
        explore=[],
        retest=[],
        change_driven=[],
    ).model_dump(by_alias=True, exclude_unset=True)


def initial_run_state(run_id, target=""):
    return plan_models_mod.RunState(
        version=1,
        run_id=run_id,
        target_name=target,
        updated_at=kernel_mod.now_iso(),
        phase=run_phases.RunPhase.SNAPSHOT,
        wave=0,
        runbook_done=False,
        change_analysis_done=False,
        audit_done=False,
    ).model_dump(by_alias=True, exclude_unset=True)


def initialise_workflow_artifacts(
    runs_dir,
    run_id,
    *,
    target="",
    run_type="",
    tier="",
    target_host="",
    env_rules="",
):
    """Create the pre-snapshot Phase-0 plan/state pair through their sole writer.

    The workflow exists before the ordinary Phase-2 snapshot, but that does not give the application
    service a second write path for these artifacts. Existing files are retained exactly for idempotent
    resume; a later snapshot uses :func:`initialise_run_state` to carry Phase-0/1 facts forward.
    """
    plan_path = run_folder.check_plan_file(runs_dir, run_id)
    state_path = run_folder.run_state_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        if not os.path.exists(plan_path):
            lifecycle_mod.atomic_store(
                plan_path,
                initial_check_plan(
                    run_id,
                    target=target,
                    run_type=run_type,
                    tier=tier,
                    target_host=target_host,
                    env_rules=env_rules,
                ),
            )
        if not os.path.exists(state_path):
            state = plan_models_mod.RunState.model_validate(initial_run_state(run_id, target=target))
            state.phase = run_phases.RunPhase.SPEC
            state.updated_at = kernel_mod.now_iso()
            lifecycle_mod.atomic_store(state_path, state.model_dump(by_alias=True, exclude_unset=True))
    return plan_path, state_path


def initialise_run_state(runs_dir, run_id, target=""):
    """The run's starting state, carrying forward what was already recorded against this run.

    A workflow run now exists from Phase 0, before `snapshot` (Phase 2), so a Phase 2
    re-initialisation must not erase gates or progress already recorded there. Both durable consumers read the file —
    the metrics collector and the handed-back run record — and would then report a run that skipped
    nothing, while the only trace left is a log line the gateway emitted from the stream.

    Coverage is carried for the same reason and from the same phases: the asset pool and the reachable set
    are produced by the recon branch in Phases 0-1, so a partial record written when those numbers exist
    would be erased here — and a run that dies mid-way is exactly when "how much did you find?" is asked.
    """
    state = plan_models_mod.RunState.model_validate(initial_run_state(run_id, target=target))
    existing = kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), None)
    if isinstance(existing, dict) and existing.get("run_id") == run_id:
        carried = plan_models_mod.RunState.model_validate(existing)
        state.phase = carried.phase
        state.wave = carried.wave
        state.runbook_done = carried.runbook_done
        state.change_analysis_done = carried.change_analysis_done
        state.audit_done = carried.audit_done
        state.lifecycle = carried.lifecycle
        state.degradations = carried.degradations
        if carried.coverage.unit:
            state.coverage = carried.coverage
        if carried.coverage_counted:
            state.coverage_counted = carried.coverage_counted
    return state.model_dump(by_alias=True, exclude_unset=True)


def settle_completed_run(runs_dir, run_id, *, status, outcome):
    """Atomically publish the one canonical terminal lifecycle and its quality details."""
    terminal = (
        outcome
        if isinstance(outcome, plan_models_mod.TerminalOutcome)
        else plan_models_mod.TerminalOutcome.model_validate(outcome)
    )
    state = plan_models_mod.DastRunState(status)
    terminal.validate_for(state)
    state_path = run_folder.run_state_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        run_state = plan_models_mod.RunState.model_validate(lifecycle_mod.load_json(state_path, {}))
        if run_state.terminal_outcome is not None:
            if run_state.lifecycle == state.value and run_state.terminal_outcome.model_dump(
                by_alias=True, exclude_unset=True
            ) == terminal.model_dump(by_alias=True, exclude_unset=True):
                return run_state.terminal_outcome
            # A run keeps the verdict its facts support, not the one its first finalization saw: a run
            # finalized while work was wedged, and since recovered and completed, is filed as what it is.
            # The earlier verdict is kept whole rather than overwritten — it is a record of what held then.
            run_state.superseded_outcomes = [
                *run_state.superseded_outcomes,
                plan_models_mod.SupersededOutcome(
                    lifecycle=run_state.lifecycle,
                    outcome=run_state.terminal_outcome,
                    superseded_at=kernel_mod.now_iso(),
                ),
            ]
        run_state.lifecycle = state.value
        run_state.terminal_outcome = terminal
        run_state.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(state_path, run_state.model_dump(by_alias=True, exclude_unset=True))
    return terminal


def read_terminal_outcome(runs_dir, run_id):
    """Read and validate terminal state through the same run-state model that owns it."""
    raw = lifecycle_mod.load_json(run_folder.run_state_file(runs_dir, run_id), {})
    run_state = plan_models_mod.RunState.model_validate(raw if isinstance(raw, dict) else {})
    state = plan_models_mod.DastRunState(run_state.lifecycle)
    if run_state.terminal_outcome is None:
        raise ValueError("engine terminal outcome is missing")
    if not state.terminal:
        raise ValueError("engine lifecycle is not terminal")
    run_state.terminal_outcome.validate_for(state)
    return state, run_state.terminal_outcome


def load_run_state(runs_dir, run_id, target_name="", state=None):
    default_state = initial_run_state(run_id, target=target_name)
    if isinstance(state, plan_models_mod.RunState):
        return state
    return plan_models_mod.RunState.model_validate(
        state or kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), default_state)
    )


def change_run_state(runs_dir, run_id, change):
    """Apply `change` to the run's state under the lifecycle lock and store it; returns the state."""
    target_name = run_folder.meta(runs_dir, run_id).get("target") or ""
    changed = None

    def update(stored):
        nonlocal changed
        changed = load_run_state(runs_dir, run_id, target_name=target_name, state=stored)
        change(changed)
        changed.updated_at = kernel_mod.now_iso()
        return changed.model_dump(by_alias=True, exclude_unset=True)

    lifecycle_mod.mutate_json(runs_dir, run_id, run_folder.run_state_file(runs_dir, run_id),
                              initial_run_state(run_id, target=target_name), update)
    return changed
