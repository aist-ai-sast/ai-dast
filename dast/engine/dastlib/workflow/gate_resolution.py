"""Resolve core and scenario gates before workflow work crosses their boundary."""

from __future__ import annotations

from dastlib.domain import plan_models as plan_models_mod
from dastlib.workflow import facts as facts_mod, gates as gates_mod
from dastlib.workflow.engine_models import Decision, DecisionKind, StageFailed


def universal_gates(store, run_id, phase, *, mode, load_spec):
    """Resolve every core gate that is due before the current phase advances."""
    for gate in gates_mod.UNIVERSAL_GATES:
        if (
            gate.before_phase
            and plan_models_mod.PHASES.index(phase)
            < plan_models_mod.PHASES.index(gate.before_phase)
        ):
            continue
        if gates_mod.answer_for(store.runs_dir, run_id, gate.name):
            continue
        try:
            resolved, answer = gates_mod.resolve(
                store.runs_dir,
                run_id,
                gates_mod.GateRequest(gate.name, detail="the core requires it"),
                mode=mode,
                load_spec=load_spec,
            )
        except gates_mod.GateUnanswerable as unanswered:
            return Decision(
                kind=DecisionKind.WAIT_GATE,
                run_id=run_id,
                phase=phase,
                gate=gate.name,
                reasons=(str(unanswered), gate.why),
            )
        gates_mod.record_answer(
            store.runs_dir,
            run_id,
            resolved.name,
            answer=answer,
            source="registered",
            detail="answered by the registered policy",
        )
    return None


def settle_step_gate(store, run_id, step, phase, *, detail, mode, load_spec):
    """Resolve one scenario step gate or return the decision that holds it."""
    if not step.requires_gate:
        return None
    try:
        if not facts_mod.step_gate_required(store.runs_dir, run_id, step):
            return None
    except ValueError as undeclared:
        raise StageFailed(step.id, str(undeclared)) from undeclared
    try:
        gate, answer = gates_mod.resolve(
            store.runs_dir,
            run_id,
            gates_mod.GateRequest(step.requires_gate, detail=detail),
            mode=mode,
            load_spec=load_spec,
        )
    except gates_mod.GateUnanswerable as unanswered:
        return Decision(
            kind=DecisionKind.WAIT_GATE,
            run_id=run_id,
            phase=phase,
            stage=step.id,
            gate=step.requires_gate,
            reasons=(str(unanswered),),
        )
    if gate.takes_value:
        gates_mod.record_answer(
            store.runs_dir,
            run_id,
            gate.name,
            answer=answer,
            source="registered",
            detail=detail,
        )
    else:
        gates_mod.record_degradation(
            store.runs_dir,
            run_id,
            gate,
            answer=answer,
            detail=detail,
            event=lambda operation, message: store.record_event(
                run_id, operation, message, phase=phase, level="WARN"
            ),
        )
    return None
