"""Which gates a run must pass, and who answers one.

A gate is looked up by the run's own scenario rather than by name alone. Two gates — `aws-sso-login` and
`prod-cross-validation-access` — are declared by more than one scenario, so a name-only lookup returns
whichever scenario the registry happens to iterate first: the answer is right today only because those
declarations agree, and nothing holds them equal.

A gate is REQUESTED by the work that needs it, not resolved in advance. Requesting it is what makes the
two launch modes differ, and the difference is the only one: an unattended run reads the answer the
integrator registered, an attended run asks the operator. Silence is not consent in either — an
unanswered gate stops the run rather than taking the permissive branch.
"""

from __future__ import annotations

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import plan_models as plan_models_mod, policy as policy_mod
from dastlib.domain.workflow_models import LaunchMode, WorkflowOperation
from dastlib.registry import targets as targets_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.scenarios import base as scenarios_base_mod, registry as scenarios_registry_mod

#: How the run reaches the target, which Phase 0 answers before raising it.
CONNECTION_GATE = scenarios_base_mod.ScenarioGate(
    name="connection",
    tag=scenarios_base_mod.GateTag.OPERATOR_INPUT,
    why="ProtonVPN / Tor / direct, answered before anything reaches the target",
    policy_key="connection",
    policy_field="mode",
    takes_value=True,
    before_phase=plan_models_mod.RunPhase.SPEC,
)

#: The gates the CORE puts to a person, which no scenario may remove: how the run reaches the target, and
#: whether the person approved the stand, the floor and the breadth it is about to test. They are declared
#: here, as data, because a gate stated only in a contract is one the engine cannot raise, and a run whose
#: approval lives in prose is approved by whoever read the prose.
UNIVERSAL_GATES = (
    CONNECTION_GATE,
    scenarios_base_mod.ScenarioGate(
        name="operator-confirmation",
        tag=scenarios_base_mod.GateTag.OPERATOR_INPUT,
        why="the stand, the floor and the breadth this run covers, approved before any work is handed out",
        # `stand_confirmation.mode` is where an integrator's approval of the stand, the floor and the
        # breadth is registered. A second key for the same permission would be a second mechanism: one
        # half readable by the engine, the other half the one integrators actually register.
        policy_key="stand_confirmation",
        policy_field="mode",
        takes_value=True,
        before_phase=plan_models_mod.RunPhase.AUTH,
    ),
)


def _refuse_unregistrable_gates():
    """Refuse at import a universal gate this vocabulary cannot answer.

    The rule and its four cases belong to `dastlib.domain.policy`, which both the registration side and
    this side read; here it is only applied, to the gates this module declares. `scenarios.registry`
    applies the same rule to each scenario's own gates.
    """
    for gate in UNIVERSAL_GATES:
        policy_mod.refuse_unregistrable_gate(gate)


_refuse_unregistrable_gates()

#: The launch modes, which decide who may answer a gate — the gate is the only thing they change. Values,
#: not members, for a reader that prints them as a choice list.
MODES = tuple(mode.value for mode in LaunchMode)


GateRequest = scenarios_base_mod.GateRequest


class GateUnanswerable(RuntimeError):
    """The gate is real, and this run has no answer for it that the mode allows."""


def for_run(runs_dir, run_id, *, load_spec=None):
    """Every gate this run's scenario declares, by name.

    Read from the spec the run was armed with, so a spec edited mid-run cannot add or remove a gate from a
    run already in flight.
    """
    del load_spec
    try:
        armed = targets_mod.launch_spec(runs_dir, run_id).to_dict()
    except targets_mod.LaunchSpecUnavailable:
        armed = {}
    scenario_type = scenarios_registry_mod.scenario_type_for(armed) if armed else ""
    declared = {row.name: row for row in UNIVERSAL_GATES}
    if not scenario_type:
        return declared
    scenario = scenarios_registry_mod.resolve(scenario_type)
    scenario_declared = {}
    for row in scenario.gates():
        canonical = row.qualified(scenario_type)
        scenario_declared[canonical.name] = canonical
    # The scenario's own last, so a scenario cannot replace a universal gate with a weaker declaration of
    # the same name — the core's version of a gate is the one that binds.
    return {**scenario_declared, **declared}


def declared_gate(declared, name):
    """Resolve the exact canonical gate id."""
    return declared.get(name)


def answered(runs_dir, run_id):
    """The gates this run already settled by degrading, which `gate-degraded` is the one writer of."""
    state = plan_models_mod.RunState.model_validate(kernel_mod.jload(run_folder.run_state_file(runs_dir, run_id), {}))
    return {row.gate for row in state.degradations}


def registered_answer(runs_dir, run_id, gate):
    """`(value, answered)` for this gate's policy setting in this run's registered policy.

    `answered` is false for a run whose context this engine cannot read as a document — absent, torn,
    or not a mapping. A policy that omits the key IS answered, with `None`: absence must not read as
    permission.

    Which runs carry a context is not what says who settles a gate — `launch_mode` is. `resolve` reads
    this in either mode and still sends an attended run to its operator, whatever it answers.
    """
    return policy_mod.run_policy(runs_dir, run_id).answer(gate)


def answers(runs_dir, run_id):
    """Every value-answer this run's gates were settled with, by gate name."""
    stored = kernel_mod.json_file_or_default(run_folder.gate_answers_file(runs_dir, run_id), None)
    return stored if isinstance(stored, dict) else {}


def answer_for(runs_dir, run_id, gate_name):
    """The recorded answer for one gate, or `""` for a gate this run has not settled."""
    stored = answers(runs_dir, run_id)
    row = stored.get(gate_name)
    return str((row or {}).get("answer") or "") if isinstance(row, dict) else ""


def record_answer(runs_dir, run_id, gate_name, *, answer, source, detail=""):
    """Record the value a gate was answered with, and answer with the row.

    Idempotent by gate name, like a degradation: one gate is answered once, and a second answer would let
    a run change the stand or the connection it is already testing under.
    """
    path = run_folder.gate_answers_file(runs_dir, run_id)
    row = {
        "gate": gate_name,
        "answer": str(answer or ""),
        "answer_source": source,
        "detail": detail,
        "recorded_at": kernel_mod.now_iso(),
    }
    with lifecycle_mod.transaction(runs_dir, run_id):
        stored = lifecycle_mod.load_json(path, {})
        stored = stored if isinstance(stored, dict) else {}
        if gate_name in stored:
            return stored[gate_name]
        stored[gate_name] = row
        lifecycle_mod.atomic_store(path, stored)
        return row


def resolve(runs_dir, run_id, request, *, mode, load_spec=None):
    """What this run does about one gate request: continue by degrading, or stop and say why.

    Returns the gate's declaration and the answer that let the run continue, or raises
    `GateUnanswerable` when nothing in this mode can settle it. An attended run's caller turns that into
    the question it puts to the operator; an unattended run's caller reports a blocker, because a run with
    nobody to ask cannot invent the permission.
    """
    if mode not in MODES:
        raise GateUnanswerable(f"launch mode must be one of {MODES}, not {mode!r}")
    declared = for_run(runs_dir, run_id, load_spec=load_spec)
    gate = declared_gate(declared, request.gate_name)
    if gate is None:
        raise GateUnanswerable(
            f"gate {request.gate_name!r} is not one this run's scenario declares "
            f"({', '.join(sorted(declared)) or 'none'})"
        )
    settled_names = answered(runs_dir, run_id)
    if gate.name in settled_names:
        return gate, "already recorded as degraded"
    if gate.takes_value:
        # Passed by an answer that names a value, so a recorded answer settles it and nothing else does.
        recorded = answer_for(runs_dir, run_id, gate.name)
        if recorded:
            return gate, recorded
        if mode == LaunchMode.ATTENDED:
            raise GateUnanswerable(
                f"gate {gate.name!r} needs the operator's answer — record it with "
                f"`dast gate-answer <run-id> --gate {gate.name} --answer <value>`; "
                f"{gate.policy_path} is what answers it for an unattended run"
            )
        registered, has_context = registered_answer(runs_dir, run_id, gate)
        if not has_context:
            raise GateUnanswerable(
                f"gate {gate.name!r} cannot be answered by policy: this run carries no registered "
                f"policy, so nothing supplies {gate.policy_path}"
            )
        if not registered:
            raise GateUnanswerable(
                f"gate {gate.name!r} is unanswered: {gate.policy_path} names no value, and absence is not permission"
            )
        return gate, str(registered)
    if not gate.degrades_to:
        # A gate with no degrade value cannot be passed by degrading in either mode: what it guards is not
        # something a policy may waive, so the run stops and a person decides.
        raise GateUnanswerable(
            f"gate {gate.name!r} declares no degrade value, so it cannot be passed without meeting it"
        )
    registered, has_context = registered_answer(runs_dir, run_id, gate)
    if mode == LaunchMode.ATTENDED:
        # The policy is not consulted in this mode, so naming it would send an operator to edit a key that
        # changes nothing here: what lets an attended run past is the recorded answer.
        raise GateUnanswerable(
            f"gate {gate.name!r} needs the operator: remedy the condition and call `workflow-next` again, "
            f"or accept the declared loss with `dast gate-degraded <run-id> --gate {gate.name} "
            f"--detail <what was lost>`; {gate.policy_path} is what answers it for an unattended run"
        )
    if not has_context:
        raise GateUnanswerable(
            f"gate {gate.name!r} cannot be answered by policy: this run carries no registered policy"
        )
    if registered != gate.degrades_to:
        raise GateUnanswerable(
            f"gate {gate.name!r} degrades only on {gate.policy_path}={gate.degrades_to!r}, and this run "
            f"is registered {registered!r}"
        )
    return gate, registered


def record_degradation(runs_dir, run_id, gate, *, answer, detail="", event=None):
    """Record that this run passed a gate by degrading, where `dast gate-degraded` records an operator's.

    Resolving a gate is not passing it: the audit, the report and the metrics all read
    `run-state.degradations`, so an answer applied and not recorded is a run that quietly tested less than
    it was asked to and reads as a clean one. Idempotent by gate name — one gate is degraded once.
    """
    path = run_folder.run_state_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        state = plan_models_mod.RunState.model_validate(lifecycle_mod.load_json(path, {}))
        if any(row.gate == gate.name for row in state.degradations):
            return None
        recorded = plan_models_mod.GateDegradation(
            gate=gate.name,
            policy_path=gate.policy_path,
            answer=str(answer or ""),
            # `resolve` sends an attended run to `dast gate-degraded`, which records the operator's own
            # degrade, so everything reaching here is a policy's.
            answer_source=policy_mod.answer_source(
                policy_mod.run_policy(runs_dir, run_id), gate, attended=False
            ),
            detail=detail,
            recorded_at=kernel_mod.now_iso(),
        )
        state.degradations = [*state.degradations, recorded]
        state.updated_at = kernel_mod.now_iso()
        lifecycle_mod.atomic_store(path, state.model_dump(by_alias=True, exclude_unset=True))
    if event is not None:
        event(
            WorkflowOperation.STAGE_DEGRADED,
            f"{gate.name} [{recorded.answer_source}; {recorded.policy_path}={recorded.answer}]: "
            f"{detail or 'the run continued with this declared degradation'}",
        )
    return recorded


def settle(runs_dir, run_id, request, *, mode, load_spec=None, event=None):
    """Resolve one gate request and record what let the run past it, returning `(gate, answer)`.

    A gate that takes a value is recorded as answered, credited by `policy.answer_source` under this
    run's mode; any other is recorded as degraded, `event` announcing it. Raises `GateUnanswerable`,
    recording nothing, when this mode has no answer.
    """
    gate, answer = resolve(runs_dir, run_id, request, mode=mode, load_spec=load_spec)
    if gate.takes_value:
        record_answer(
            runs_dir,
            run_id,
            gate.name,
            answer=answer,
            source=policy_mod.answer_source(
                policy_mod.run_policy(runs_dir, run_id), gate, attended=mode == LaunchMode.ATTENDED
            ),
            detail=request.detail,
        )
    else:
        record_degradation(runs_dir, run_id, gate, answer=answer, detail=request.detail, event=event)
    return gate, answer
