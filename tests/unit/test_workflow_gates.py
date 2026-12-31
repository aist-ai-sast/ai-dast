"""Which gate a run must pass, who may answer it, and what an unanswered one does."""

import json
import pathlib
from argparse import Namespace

import pytest
from dastlib.domain import policy
from dastlib.domain.integration_context import IntegrationContext
from dastlib.run import run_state_mutations
from dastlib.scenarios import registry as scenarios_registry
from dastlib.workflow import gates as gates_mod


def _run(tmp_path, *, scenario, run_id="2026-08-20_qa_deep_gates", policy=None, degraded=(), mode="attended"):
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id / "work").mkdir(parents=True)
    spec = {"name": "t"} if scenario == "blackbox" else {"name": "t", "scenario_type": scenario}
    if scenario == "source-driven":
        spec = {"name": "t", "sources": [{"repo": "r", "path": "."}]}
    (runs_dir / run_id / "work" / "target-spec.json").write_text(json.dumps(spec))
    # Every real run carries this record, and `mode` is what decides whether a policy or the operator
    # settles a gate. `gates_mod.resolve` takes its own `mode`, so this binds only the command path.
    (runs_dir / run_id / "work" / "launch.json").write_text(
        json.dumps({"run_id": run_id, "target": "t", "scenario_type": scenario, "mode": mode})
    )
    (runs_dir / run_id / "run-state.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "phase": "7b",
                "degradations": [{"gate": name} for name in degraded],
            }
        )
    )
    if policy is not None:
        (runs_dir / run_id / "integration-context.json").write_text(json.dumps(
            {"contract_version": "2.0", "autonomous_policy": policy}))
    return str(runs_dir), run_id


def _degrade(args, runs_dir):
    root = pathlib.Path(runs_dir).parent
    return run_state_mutations.cmd_gate_degraded(
        args, runs_dir=runs_dir, project_root=str(root), database_path=str(root / "history.db"))


def test_a_gate_is_resolved_against_the_scenario_the_run_was_armed_with(tmp_path):
    """`aws-sso-login` is declared by two scenarios, so a name-only lookup answers with whichever the
    registry iterates first. The run's own scenario is what decides, and a gate another scenario declares
    is not this run's to pass."""
    raw_names = {row.name for scenario in scenarios_registry.SCENARIOS.values() for row in scenario.gates()}
    shared = [
        name
        for name in raw_names
        if sum(name in {row.name for row in scenario.gates()} for scenario in scenarios_registry.SCENARIOS.values()) > 1
    ]
    assert shared, "this test exists because more than one scenario declares the same gate name"

    runs_dir, run_id = _run(tmp_path, scenario="network")
    declared = gates_mod.for_run(runs_dir, run_id)

    assert "network:route53-asset-source-login" in declared
    assert "source-driven:source-pin" not in declared


def test_gate_degraded_records_the_armed_scenario_namespace_not_a_global_first_match(tmp_path):
    runs_dir, run_id = _run(tmp_path, scenario="blackbox")

    status = _degrade(
        Namespace(run_id=run_id, gate="blackbox:aws-sso-login", detail="operator accepted loss"),
        runs_dir,
    )

    assert status == 0
    state = json.loads(pathlib.Path(runs_dir, run_id, "run-state.json").read_text())
    assert state["degradations"][-1]["gate"] == "blackbox:aws-sso-login"


def test_a_degradation_is_recorded_without_the_credential_its_detail_quotes(tmp_path, monkeypatch):
    (tmp_path / "creds.json").write_text(json.dumps({"admin@test": {"password": "Synthetic-gate-password-41"}}))
    (tmp_path / "org.yaml").write_text(f"creds_path: {tmp_path / 'creds.json'}\n")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(tmp_path / "org.yaml"))
    runs_dir, run_id = _run(tmp_path, scenario="blackbox")

    _degrade(Namespace(run_id=run_id, gate="blackbox:aws-sso-login",
                       detail="sign-in with Synthetic-gate-password-41 was refused"), runs_dir)

    recorded = json.loads(pathlib.Path(runs_dir, run_id, "run-state.json").read_text())["degradations"][-1]["detail"]
    assert "Synthetic-gate-password-41" not in recorded and recorded.endswith("was refused")


def test_who_authorised_a_gate_answer_is_decided_by_the_mode_not_by_a_file(tmp_path):
    """`answer_source` is read from the run record, the report and the integrator log, so crediting the
    operator's own answer to the integrator is a false attribution of authority. An attended run
    carries a registered policy whenever a gateway launched it, which is why its presence cannot be
    the test."""
    gate = gates_mod.declared_gate(gates_mod.for_run(*_run(tmp_path, scenario="network")), "connection")
    carried = policy.RunPolicy.from_context(IntegrationContext(
        contract_version="2.0", autonomous_policy={"connection": {"mode": "direct"}},
        autonomous_policy_assumed=[["connection", "on_failure"]],
    ))

    assert policy.answer_source(carried, gate, attended=True) == "operator"
    assert policy.answer_source(carried, gate, attended=False) == "registered"
    assert policy.answer_source(policy.RunPolicy(), gate, attended=False) == "operator"
    assumed_gate = gates_mod.declared_gate(
        gates_mod.for_run(*_run(tmp_path, scenario="network", run_id="assumed-run")),
        "network:route53-asset-source-login",
    )
    assert policy.answer_source(
        policy.RunPolicy.from_context(IntegrationContext(
            contract_version="2.0", autonomous_policy={},
            autonomous_policy_assumed=[[assumed_gate.policy_key, assumed_gate.policy_field]],
        )),
        assumed_gate,
        attended=False,
    ) == "schema-default"


def test_an_attended_run_degrades_a_gate_its_own_policy_block_would_refuse(tmp_path):
    """An attended run may carry a policy block, so the presence of one cannot be what decides who
    authorises a degrade. Read that way, the operator the gate's refusal sent here is refused by the
    command they were sent to, and the run has no way forward but abandoning the gate.

    The policy below answers this gate with something other than its degrade value, so a run judged
    unattended refuses at exit 4 on exactly this input.
    """
    runs_dir, run_id = _run(
        tmp_path,
        scenario="source-driven",
        mode="attended",
        policy={"source_pin": {"on_failure": "abort"}},
    )

    status = _degrade(
        Namespace(
            run_id=run_id,
            gate="source-driven:source-pin",
            detail="operator accepted the loss",
        ),
        runs_dir,
    )

    assert status == 0
    state = json.loads(pathlib.Path(runs_dir, run_id, "run-state.json").read_text())
    assert state["degradations"][-1]["answer_source"] == "operator"


def test_a_launch_record_this_engine_cannot_read_refuses_rather_than_raising(tmp_path, capsys):
    """A corrupt launch record every field of `WorkflowLaunch` reads tolerantly degrades to "no mode",
    and the command refuses rather than raising out of a command whose exit code the caller gates its
    next step on."""
    runs_dir, run_id = _run(tmp_path, scenario="source-driven")
    pathlib.Path(runs_dir, run_id, "work", "launch.json").write_text(json.dumps(["attended"]))

    status = _degrade(
        Namespace(
            run_id=run_id,
            gate="source-driven:source-pin",
            detail="torn launch record",
        ),
        runs_dir,
    )

    assert status == 4
    assert "names no mode" in capsys.readouterr().err


def test_an_unattended_run_that_registered_no_policy_is_told_that_is_why(tmp_path, capsys):
    """Both refusals exit 4, so the message is the whole difference. A run nobody registered a policy
    for told "this run is registered None" sends its operator to look for the wrong answer in a file
    that does not exist."""
    runs_dir, run_id = _run(tmp_path, scenario="source-driven", mode="unattended")

    status = _degrade(
        Namespace(
            run_id=run_id,
            gate="source-driven:source-pin",
            detail="no policy on record",
        ),
        runs_dir,
    )

    assert status == 4
    assert "registered no policy" in capsys.readouterr().err


def test_a_run_whose_launch_record_names_no_mode_cannot_degrade_a_gate(tmp_path, capsys):
    """Nothing says whether a policy or a person authorises the degrade, and the engine must not pick
    one for them: granting the operator's authority to a run no adapter vouched for is how an
    unattended run would record a degrade its policy refuses.

    The status alone does not say that — a run with no policy also exits 4 — so the message is what
    distinguishes them, and nothing may be recorded either way.
    """
    runs_dir, run_id = _run(tmp_path, scenario="source-driven")
    pathlib.Path(runs_dir, run_id, "work", "launch.json").write_text(json.dumps({"run_id": run_id}))

    status = _degrade(
        Namespace(
            run_id=run_id,
            gate="source-driven:source-pin",
            detail="no mode on record",
        ),
        runs_dir,
    )

    assert status == 4
    assert "names no mode" in capsys.readouterr().err
    state = json.loads(pathlib.Path(runs_dir, run_id, "run-state.json").read_text())
    assert state["degradations"] == []


def test_an_unattended_run_passes_a_gate_only_on_the_answer_its_integrator_registered(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        scenario="source-driven",
        policy={"source_pin": {"on_failure": "continue-caveat"}},
    )
    request = gates_mod.GateRequest("source-driven:source-pin", detail="required by the source pin")

    gate, answer = gates_mod.resolve(runs_dir, run_id, request, mode="unattended")

    assert gate.name == "source-driven:source-pin"
    assert answer == "continue-caveat"


def test_a_policy_that_does_not_carry_the_gate_s_answer_stops_the_run(tmp_path):
    """Absence must not read as permission: a policy with no answer for this gate is not an answer."""
    runs_dir, run_id = _run(tmp_path, scenario="source-driven", policy={"source_pin": {}})
    request = gates_mod.GateRequest("source-driven:source-pin")

    with pytest.raises(gates_mod.GateUnanswerable, match="degrades only on"):
        gates_mod.resolve(runs_dir, run_id, request, mode="unattended")


def test_a_run_with_no_registered_policy_cannot_answer_its_own_gate(tmp_path):
    """The interactive run carries no policy. Unattended, that is a blocker rather than a free pass."""
    runs_dir, run_id = _run(tmp_path, scenario="source-driven")
    request = gates_mod.GateRequest("source-driven:source-pin")

    with pytest.raises(gates_mod.GateUnanswerable, match="no registered policy"):
        gates_mod.resolve(runs_dir, run_id, request, mode="unattended")


def test_an_attended_run_sends_the_gate_to_the_operator_naming_the_setting_that_settles_it(tmp_path):
    runs_dir, run_id = _run(
        tmp_path,
        scenario="source-driven",
        policy={"source_pin": {"on_failure": "continue-caveat"}},
    )
    request = gates_mod.GateRequest("source-driven:source-pin")

    with pytest.raises(gates_mod.GateUnanswerable, match="source_pin.on_failure"):
        gates_mod.resolve(runs_dir, run_id, request, mode="attended")


def test_a_gate_that_declares_no_degrade_value_cannot_be_passed_in_either_mode(tmp_path):
    """`external-vantage-before-scoping` is engine-enforced: what it guards is not something a policy may
    waive, so neither mode settles it and the run stops until it is met."""
    runs_dir, run_id = _run(tmp_path, scenario="network", policy={"aws_asset_source": {}})
    request = gates_mod.GateRequest("network:external-vantage-before-scoping")

    for mode in gates_mod.MODES:
        with pytest.raises(gates_mod.GateUnanswerable, match="no degrade value"):
            gates_mod.resolve(runs_dir, run_id, request, mode=mode)


def test_a_gate_already_recorded_as_degraded_does_not_stop_the_run_again(tmp_path):
    """`gate-degraded` is what records the answer, and a run that recorded one has passed that gate."""
    runs_dir, run_id = _run(
        tmp_path, scenario="source-driven", degraded=("source-driven:source-pin",)
    )
    request = gates_mod.GateRequest("source-driven:source-pin")

    gate, answer = gates_mod.resolve(runs_dir, run_id, request, mode="attended")

    assert gate.name == "source-driven:source-pin"
    assert "already recorded" in answer


def test_one_gate_is_degraded_once(tmp_path):
    """The audit, the report and the metrics all read `run-state.degradations`. A second row for the same
    gate inflates every one of those counts for a single answer."""
    runs_dir, run_id = _run(
        tmp_path, scenario="source-driven", policy={"source_pin": {"on_failure": "continue-caveat"}}
    )
    gate = gates_mod.for_run(runs_dir, run_id)["source-driven:source-pin"]

    first = gates_mod.record_degradation(runs_dir, run_id, gate, answer="continue-caveat", detail="once")
    second = gates_mod.record_degradation(runs_dir, run_id, gate, answer="continue-caveat", detail="again")

    assert first is not None and second is None
    state = json.loads(pathlib.Path(runs_dir, run_id, "run-state.json").read_text())
    assert [row["gate"] for row in state["degradations"]] == [gate.name]
    assert state["degradations"][0]["detail"] == "once"
    # The other writer of `answer_source`: a policy this run registered authorised the skip, and the
    # run record, the report and the integrator log are what carry that attribution.
    assert state["degradations"][0]["answer_source"] == "registered"


def test_the_core_s_own_gates_bind_every_scenario_and_a_scenario_cannot_replace_one(tmp_path):
    """The connection and the operator's approval are the core's, so no scenario removes or weakens them:
    a run whose approval lived only in a contract would be approved by whoever read the contract."""
    runs_dir, run_id = _run(tmp_path, scenario="blackbox")

    declared = gates_mod.for_run(runs_dir, run_id)

    assert {"connection", "operator-confirmation"} <= set(declared)
    assert declared["connection"] is gates_mod.UNIVERSAL_GATES[0]
    assert all(gate.takes_value for gate in gates_mod.UNIVERSAL_GATES)


def test_an_attended_run_is_told_to_record_the_answer_and_an_answered_gate_passes(tmp_path):
    """Silence is not consent: the operator's approval is unanswerable until it is recorded, and recording
    it is what lets the run continue."""
    runs_dir, run_id = _run(tmp_path, scenario="blackbox")
    request = gates_mod.GateRequest("operator-confirmation", detail="the core requires it")

    with pytest.raises(gates_mod.GateUnanswerable) as unanswered:
        gates_mod.resolve(runs_dir, run_id, request, mode="attended")
    gates_mod.record_answer(runs_dir, run_id, "operator-confirmation", answer="approved", source="operator")
    gate, answer = gates_mod.resolve(runs_dir, run_id, request, mode="attended")

    assert "dast gate-answer" in str(unanswered.value)
    assert (gate.name, answer) == ("operator-confirmation", "approved")


def test_an_unattended_run_reads_the_value_its_policy_registered_and_refuses_an_empty_one(tmp_path):
    """A policy that names no value has not answered: absence must not read as permission."""
    answered_dir, answered_id = _run(
        tmp_path / "answered", scenario="blackbox", policy={"connection": {"mode": "protonvpn"}}
    )
    silent_dir, silent_id = _run(tmp_path / "silent", scenario="blackbox", policy={"connection": {}})
    request = gates_mod.GateRequest("connection", detail="the core requires it")

    gate, answer = gates_mod.resolve(answered_dir, answered_id, request, mode="unattended")
    with pytest.raises(gates_mod.GateUnanswerable) as unanswered:
        gates_mod.resolve(silent_dir, silent_id, request, mode="unattended")

    assert (gate.name, answer) == ("connection", "protonvpn")
    assert "absence is not permission" in str(unanswered.value)


def test_an_answer_is_recorded_once_so_a_run_cannot_change_what_it_was_approved_for(tmp_path):
    runs_dir, run_id = _run(tmp_path, scenario="blackbox")

    gates_mod.record_answer(runs_dir, run_id, "connection", answer="direct", source="operator")
    gates_mod.record_answer(runs_dir, run_id, "connection", answer="tor", source="operator")

    assert gates_mod.answer_for(runs_dir, run_id, "connection") == "direct"
    assert gates_mod.answer_for(runs_dir, run_id, "operator-confirmation") == ""


def test_a_gate_answering_from_something_no_person_can_grant_is_refused_where_it_is_declared(monkeypatch):
    """Each of these is invisible until a run reaches the gate, and then closes every route past it.

    The last case is the one that fails in the permissive direction: an operator-input gate naming an
    ASSUMABLE field is filled from `DEFAULT_POLICY`, so the run would answer from a default the single
    question the gate exists to put to a person.
    """
    from dastlib.domain import policy as policy_mod
    from dastlib.scenarios import base as scenarios_base

    cases = (
        ("a key no registration carries", {"policy_key": "operator_confirmation", "policy_field": "granted_by"}),
        ("a field the key does not have", {"policy_key": "connection", "policy_field": "nope"}),
        ("an unclassified pair", {"policy_key": "connection", "policy_field": "unlisted"}),
        ("an assumable answer to an operator question", {"policy_key": "sqlmap", "policy_field": "allow"}),
    )
    for case, fields in cases:
        if case == "an unclassified pair":
            # A field present in the schema and classified by neither set is invalid too.
            monkeypatch.setitem(policy_mod.POLICY_SCHEMA["connection"], "unlisted", {"x"})

        gate = scenarios_base.ScenarioGate(
            name="invented",
            tag=scenarios_base.GateTag.OPERATOR_INPUT,
            why="w",
            takes_value=True,
            **fields,
        )

        with pytest.raises(policy_mod.GateNotRegistrable, match="invented"):
            policy_mod.refuse_unregistrable_gate(gate)


def test_an_unattended_run_passes_the_confirmation_gate_on_the_approval_its_integrator_registered(tmp_path):
    """The gate is answered from the policy key an integrator can actually register.

    Naming a key outside `POLICY_SCHEMA` closes every route past the gate at once — registration
    rejects it, the merge drops it, no default supplies it, and an unattended run has nobody to ask —
    so every run of every target halts before its first job with nothing an operator can fix.
    """
    from dastlib.gateway import integrators as integrators_mod

    runs_dir, run_id = _run(
        tmp_path, scenario="blackbox", policy=integrators_mod.merge_policy(integrators_mod.DEFAULT_POLICY)
    )

    gate, answer = gates_mod.resolve(
        runs_dir, run_id, gates_mod.GateRequest("operator-confirmation", detail="before any work"), mode="unattended"
    )

    assert gate.name == "operator-confirmation"
    assert answer == "authorized"


def test_a_registered_policy_that_omits_the_approval_still_holds_the_run(tmp_path):
    """Absence is not permission: the gate captures a person's approval of the stand, the floor and the
    breadth, and a run that reads a missing value as consent grants itself the one thing it may not."""
    runs_dir, run_id = _run(tmp_path, scenario="blackbox", policy={"connection": {"mode": "direct"}})

    with pytest.raises(gates_mod.GateUnanswerable, match="absence is not permission"):
        gates_mod.resolve(runs_dir, run_id, gates_mod.GateRequest("operator-confirmation"), mode="unattended")
