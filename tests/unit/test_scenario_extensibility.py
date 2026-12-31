"""A fourth scenario plugs in as a package: no branch in core changes to run it."""

import argparse
import json
import types

import pytest
from dastlib.domain.plan_models import RunState
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import engine as engine_mod, facts as facts_mod, gates as gates_mod, store as workflow_store
from dastlib.workflow.queue_updates import QueueDelta
from dastlib.workflow.stage_facts import StageFacts
from dastlib.workflow.store import WorkflowStore


def _fourth_scenario():
    """A scenario the engine has never heard of, declaring one gate and one executable step.

    Written as a module object rather than a package on disk because what is under test is the protocol:
    the registry takes anything that answers these members, which is what "a package and one registration"
    means for a reader wondering what a new scenario costs.
    """
    scenario = types.SimpleNamespace()
    scenario.scenario_type = "fourth"
    scenario.contract = ".claude/commands/scenario-fourth.md"
    scenario.spec_model = lambda: None
    scenario.gates = lambda: (
        scenarios_base.ScenarioGate(
            name="fourth:vendor-window",
            tag=scenarios_base.GateTag.OPERATOR_INPUT,
            why="the vendor allows testing inside an agreed window",
            policy_key="vendor_window",
            policy_field="on_closed",
            degrades_to="wait",
        ),
    )
    scenario.steps = lambda: (
        scenarios_base.ScenarioStep(
            id="fourth:mechanical-fixture",
            phase="3",
            handler_id="write-fixture",
            completion="artifact:artifacts/fourth-mechanical.json",
        ),
        scenarios_base.ScenarioStep(
            id="fourth:window-check",
            phase="4",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            requires_gate="fourth:vendor-window",
            completion="run-state:change_analysis_done",
        ),
    )
    scenario.audit_requirements = lambda: scenarios_base.AuditRequirements(prod_validation=False)
    scenario.prepare_launch = lambda spec, **kwargs: scenarios_base.LaunchPreparation()
    scenario.prepare_restored = lambda spec, **kwargs: kwargs["launch"]
    scenario.handlers = lambda: {"write-fixture": lambda spec, *, context, run_id: 0}
    scenario.phases = lambda: ()
    scenario.accepts_related_asset = lambda spec, *, asset, discovered=(), workspace_dir="": (
        scenarios_base.host_is_within(asset, discovered)
    )
    scenario.floor_rows = lambda spec, assets=(): ()
    # A new scenario states what its sessions may not read, even when the answer is nothing: the launcher
    # calls this for every scenario, so a package that omits it fails the run rather than the review.
    scenario.read_boundary = lambda layout: ()
    # And which of its own spec fields authorise a run, even when the answer is none: three gates ask
    # this, so a package that omits it stops a run at Phase 1 rather than failing its own review.
    scenario.authorization_spec_paths = lambda: ()
    scenario.coverage = lambda spec, workspace_dir="", check_ids=(): None
    return scenario


@pytest.fixture
def fourth(monkeypatch):
    scenario = _fourth_scenario()
    monkeypatch.setitem(scenarios_registry.SCENARIOS, scenario.scenario_type, scenario)
    return scenario


def _run(tmp_path, *, policy=None, run_id="2026-08-20_qa_deep_fourth"):
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id / "snapshot").mkdir(parents=True)
    (runs_dir / run_id / "plan").mkdir(parents=True)
    (runs_dir / run_id / "work").mkdir(parents=True)
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps({"name": "t", "scenario_type": "fourth"}), encoding="utf-8"
    )
    (runs_dir / run_id / "work" / "target-spec.json").write_text(
        json.dumps({"name": "t", "scenario_type": "fourth"}), encoding="utf-8"
    )
    (runs_dir / run_id / "run-state.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "phase": "4",
                "scenario_type": "fourth",
                "target_name": "t",
                "audit_done": True,
            }
        ),
        encoding="utf-8",
    )
    (runs_dir / run_id / "plan" / "check-plan.json").write_text(json.dumps({"floor": []}), encoding="utf-8")
    if policy is not None:
        (runs_dir / run_id / "integration-context.json").write_text(
            json.dumps({"contract_version": "2.0", "autonomous_policy": policy}), encoding="utf-8"
        )
    return runs_dir, run_id


def test_a_fourth_scenario_s_gate_is_resolved_without_touching_the_gate_lookup(tmp_path, fourth):
    """The gate is found because the run's scenario declares it, not because core lists it anywhere."""
    runs_dir, run_id = _run(tmp_path, policy={"vendor_window": {"on_closed": "wait"}})

    declared = gates_mod.for_run(str(runs_dir), run_id)
    gate, answer = gates_mod.resolve(
        str(runs_dir), run_id, gates_mod.GateRequest("fourth:vendor-window"), mode="unattended"
    )

    assert set(declared) == {"connection", "operator-confirmation", "fourth:vendor-window"}
    assert gate.policy_path == "vendor_window.on_closed"
    assert answer == "wait"


def test_a_fourth_scenario_s_step_becomes_work_the_dispatcher_hands_out(tmp_path, fourth):
    """One package and one registration: the dispatcher performs the step, seeds its job and hands it out
    with no phase list, no gate list and no `if scenario ==` anywhere in the walk."""
    runs_dir, run_id = _run(tmp_path, policy={"vendor_window": {"on_closed": "wait"}})
    store = WorkflowStore(str(runs_dir), redactor=ProjectRedactor((), ()))
    # A run this dispatcher has been driving: an earlier phase's stage settled in its ledger. Without one,
    # the run is refused as the orchestrator contract's, which is a different test.
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="phase-2-selftest",
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            objective="already performed",
            phase="2",
        ),
    )
    claim = store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id="phase-2-selftest")
    store.complete(run_id, "phase-2-selftest", claim.claim_token, {"outcome": "settled"})
    gates_mod.record_answer(str(runs_dir), run_id, "connection", answer="direct", source="operator")
    gates_mod.record_answer(str(runs_dir), run_id, "operator-confirmation", answer="approved", source="operator")
    callables = {
        name: (lambda: 0)
        for name in (
            "selftest",
            "ingest_runbook",
            "changeset",
            "tracker_sync",
            "plan_build",
            "record_coverage",
            "reindex_and_audit",
            "publish",
        )
    }
    callables[engine_mod.ANNOUNCE_PHASE] = lambda phase: 0
    facts = StageFacts(
        plan_rows=1,
        floor_rows=1,
        durability_required=True,
        scenario_counts_surface=False,
        has_tracker=False,
        changeset_built=True,
        scenario_stage_ids=(),
    )

    decision = engine_mod.advance(
        store,
        run_id,
        callables=callables,
        facts=facts,
        mode="unattended",
        load_spec=lambda _name: argparse.Namespace(capabilities=lambda: argparse.Namespace(has_prod_tier=False)),
    )

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "step-fourth-window-check"
    assert decision.work_order.purpose == "analyse"
    assert decision.phase == "4"
    assert decision.performed == ()


def test_a_fourth_scenario_s_mechanical_handler_is_claimed_executed_and_checked(tmp_path, fourth):
    """A handler id is executable plugin behaviour, not a declaration the dispatcher ignores."""
    runs_dir, run_id = _run(tmp_path)
    state_path = runs_dir / run_id / "run-state.json"
    state = json.loads(state_path.read_text(encoding="utf-8"))
    state["phase"] = "3"
    state_path.write_text(json.dumps(state), encoding="utf-8")
    store = WorkflowStore(
        str(runs_dir),
        load_spec=lambda _name: argparse.Namespace(capabilities=lambda: argparse.Namespace(has_prod_tier=False)),
        redactor=ProjectRedactor((), ()),
    )
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="phase-2-selftest",
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            objective="already performed",
            phase="2",
        ),
    )
    claim = store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id="phase-2-selftest")
    store.complete(run_id, "phase-2-selftest", claim.claim_token, {"outcome": "settled"})
    gates_mod.record_answer(str(runs_dir), run_id, "connection", answer="direct", source="operator")
    gates_mod.record_answer(str(runs_dir), run_id, "operator-confirmation", answer="approved", source="operator")

    def mechanical():
        artifact = runs_dir / run_id / "artifacts" / "fourth-mechanical.json"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text('{"ok": true}', encoding="utf-8")
        return 0

    def announce(phase):
        payload = json.loads(state_path.read_text(encoding="utf-8"))
        payload["phase"] = phase
        state_path.write_text(json.dumps(payload), encoding="utf-8")
        return 0

    decision = engine_mod.advance(
        store,
        run_id,
        callables={"scenario:write-fixture": mechanical, engine_mod.ANNOUNCE_PHASE: announce},
        facts=StageFacts(),
        mode="attended",
        load_spec=lambda _name: argparse.Namespace(capabilities=lambda: argparse.Namespace(has_prod_tier=False)),
        stages=(),
    )

    assert decision.kind == "WAIT_GATE"
    assert decision.gate == "fourth:vendor-window"
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == "step-fourth-mechanical-fixture")
    assert row.status == "completed"
    assert (runs_dir / run_id / "artifacts" / "fourth-mechanical.json").is_file()


def test_a_step_whose_applicability_the_engine_cannot_read_does_not_run(tmp_path, fourth):
    """The applicability vocabulary is closed: a form the engine does not read is a step nothing can
    decide, so it is refused rather than performed on a guess."""
    del tmp_path, fourth
    with pytest.raises(ValueError, match="names applies_when"):
        scenarios_base.ScenarioStep(
            id="fourth:guesswork",
            phase="4",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            completion="run-state:change_analysis_done",
            applies_when="whenever-it-seems-right",
        )


def test_a_step_declaring_neither_a_handler_nor_a_seeded_job_is_refused_at_declaration(tmp_path):
    """A step is mechanical or investigative, and nothing decides between them at run time."""
    del tmp_path
    with pytest.raises(ValueError, match="exactly one of handler_id, seed_agent_job and requests_queue"):
        scenarios_base.ScenarioStep(id="x", phase="4", completion="run-state:audit_done")

    with pytest.raises(ValueError, match="exactly one of handler_id, seed_agent_job and requests_queue"):
        scenarios_base.ScenarioStep(
            id="x",
            phase="4",
            completion="run-state:audit_done",
            handler_id="phase-4-plan-build",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
        )


def test_a_step_naming_a_phase_the_engine_does_not_know_is_refused(tmp_path):
    del tmp_path
    with pytest.raises(ValueError, match="not one of"):
        scenarios_base.ScenarioStep(
            id="x",
            phase="12",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            completion="run-state:audit_done",
        )


def test_a_run_whose_scenario_declares_nothing_settled_is_not_reported_complete(tmp_path, fourth):
    """A scenario addition is settled by what it produced. Until the step's own condition holds, the run
    carries an unmet obligation rather than reading as finished."""
    runs_dir, run_id = _run(tmp_path)
    store = WorkflowStore(str(runs_dir), load_spec=lambda _name: None)

    state = RunState.model_validate(json.loads((runs_dir / run_id / "run-state.json").read_text()))

    assert state.change_analysis_done is False
    assert store.status(run_id).completion.scenario_postconditions_complete is False


def test_a_misspelled_audit_requirement_is_refused_rather_than_read_as_no_obligation(tmp_path, fourth):
    """`getattr(..., default=False)` would read a typo as "this run does not owe it" — a step silently
    never performed, which is the outcome the closed vocabularies exist to prevent."""
    del tmp_path, fourth
    with pytest.raises(ValueError, match="names applies_when 'prod_validaton'"):
        scenarios_base.ScenarioStep(
            id="fourth:typo",
            phase="4",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            completion="run-state:change_analysis_done",
            applies_when="prod_validaton",
        )


def test_an_audit_step_needs_both_the_obligation_and_the_capability(tmp_path):
    """The obligation says the scenario owes the work; the capability says the target has anything to do it
    against. A run with no prod tier owes no production verdict however the scenario is written."""
    del tmp_path
    step = scenarios_base.ScenarioStep(
        id="s:prodval",
        phase="7b",
        seed_agent_job="validate",
        agent_contract="prodval",
        completion="verdicts:PRODVAL",
        applies_when=scenarios_base.AuditRequirement.PROD_VALIDATION,
    )
    owing = types.SimpleNamespace(audit_requirements=lambda: scenarios_base.AuditRequirements(prod_validation=True))
    not_owing = types.SimpleNamespace(
        audit_requirements=lambda: scenarios_base.AuditRequirements(prod_validation=False)
    )
    with_prod = argparse.Namespace(capabilities=lambda: argparse.Namespace(has_prod_tier=True))
    without_prod = argparse.Namespace(capabilities=lambda: argparse.Namespace(has_prod_tier=False))

    assert facts_mod.step_applies(owing, step, spec=with_prod) is True
    assert facts_mod.step_applies(owing, step, spec=without_prod) is False
    assert facts_mod.step_applies(owing, step, spec=None) is False
    assert facts_mod.step_applies(not_owing, step, spec=with_prod) is False


def test_a_step_the_status_query_cannot_read_refuses_instead_of_reporting_incomplete(tmp_path, fourth):
    """The status query and the dispatcher read the completion vocabulary through the same reader. Reading
    it here as "not settled" would report a run that can never finish as merely unfinished."""
    runs_dir, run_id = _run(tmp_path)
    fourth.steps = lambda: (
        scenarios_base.ScenarioStep(
            id="fourth:guesswork",
            phase="4",
            seed_agent_job="analyse",
            agent_contract="change-analysis",
            completion="when-it-feels-done",
        ),
    )
    store = WorkflowStore(str(runs_dir), load_spec=lambda _name: None)

    with pytest.raises(workflow_store.WorkflowRunInvalid, match="not one this engine reads"):
        store.status(run_id)


def test_a_queue_step_is_settled_by_every_verdict_owing_it_not_by_their_item(tmp_path, fourth):
    """Two findings on one item and asset are two obligations, minted one per verdict. Read by item and
    asset instead, the first one's work answers for both, and the run reads as complete while it still owes
    the second."""
    runs_dir, run_id = _run(tmp_path)
    fourth.steps = lambda: (scenarios_base.ScenarioStep(id="fourth:report", phase="8", requests_queue="report"),)
    (runs_dir / run_id / "check_results.json").write_text(json.dumps([
        {"item": "login", "target": "qa.example", "status": "vuln", "check_id": "AUTH-1"},
        {"item": "login", "target": "qa.example", "status": "vuln", "check_id": "AUTH-2"},
    ]), encoding="utf-8")
    store = WorkflowStore(str(runs_dir), load_spec=lambda _name: None, redactor=ProjectRedactor((), ()))

    def settle_one():
        store.add_job(run_id, store.planned_queue_jobs(run_id, "report")[0])
        store.update_queues(run_id, {"report": QueueDelta.requested(remove=["login"])}, origin="engine")
        return store.status(run_id).completion.scenario_postconditions_complete

    assert len(store.planned_queue_jobs(run_id, "report")) == 2
    assert settle_one() is False, "one verdict's work answered for the other"
    assert settle_one() is True


def test_a_verdict_the_step_names_settles_it(tmp_path, fourth):
    """The `verdicts:` arm is what a scenario addition that produces verdicts is settled by — the plan's
    rows say what was executed, not what the addition owed."""
    runs_dir, run_id = _run(tmp_path)
    fourth.steps = lambda: (
        scenarios_base.ScenarioStep(
            id="fourth:prodval",
            phase="7b",
            seed_agent_job="validate",
            agent_contract="prodval",
            completion="verdicts:PRODVAL",
        ),
    )
    store = WorkflowStore(str(runs_dir), load_spec=lambda _name: None)

    assert store.status(run_id).completion.scenario_postconditions_complete is False

    (runs_dir / run_id / "check_results.json").write_text(
        # `status`, which is what a recorded verdict carries — `verdict` is a key no writer produces,
        # so the row it made was one no run could have recorded.
        json.dumps([{"check_id": "PRODVAL-01", "status": "safe"}]), encoding="utf-8"
    )

    assert store.status(run_id).completion.scenario_postconditions_complete is True
