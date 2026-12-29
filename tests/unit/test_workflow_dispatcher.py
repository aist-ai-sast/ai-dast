"""The dispatcher: mechanical stages run once, in phase order, and a phase holds the run while it has work."""

import argparse
import dataclasses
import json
import pathlib
import shutil
import sqlite3
import types

import pytest
from dastlib import aist_export as aist_export_mod, finding_sidecar, kernel as kernel_mod, run_folder
from dastlib.domain.agent_execution_models import SkillAuditVerdict
from dastlib.domain.artifact_models import TrackerSyncStatus
from dastlib.domain.check_result_models import RecordedCheckResults
from dastlib.domain.plan_models import PlanRow, RunState
from dastlib.domain.queue_review_models import QuestionRuling
from dastlib.domain.run_phases import PHASES, RunPhase
from dastlib.domain.workflow_models import (
    REPAIR_SCOPE,
    AgentContractName,
    ExecutionFailure,
    FailureCause,
    GrantedAuthority,
    JobLedger,
    JobStatus,
    OutputKind,
    RepairCommit,
    RequiredOutput,
    RetryPolicy,
    ValidationRequirement,
    WorkflowJob,
)
from dastlib.registry.targets import TargetSpec
from dastlib.run import (
    host_toolchain as host_toolchain_mod,
    operator_actions as operator_actions_mod,
    repair as repair_mod,
    repair_staging as repair_staging_mod,
    skill_updates as skill_updates_mod,
)
from dastlib.scenarios import registry as scenarios_registry_mod
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import (
    agent_input_context as agent_input_context_mod,
    agent_input_projection as agent_input_projection_mod,
    engine as engine_mod,
    engine_jobs as engine_jobs_mod,
    facts as facts_mod,
    gates as gates_mod,
    handlers as handlers_mod,
    launch_document,
    scenario_steps as scenario_steps_mod,
)
from dastlib.workflow.engine_models import DecisionKind, DecisionTraceNeed, WaitReason
from dastlib.workflow.errors import JobInvalid
from dastlib.workflow.queue_updates import QueueDelta
from dastlib.workflow.report_withdrawal import withdraw_replaced
from dastlib.workflow.stage_facts import SkillGrowthOutcome, StageFacts
from dastlib.workflow.store import WorkflowRunInvalid
from pydantic import ValidationError

from tests.conftest import (
    EXAMPLE_TARGETS,
    REPO_ROOT,
    TEST_CHECKS,
    TEST_SKILL_PROJECT,
    bind_plan_values,
    check_handout,
    instance_layout,
    prepare_registry_run as _prepare_registry_run,
    registry_runtime as _registry_runtime,
    result_identity,
    workflow_store as _store,
    write_armed_spec as _armed,
    write_closer_evidence,
    write_plan as _write_plan,
    write_run_state,
    write_sealed_launch,
)


def _runs(tmp_path, run_id="2026-08-20_qa_deep_dispatcher", *, armed=True, gates_answered=True):
    runs_dir = tmp_path / "runs"
    (runs_dir / run_id).mkdir(parents=True)
    if armed:
        # What `snapshot` leaves behind. Without it the run was never armed — no stand, no tier, no gate
        # answers — and the dispatcher refuses to drive it, so every case here needs one.
        snapshot = runs_dir / run_id / "snapshot"
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "target-spec.armed.json").write_text(
            json.dumps(
                {
                    "name": "qa-target",
                    "assets": [{"id": "app"}],
                    "environments": {
                        "prod": {"rules": "controlled-write", "addresses": {"app": "https://prod.example.test"}},
                    },
                }
            ),
            encoding="utf-8",
        )
        # The other half of arming: the answers the run's universal gates were settled with. Without them
        # the dispatcher stops for the operator's confirmation before it performs anything, which is the
        # behaviour a run armed by hand would get and not what these cases are about.
        work = runs_dir / run_id / "work"
        write_sealed_launch(runs_dir, run_id, target="qa-target")
        (work / "target-spec.json").write_text(
            json.dumps({"name": "qa-target", "scenario_type": "source-driven"}),
            encoding="utf-8",
        )
        (work / "jobs.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "run_id": run_id,
                    "jobs": [
                        {
                            "job_id": "phase-1-restore-prepare",
                            "executor": engine_mod.ENGINE_CLAIMANT,
                            "purpose": "mechanical",
                            "objective": "fixture: completed Phase 1 preparation",
                            "phase": "1",
                            "required": True,
                            "status": "completed",
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        if not gates_answered:
            return runs_dir, run_id
        (work / "gate-answers.json").write_text(
            json.dumps(
                {
                    "connection": {"gate": "connection", "answer": "direct", "answer_source": "operator"},
                    "operator-confirmation": {
                        "gate": "operator-confirmation",
                        "answer": "admission-contract",
                        "answer_source": "registered",
                    },
                }
            ),
            encoding="utf-8",
        )
    return runs_dir, run_id


_write_state = write_run_state




def _set_capacity(runs_dir, run_id, capacity=3):
    (runs_dir / run_id / "integration-context.json").write_text(
        json.dumps(
            {
                "execution_policy": {"session_capacity": capacity},
            }
        ),
        encoding="utf-8",
    )
    return capacity


class _Stages:
    """Every mechanical stage, recording what ran so a repeat is visible, and the facts they establish."""

    def __init__(self, runs_dir, run_id, *, failing=(), applicable=()):
        self.calls = []
        self._runs_dir = runs_dir
        self._run_id = run_id
        self._failing = set(failing)
        self._coverage = {}
        self.facts = StageFacts(
            durability_required=True,
            scenario_counts_surface=True,
            plan_rows=3,
            floor_rows=1,
            needs_environment_preparation="runbook" in applicable,
            missing_account_refs=(),
            account_preconditions_ready=False,
            changeset_built=True,
            tracker_status=TrackerSyncStatus.COMPLETE,
            has_tracker="tracker" in applicable,
            teardown_complete=False,
            skill_growth=SkillGrowthOutcome.UNSETTLED,
            scenario_stage_ids=("phase-4-changeset",),
        )
        self.announced = []
        self.callables = {name: self._stage(name) for name in handlers_mod.CALLABLE_NAMES}
        self.callables[engine_mod.WAVE_BARRIER] = self._stage(engine_mod.WAVE_BARRIER)
        self.callables[engine_mod.ANNOUNCE_PHASE] = self._announce
        self.callables["record_coverage"] = self._stage("record_coverage", lambda: self._record_coverage())
        self.callables["teardown"] = self._stage("teardown", lambda: setattr(self.facts, 'teardown_complete', True))
        self.callables["skill_growth_apply"] = self._stage(
            "skill_growth_apply",
            lambda: setattr(self.facts, 'skill_growth', SkillGrowthOutcome.APPLIED),
        )
        self.callables["account_preconditions"] = self._stage(
            "account_preconditions",
            lambda: setattr(self.facts, 'account_preconditions_ready', True),
        )
        # Every handler the installed scenarios declare, the way composition registers them: a fixture that
        # lists them by hand goes stale the moment a scenario declares another one.
        for scenario in scenarios_registry_mod.SCENARIOS.values():
            for handler_id in scenario.handlers():
                name = f"scenario:{handler_id}"
                self.callables.setdefault(name, self._stage(name, self._scenario_handler(handler_id)))

    def _scenario_handler(self, handler_id):
        """What the fixture's stand-in for one scenario handler leaves behind."""
        if handler_id == "collect-recon":
            return lambda: _write_recon_collection(self._runs_dir, self._run_id)
        return None

    def _record_coverage(self):
        """What `record-coverage` leaves behind: the record every later read of the state carries, and the
        verdicts it was measured from."""
        self._coverage = {"unit": "check", "analysed": 2}
        current = kernel_mod.jload(run_folder.run_state_file(str(self._runs_dir), self._run_id))
        verdicts = RecordedCheckResults.from_list(
            kernel_mod.json_file_or_default(run_folder.check_results_file(str(self._runs_dir), self._run_id), [])
        )
        _write_state(
            self._runs_dir,
            self._run_id,
            phase="8",
            audit_done=True,
            coverage=self._coverage,
            coverage_counted=list(verdicts.analysed_check_ids()),
            change_analysis_done=bool(current.get("change_analysis_done")),
        )

    def _announce(self, phase):
        """What `state-set --phase` does for the dispatcher: the run records the phase it moved into."""
        self.announced.append(phase)
        current = kernel_mod.jload(run_folder.run_state_file(str(self._runs_dir), self._run_id))
        _write_state(
            self._runs_dir,
            self._run_id,
            phase=phase,
            audit_done=True,
            coverage=self._coverage,
            change_analysis_done=bool(current.get("change_analysis_done")),
        )
        return 0

    def _stage(self, name, effect=None):
        def run():
            self.calls.append(name)
            if name in self._failing:
                return 4
            if effect is not None:
                effect()
            return 0

        return run


def _write_recon_collection(runs_dir, run_id):
    """What the Phase-0 passive collector leaves behind."""
    artifact = pathlib.Path(run_folder.recon_collection_file(str(runs_dir), run_id))
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text(
        json.dumps(
            {
                "hosts": ["qa.example"],
                "sources": ["dns"],
                "passive_only": True,
            }
        ),
        encoding="utf-8",
    )
    return 0


def _settled_stage(store, run_id, handler_id, *, phase):
    """One stage this dispatcher already performed, as its ledger row — what makes a run ours to drive."""
    store.add_job(
        run_id,
        WorkflowJob(
            job_id=handler_id,
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            objective=f"already performed: {handler_id}",
            phase=phase,
        ),
    )
    claim = store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id=handler_id)
    store.complete(run_id, handler_id, claim.claim_token, {"outcome": "settled"})


class _ProdCapableSpec:
    """A spec whose target has a production tier, which is what makes prod cross-validation reachable."""

    def __init__(self, scenario_type="source-driven"):
        self.scenario_type = scenario_type

    @staticmethod
    def capabilities():
        return argparse.Namespace(has_prod_tier=True)

    def to_dict(self):
        return {"name": "t", "scenario_type": self.scenario_type}


def _advance(store, run_id, stages, *, mode="unattended", load_spec=None):
    # Scenario tests drive logical time; retry-policy tests observe the waiting boundary themselves.
    deadlines = [job.not_before for job in store.ledger(run_id).jobs if job.not_before]
    if deadlines:
        due = max([store.now(), *deadlines])
        store.now = lambda: due
    return engine_mod.advance(
        store, run_id, callables=stages.callables, facts=stages.facts, mode=mode, load_spec=load_spec
    )


def _complete_declared_outputs(store, run_id, decision, runs_dir):
    """Settle synthetic agent work with the durable outputs its work order declares."""
    requirements = decision.work_order.required_outputs
    result = {"outcome": "settled", "outputs": []}
    for requirement in requirements:
        kind, value = OutputKind.split(requirement)
        if kind is None and "/" in requirement:
            # A bare run path is an artifact address, as `RequiredOutputVerifier.holds` reads it.
            kind, value = OutputKind.ARTIFACT, requirement
        if kind == OutputKind.ARTIFACT:
            relative = value
            path = pathlib.Path(run_folder.run_file(str(runs_dir), run_id, relative))
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = (
                {
                    "target": "qa.example",
                    "summary": "synthetic scenario research",
                    "observations": [{"item": "qa.example", "detail": "reachable"}],
                }
                if relative == "artifacts/recon.json"
                else (
                    {
                        "version": 1,
                        "run_id": run_id,
                        "job_id": decision.job_id,
                        "attempt": decision.attempt,
                        "resources": [],
                    }
                    if relative == "artifacts/cleanup.json"
                    else (
                        {"version": 1, "run_id": run_id, "proposals": []}
                        if relative == "artifacts/skill-growth.json"
                        else (
                            {
                                "resources": [
                                    {
                                        "resource": "synthetic",
                                        "resource_id": "fixture-1",
                                        "kind": "object",
                                        "status": "ready",
                                        "created_this_run": True,
                                        "ownership_marker": run_id,
                                        "cleanup_runbook": "dast/targets/synthetic/cleanup.md",
                                    }
                                ]
                            }
                            if relative == "artifacts/runbook.json"
                            else {}
                        )
                    )
                )
            )
            if relative == "artifacts/cleanup.json":
                job = next(row for row in store.ledger(run_id).jobs if row.job_id == decision.job_id)
                runbook = kernel_mod.json_file_or_default(run_folder.runbook_file(str(runs_dir), run_id), {})
                resources = []
                for row in runbook.get("resources", []):
                    if not row.get("created_this_run"):
                        continue
                    cleaned = job.env_rules == "full"
                    resources.append(
                        {
                            "resource": row["resource"],
                            "resource_id": row["resource_id"],
                            "created_this_run": True,
                            "ownership_verified": cleaned,
                            "outcome": "cleaned" if cleaned else "left-standing",
                            "evidence_seqs": [1] if cleaned else [],
                        }
                    )
                payload["resources"] = resources
                if resources and job.env_rules == "full":
                    write_closer_evidence(runs_dir, run_id, attempt=decision.attempt)
            if relative == "artifacts/runbook.json":
                cleanup_path = runs_dir.parent / "dast" / "targets" / "synthetic" / "cleanup.md"
                cleanup_path.parent.mkdir(parents=True, exist_ok=True)
                cleanup_path.write_text("# Reviewed cleanup\n", encoding="utf-8")
            path.write_text(json.dumps(payload), encoding="utf-8")
        elif kind == OutputKind.RUN_STATE:
            state_path = run_folder.run_state_file(str(runs_dir), run_id)
            kernel_mod.jdump(state_path, {**kernel_mod.jload(state_path), value: True})
        elif requirement == RequiredOutput.VERDICTS_INPUTS:
            verdict_path = run_folder.check_results_file(str(runs_dir), run_id)
            rows = kernel_mod.json_file_or_default(verdict_path, [])
            work_order = decision.work_order
            if work_order.origin == "agent" and work_order.purpose == "check":
                registered = [
                    (
                        decision.job_id,
                        work_order.inputs[0],
                        work_order.scope[0],
                    )
                ]
            else:
                plan = kernel_mod.jload(run_folder.check_plan_file(str(runs_dir), run_id))
                by_id = {
                    row["id"]: row
                    for section in ("floor", "explore", "retest", "change_driven")
                    for row in plan.get(section, [])
                }
                registered = [
                    (row_id, by_id[row_id].get("item") or row_id, by_id[row_id].get("target") or "")
                    for row_id in work_order.inputs
                ]
            rows.extend(
                {"check_id": check_id, "item": item, "target": target, "status": "safe"}
                for check_id, item, target in registered
            )
            kernel_mod.jdump(verdict_path, rows)
        elif kind == OutputKind.VERDICTS:
            verdict_path = run_folder.check_results_file(str(runs_dir), run_id)
            rows = kernel_mod.json_file_or_default(verdict_path, [])
            rows.append({"check_id": f"{value}synthetic", "status": "safe"})
            kernel_mod.jdump(verdict_path, rows)
        else:
            result["outputs"].append(requirement)
    return store.complete(run_id, decision.job_id, decision.claim_token, result)


def _drive(store, run_id, stages, *, mode="unattended", load_spec=None, calls=12):
    """Call the dispatcher the way the runner does — until it stops asking to be called again.

    A stage whose effect only the NEXT host call can observe ends the call it ran in, so one `advance` is
    not the whole of a phase. Bounded, so a dispatcher that never settles fails as a test rather than
    spinning.
    """
    for _ in range(calls):
        decision = _advance(store, run_id, stages, mode=mode, load_spec=load_spec)
        if decision.job_id in {row.job_id for row in engine_mod.CORE_JOBS}:
            # The universal work every run owes — today the CVE sweep — is not what any of these cases is
            # about, and it holds phase 6 open until an agent settles it. Settled here the way the runner's
            # session settles it, so the run reaches the phase under test.
            _complete_declared_outputs(store, run_id, decision, stages._runs_dir)
            continue
        if not decision.call_again:
            return decision
    msg = f"the dispatcher asked to be called again {calls} times without settling"
    raise AssertionError(msg)


def test_every_applicable_stage_runs_in_phase_order_and_then_the_run_is_done(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    decision = _drive(store, run_id, stages)

    assert stages.calls == [
        "selftest",
        "changeset",
        "plan_build",
        "record_coverage",
        "reindex_and_audit",
        "teardown",
    ]
    assert stages.announced == ["3", "4", "6", "7", "7b", "8", "9"]
    assert decision.kind == "DONE"


#: Every product scenario, with the mode and scenario-owned stages its own declaration carries.
PRODUCT_SCENARIOS = (
    ("source-driven", "unattended", ("phase-4-changeset",)),
    ("source-driven", "attended", ("phase-4-changeset",)),
    ("network", "unattended", ()),
    ("network", "attended", ()),
    ("blackbox", "attended", ()),
)


def _scenario_lifecycle(tmp_path, scenario_type, mode, scenario_stage_ids, *, run_type="", invocation=None):
    """One run of `scenario_type` armed at phase 0, ready to be driven through its whole lifecycle.

    Mechanical callables are hermetic stand-ins; every job and required output uses the production ledger.
    """
    runs_dir, run_id = _runs(tmp_path, armed=False)
    work = runs_dir / run_id / "work"
    work.mkdir(parents=True)
    write_sealed_launch(
        runs_dir, run_id, target="qa-target", scenario_type=scenario_type, mode=mode,
        connection="direct", invocation=invocation or {},
        prepared={"env_rules": "controlled-write", "run_type": run_type, "auth": {"missing_account_refs": []}})
    (work / "target-spec.json").write_text(
        json.dumps(
            {
                "name": "qa-target",
                "scenario_type": scenario_type,
            }
        ),
        encoding="utf-8",
    )
    (work / "gate-answers.json").write_text(
        json.dumps(
            {
                "connection": {"gate": "connection", "answer": "direct", "answer_source": "operator"},
                "operator-confirmation": {
                    "gate": "operator-confirmation",
                    "answer": "approved",
                    "answer_source": "operator",
                },
            }
        ),
        encoding="utf-8",
    )
    _write_state(runs_dir, run_id, phase="0", target_name="qa-target", scenario_type=scenario_type, audit_done=False)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {
                    "id": "FLOOR-1",
                    "target": "qa.example",
                    "status": "pending",
                }
            ]
        },
    )
    spec = _ProdCapableSpec(scenario_type)
    store = _store(runs_dir, load_spec=lambda _name: spec)
    stages = _Stages(runs_dir, run_id)
    stages.facts.runs_dir = str(runs_dir)
    stages.facts.run_id = run_id
    stages.facts.has_workflow_launch = True
    stages.facts.scenario_stage_ids = scenario_stage_ids

    def collect_recon():
        artifact = runs_dir / run_id / "artifacts" / "recon-collection.json"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(
            json.dumps(
                {
                    "hosts": ["qa.example"],
                    "sources": ["dns"],
                    "passive_only": True,
                }
            ),
            encoding="utf-8",
        )
        stages.calls.append("scenario:collect-recon")
        return 0

    def restore_prepare():
        checkpoint = work / "checkpoints" / "phase-1-prepared.json"
        checkpoint.parent.mkdir(parents=True, exist_ok=True)
        checkpoint.write_text('{"ok": true}', encoding="utf-8")
        stages.calls.append("restore_prepare")
        return 0

    def snapshot():
        snapshot_dir = runs_dir / run_id / "snapshot"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        (snapshot_dir / "target-spec.armed.json").write_text(
            json.dumps(
                {
                    "name": "qa-target",
                    "scenario_type": scenario_type,
                }
            ),
            encoding="utf-8",
        )
        (snapshot_dir / "resolved-target.json").write_text(
            json.dumps(
                {
                    "target_name": "qa-target",
                    "target_host": "qa.example",
                    "env_rules": "controlled-write",
                }
            ),
            encoding="utf-8",
        )
        stages.calls.append("snapshot")
        return 0

    stages.callables["scenario:collect-recon"] = collect_recon
    stages.callables["restore_prepare"] = restore_prepare
    stages.callables["snapshot"] = snapshot
    return runs_dir, run_id, store, stages, spec


def test_a_re_test_run_reaches_done_having_only_answered_for_its_finding(tmp_path):
    """It has no floor, and nothing it does not owe may be waited for: no discovery, second opinion, coverage
    or report."""
    runs_dir, run_id, store, stages, spec = _scenario_lifecycle(
        tmp_path, "source-driven", "unattended", (), run_type="retest",
        invocation={"retest": [{"finding_id": "f-1"}]})
    row = {"id": "RETEST-1", "item": "Order read", "target": "qa.example"}
    _write_plan(runs_dir, run_id, {"retest": [{**row, "status": "pending"}]})
    stages.facts.plan_rows, stages.facts.floor_rows = 1, 0
    owed = facts_mod.run_work(str(runs_dir), run_id)
    stages.facts.owes_research, stages.facts.owes_required_checks, stages.facts.owes_coverage = (
        owed.research, owed.required_checks, owed.coverage)
    performed = []

    for _ in range(40):
        decision = _advance(store, run_id, stages, mode="unattended", load_spec=lambda _name: spec)
        if decision.kind == "RUN_AGENT":
            performed.append(decision.agent_contract)
            _complete_declared_outputs(store, run_id, decision, runs_dir)
            if decision.agent_contract == "retest":
                _write_plan(runs_dir, run_id, {"retest": [{**row, "status": "done"}]})
        elif not decision.call_again:
            break

    assert (decision.kind, decision.complete) == ("DONE", True), decision.wire_dump()
    assert performed == ["retest", "close"]
    assert not {"record_coverage", "changeset", "scenario:collect-recon"} & set(stages.calls)


@pytest.mark.parametrize(("scenario_type", "mode", "scenario_stage_ids"), PRODUCT_SCENARIOS)
@pytest.mark.parametrize("pause_each_phase", [False, True])
def test_each_product_scenario_reaches_complete_through_one_phase_zero_to_nine_engine(
    tmp_path, scenario_type, mode, scenario_stage_ids, pause_each_phase
):
    """Complete each supported launch, including durable pause/resume at every phase boundary."""
    runs_dir, run_id, store, stages, spec = _scenario_lifecycle(tmp_path, scenario_type, mode, scenario_stage_ids)
    decisions = []
    paused_phases = []
    hold_id = ""
    announce = stages.callables[engine_mod.ANNOUNCE_PHASE]

    def pause(phase):
        nonlocal hold_id
        receipt = store.control_queue(run_id, {
            "action": "pause", "request_id": f"pause-{phase}",
            "expected_revision": store.ledger(run_id).revision, "reason": "inspect this phase",
        }, actor="operator")
        hold_id = receipt.item_id

    def announce_and_pause(phase):
        status = announce(phase)
        pause(phase)
        return status

    if pause_each_phase:
        stages.callables[engine_mod.ANNOUNCE_PHASE] = announce_and_pause
        pause(PHASES[0])
    for _ in range(80):
        decision = _advance(store, run_id, stages, mode=mode, load_spec=lambda _name: spec)
        decisions.append(decision)
        if decision.wait_reason == WaitReason.OPERATOR_HOLD:
            paused_phases.append(decision.phase)
            calls = list(stages.calls)
            ledger = store.ledger(run_id)
            store = _store(runs_dir, load_spec=lambda _name: spec)
            waiting = _advance(store, run_id, stages, mode=mode, load_spec=lambda _name: spec)
            assert waiting.kind == "WAIT_WORK" and waiting.wait_reason == WaitReason.OPERATOR_HOLD
            assert waiting.phase == decision.phase
            assert store.ledger(run_id) == ledger, "waiting after restart changed the queue"
            assert stages.calls == calls, "a paused phase performed new work"
            store.control_queue(run_id, {
                "action": "resume", "item_id": hold_id, "request_id": f"resume-{decision.phase}",
                "expected_revision": ledger.revision, "reason": "continue the same run",
            }, actor="operator")
            continue
        if decision.kind == "RUN_AGENT":
            _complete_declared_outputs(store, run_id, decision, runs_dir)
            if decision.work_order.plan_rows == ["FLOOR-1"]:
                _write_plan(
                    runs_dir,
                    run_id,
                    {
                        "floor": [
                            {
                                "id": "FLOOR-1",
                                "target": "qa.example",
                                "status": "done",
                            }
                        ]
                    },
                )
            continue
        if decision.call_again:
            continue
        if decision.kind == "DONE":
            break
        raise AssertionError(f"scenario {scenario_type} stalled at {decision.wire_dump()}")
    else:
        raise AssertionError(f"scenario {scenario_type} did not finish in 80 dispatches")

    assert decisions[-1].kind == "DONE"
    assert decisions[-1].complete is True
    assert stages.announced == list(PHASES[1:])
    assert paused_phases == (list(PHASES) if pause_each_phase else [])
    if scenario_type in ("source-driven", "blackbox"):
        assert "scenario:collect-recon" in stages.calls
        assert any(row.job_id == f"step-{scenario_type}-recon" for row in store.ledger(run_id).jobs)
    if scenario_type == "source-driven":
        assert stages.calls.index("changeset") < stages.calls.index("plan_build")
    if scenario_type == "network":
        assert "changeset" not in stages.calls


@pytest.mark.parametrize(("scenario_type", "mode", "scenario_stage_ids"), PRODUCT_SCENARIOS)
@pytest.mark.parametrize("doomed", ["check", "close"])
def test_a_scenario_still_audits_and_closes_when_a_job_exhausts_its_retries(
    tmp_path, scenario_type, mode, scenario_stage_ids, doomed
):
    """Capping a job must end its spend, not the run's remaining obligations.

    The two jobs whose loss could plausibly strand the lifecycle are a plan row, whose verdict the audit
    judges coverage by, and the closing judgement, whose cleanup Phase 9 verifies. Both are driven here:
    the run reaches every phase, records coverage, audits, tears down and finalises skill growth, and
    settles as incomplete — which is the honest answer when required work never produced a result.
    """
    runs_dir, run_id, store, stages, spec = _scenario_lifecycle(tmp_path, scenario_type, mode, scenario_stage_ids)
    handouts = []
    for _ in range(60):
        decision = _advance(store, run_id, stages, mode=mode, load_spec=lambda _name: spec)
        if decision.kind == "RUN_AGENT":
            is_plan_row = decision.work_order.plan_rows == ["FLOOR-1"]
            condemned = is_plan_row if doomed == "check" else decision.job_id == engine_jobs_mod.SKILL_GROWTH_JOB
            if condemned:
                handouts.append(decision.attempt)
                store.fail(
                    run_id,
                    decision.job_id,
                    decision.claim_token,
                    {"outcome": "failed","detail": "agent result refused: unsatisfiable"},
                    cause=FailureCause(futile=True),
                )
                continue
            _complete_declared_outputs(store, run_id, decision, runs_dir)
            if is_plan_row:
                _write_plan(runs_dir, run_id, {"floor": [{"id": "FLOOR-1", "target": "qa.example", "status": "done"}]})
            continue
        if decision.call_again:
            continue
        if decision.kind == "DONE":
            break
        raise AssertionError(f"{scenario_type} stalled on a capped job at {decision.wire_dump()}")
    else:
        raise AssertionError(f"{scenario_type} never finished with a capped {doomed} job")

    assert handouts == [1, 2, 3], "the capped job was handed out past its declared cap"
    assert decision.complete is False, "work that never produced a result cannot read as complete"
    assert stages.announced == list(PHASES[1:])
    for stage in ("record_coverage", "reindex_and_audit", "teardown"):
        assert stage in stages.calls, f"{stage} did not run after a job exhausted its retries"


@pytest.mark.parametrize("failure", ["collector-refused", "collector-crashed", "artifact-missing"])
def test_source_recon_collection_failure_blocks_phase_zero_without_a_held_claim(tmp_path, failure):
    from dastlib.scenarios.source_driven import scenario as source_scenario

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    step = next(row for row in source_scenario.steps() if row.handler_id == "collect-recon")

    def collect_recon():
        if failure == "collector-refused":
            return 9
        if failure == "collector-crashed":
            raise RuntimeError("passive collector fault")
        return 0

    with pytest.raises(engine_mod.StageFailed):
        scenario_steps_mod.run_scenario_handler(store, run_id, step, collect_recon, [])

    row = next(job for job in store.ledger(run_id).jobs if job.job_id == "step-source-driven-recon-collect")
    assert row.status == "failed"
    assert row.claim_token == ""


def test_interrupted_source_recon_collection_resumes_once_and_records_its_artifact(tmp_path):
    from dastlib.scenarios.source_driven import scenario as source_scenario

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    step = next(row for row in source_scenario.steps() if row.handler_id == "collect-recon")
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="step-source-driven-recon-collect",
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            phase="0",
            required=True,
            required_outputs=[step.completion],
            origin="scenario",
        ),
    )
    first = store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id="step-source-driven-recon-collect")
    calls = []

    def collect_recon():
        calls.append("retry")
        artifact = runs_dir / run_id / "artifacts" / "recon-collection.json"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(
            json.dumps(
                {
                    "hosts": ["qa.example"],
                    "sources": ["dns"],
                    "passive_only": True,
                }
            ),
            encoding="utf-8",
        )
        return 0

    performed = []
    scenario_steps_mod.run_scenario_handler(store, run_id, step, collect_recon, performed)

    row = next(job for job in store.ledger(run_id).jobs if job.job_id == "step-source-driven-recon-collect")
    assert first.attempt == 1
    assert row.status == "completed" and row.attempt == 2
    assert calls == ["retry"]
    assert performed == [{"stage": "source-driven:recon-collect", "ok": True, "detail": ""}]


def test_a_stage_that_does_not_apply_to_this_run_is_not_performed(tmp_path):
    """A run with no tracker owes no tracker stage, and a run with one does."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)

    without_tracker = _Stages(runs_dir, run_id)
    _drive(store, run_id, without_tracker)
    without = {job.job_id for job in store.ledger(run_id).jobs}

    other_runs, other_id = _runs(tmp_path / "with", run_id)
    _write_state(other_runs, other_id, audit_done=True)
    _write_plan(other_runs, other_id, {"floor": []})
    other_store = _store(other_runs)
    with_tracker = _Stages(other_runs, other_id, applicable=("tracker",))
    _drive(other_store, other_id, with_tracker)

    # Both directions of the one gate, on the two fixtures that were actually driven.
    assert "phase-4-tracker-sync" not in without
    assert "tracker_sync" not in without_tracker.calls
    assert "tracker_sync" in with_tracker.calls


def test_the_delayed_check_backlog_is_reconciled_during_dispatch(tmp_path):
    """Offering and accepting the delayed backlog is an operation the dispatch loop performs itself,
    not a stage, so no postcondition notices if it stops happening. Dropped, a check deferred by an
    earlier run is never offered to this one and the backlog grows with nothing saying so.

    Invocation is what this measures, not ordering: `_phase_work` mints before it reconciles, so a
    test asserting the reverse would only be passing on a phase that mints nothing.
    """
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": [{"id": "AUTH", "item": "a floor row", "status": "pending"}]})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)
    order = []
    stages.callables[engine_mod.RECONCILE_BACKLOG] = lambda: order.append("reconciled")
    original = store.add_job
    store.add_job = lambda *args, **kwargs: (order.append("handed out"), original(*args, **kwargs))[1]

    _advance(store, run_id, stages)

    assert "reconciled" in order, order


def test_a_second_call_repeats_no_stage_that_already_completed(tmp_path):
    """The crash case: `publish` commits a durable snapshot, so a resumed run must not perform the tail
    again. A completed stage is a row in the ledger, which is what makes that survive the process."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _drive(store, run_id, _Stages(runs_dir, run_id))

    second = _Stages(runs_dir, run_id)
    decision = _drive(store, run_id, second)

    assert second.calls == []
    assert decision.kind == "DONE"


def test_crossing_phase_two_refreshes_dependency_facts_before_phase_three(tmp_path):
    """A single dispatch may snapshot and immediately enter Phase 3; dependency applicability must read
    the snapshot just written, not the facts captured before Phase 2 existed."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="2", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)
    def _refresh_from_phase(target):
        target.needs_environment_preparation = store.strict_state(run_id).phase == "3"

    stages.callables[engine_mod.REFRESH_ARTIFACT_FACTS] = _refresh_from_phase

    decision = _advance(store, run_id, stages)

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "phase-3-environment-preparation"
    assert decision.phase == "3"


def test_missing_account_refs_are_agent_work_then_verified_before_restore(tmp_path):
    """Admission may discover credentials Python cannot invent.  The research/provisioning stays agent
    work, while Python verifies the durable credential-store result before Phase 1 restore may begin."""
    runs_dir, run_id = _runs(tmp_path, armed=False)
    work = runs_dir / run_id / "work"
    work.mkdir(parents=True)
    write_sealed_launch(
        runs_dir, run_id, target="qa-target", scenario_type="blackbox", connection="direct",
        prepared={"auth": {"missing_account_refs": ["secondary-admin"]}})
    (work / "target-spec.json").write_text(
        json.dumps({"name": "qa-target", "scenario_type": "blackbox"}), encoding="utf-8"
    )
    (work / "gate-answers.json").write_text(
        json.dumps(
            {
                "connection": {"gate": "connection", "answer": "direct", "answer_source": "operator"},
                "operator-confirmation": {
                    "gate": "operator-confirmation",
                    "answer": "approved",
                    "answer_source": "operator",
                },
            }
        ),
        encoding="utf-8",
    )
    _write_state(runs_dir, run_id, phase="1", target_name="qa-target", scenario_type="blackbox")
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    stages.facts.missing_account_refs = ("secondary-admin",)
    only_account_stage = (handlers_mod.HANDLERS_BY_ID["phase-1-account-preconditions"],)

    decision = engine_mod.advance(
        store,
        run_id,
        callables=stages.callables,
        facts=stages.facts,
        stages=only_account_stage,
    )

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "phase-1-provision-accounts"
    assert decision.work_order.inputs == ["work/launch.json"]
    assert "account_preconditions" not in stages.calls

    _complete_declared_outputs(store, run_id, decision, runs_dir)
    engine_mod.advance(
        store,
        run_id,
        callables=stages.callables,
        facts=stages.facts,
        stages=only_account_stage,
    )

    assert stages.calls[0] == "account_preconditions"
    rows = {row.job_id: row.status for row in store.ledger(run_id).jobs}
    assert rows["phase-1-provision-accounts"] == "completed"
    assert rows["phase-1-account-preconditions"] == "completed"


def test_a_target_that_owes_no_environment_preparation_does_not_hold_phase_three_open(tmp_path):
    """`phase-3-environment-preparation` is gated on a fact: a target that declares no dependency and
    no full environment rules owes nothing there. Minted anyway it is a required job nobody will
    complete, and the run waits in Phase 3 for an agent with nothing to prepare.
    The other side of this gate is `test_crossing_phase_two_refreshes_dependency_facts_before_phase_three`.
    """
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="3", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-snapshot", phase="2")
    stages = _Stages(runs_dir, run_id)
    assert stages.facts.needs_environment_preparation is False

    _advance(store, run_id, stages)

    assert "phase-3-environment-preparation" not in {row.job_id for row in store.ledger(run_id).jobs}
    assert store.strict_state(run_id).phase != "3", "the phase stayed open with nothing to do in it"


def test_a_stage_whose_postcondition_fails_stops_the_run_where_it_failed(tmp_path):
    """A stage that did not do what it owes is a blocker, not something to run past: the stages after it
    never run, and the ledger carries the failure with the reason."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id, failing={"reindex_and_audit"})

    with pytest.raises(engine_mod.StageFailed) as refusal:
        _drive(store, run_id, stages)

    assert refusal.value.handler_id == "phase-8-audit"
    assert "publish" not in stages.calls
    rows = {job.job_id: job.status for job in store.ledger(run_id).jobs}
    assert rows["phase-8-audit"] == "failed"
    assert "phase-8-publish" not in rows


def test_export_failure_does_not_mint_agent_work_for_mechanical_output(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id, failing={"export_findings"})
    stages.facts.needs_envelope = True
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    with pytest.raises(engine_mod.StageFailed):
        _advance(store, run_id, stages)

    assert not any(getattr(job, "repair_scope", "") for job in store.ledger(run_id).jobs)
    assert "reindex_and_audit" not in stages.calls


def test_a_stage_that_failed_earlier_is_retried_on_the_next_call(tmp_path):
    """What failed a stage is usually outside the run — an audit gate the operator then satisfied. A
    ledger row that stayed `failed` would make the run unresumable."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    with pytest.raises(engine_mod.StageFailed):
        _drive(store, run_id, _Stages(runs_dir, run_id, failing={"reindex_and_audit"}))

    recovered = _Stages(runs_dir, run_id)
    decision = _drive(store, run_id, recovered)

    # Only the failed stage and what follows it: a stage whose answer still holds is not run again.
    assert recovered.calls == [
        "reindex_and_audit",
        "teardown",
    ]
    assert recovered.announced == ["9"]
    assert decision.kind == "DONE"


@pytest.mark.parametrize("ends", ["fails its postcondition", "its process dies mid-stage"])
def test_a_stage_that_never_settles_stops_at_its_retry_bound_and_tells_a_person(tmp_path, ends):
    """An engine stage is retried on the next call, and that call must not come for ever. Whether each
    attempt failed or the dispatcher's process died holding the claim, the attempt that reaches the
    stage's bound leaves it terminal with an operator action recorded, and the stage is not performed
    again: the next call answers with the wait instead."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id, failing={"reindex_and_audit"} if ends == "fails its postcondition" else ())
    if ends == "its process dies mid-stage":
        def killed():
            stages.calls.append("reindex_and_audit")
            raise KeyboardInterrupt

        stages.callables["reindex_and_audit"] = killed
    bound = RetryPolicy().max_attempts
    for _ in range(bound):
        with pytest.raises((engine_mod.StageFailed, KeyboardInterrupt)):
            _drive(store, run_id, stages)

    held = _drive(store, run_id, stages)

    assert stages.calls.count("reindex_and_audit") == bound, "the stage was performed past its bound"
    assert held.kind == "WAIT_WORK"
    assert held.stage == "phase-8-audit" and "spent its retry bound" in held.reasons[0]
    told = operator_actions_mod.records(str(runs_dir), run_id)
    assert [row["job_id"] for row in told] == ["phase-8-audit"]


def test_a_stage_held_at_its_retry_bound_runs_again_once_an_operator_releases_it(tmp_path):
    """The run waits on a stage held at its bound, so the hold must have a release: the
    `workflow-retry-stage` command its wait names returns it to the queue, and the next call performs it."""
    from types import SimpleNamespace

    from dastlib.cli.workflow_job_commands import run_workflow_retry_stage

    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    failing = _Stages(runs_dir, run_id, failing={"reindex_and_audit"})
    for _ in range(RetryPolicy().max_attempts):
        with pytest.raises(engine_mod.StageFailed):
            _drive(store, run_id, failing)
    held = _drive(store, run_id, failing)
    assert "workflow-retry-stage" in held.reasons[0]
    services = SimpleNamespace(
        workflow_store=lambda _runtime, writes=False: store,
        refusal_types=(engine_mod.workflow_store_mod.JobConflict,),
        workflow_refusal=lambda name, run, error: pytest.fail(f"{name} refused: {error}"),
    )

    released = run_workflow_retry_stage(
        argparse.Namespace(run_id=run_id, stage="phase-8-audit", acknowledge_possible_prior_effect=False, json=True),
        None,
        services=services,
    )
    recovered = _Stages(runs_dir, run_id)
    decision = _drive(store, run_id, recovered)

    assert released == 0
    assert recovered.calls[0] == "reindex_and_audit", "the released stage was not performed again"
    assert decision.kind == "DONE"


def test_the_decision_trace_repair_of_a_wave_stops_at_its_bound(tmp_path):
    """Each failed guard mints another repair, and each repair is a whole session. The repairs one wave
    has spent count against the same bound as a job's attempts: below it the next repair is minted, at it
    the wave waits for a person and mints none."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    store = _store(runs_dir)
    missing = [DecisionTraceNeed(key="trace-1", target="qa.example", item="admin bypass")]
    issue = {
        "classification": "contract_defect",
        "impact": "audit",
        "error": "the decision trace cannot be written",
        "action": "write the decision trace by hand",
        "authority_boundary": "the repair may not invent evidence",
    }
    bound = RetryPolicy().max_attempts
    for spent in range(bound):
        repair = engine_mod._wave_repair(store, run_id, 1, missing)
        assert repair.kind == "RUN_AGENT", f"repair {spent + 1} was not minted below the bound"
        failed = store.fail(run_id, repair.job_id, repair.claim_token, {"repair_terminal_issue": issue})
        # The next repair is owed once this one's backoff has passed.
        store.now = lambda due=failed.not_before or store.now(): due

    blocked = engine_mod._wave_repair(store, run_id, 1, missing)

    assert (blocked.kind, blocked.wait_reason) == ("WAIT_WORK", WaitReason.REPAIR_BLOCKED)
    repairs = [job for job in store.ledger(run_id).jobs if job.job_id.startswith("repair-phase-6-wave-1-")]
    assert len(repairs) == bound, "a repair was minted past the wave's bound"


def test_an_empty_worklist_is_a_blocker_rather_than_a_run_that_finished_early(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)
    stages.facts.floor_rows = 0

    with pytest.raises(engine_mod.StageFailed) as refusal:
        _drive(store, run_id, stages)

    assert refusal.value.handler_id == "phase-4-plan-build"
    assert "record_coverage" not in stages.calls


def test_coverage_holds_for_a_scenario_that_counts_no_surface_and_fails_for_one_that_does(tmp_path):
    """`record-coverage` exits 0 either way, so the exit status cannot tell the two apart: a scenario
    that counts surface and recorded none has not met the stage's postcondition."""
    del tmp_path
    coverage = handlers_mod.HANDLERS_BY_ID["phase-8-coverage"]
    empty = RunState.model_validate({"run_id": "r"})

    assert coverage.check(empty, exit_status=0, context=StageFacts(scenario_counts_surface=False)).ok is True
    assert coverage.check(empty, exit_status=0, context=StageFacts(scenario_counts_surface=True)).ok is False
    # And with nothing recorded at all. The default is the answer for a run whose coverage stage has
    # not spoken, and the safe answer there is "this scenario does count surface" — declaring it the
    # other way passes a run that measured nothing, which no case above would notice.
    assert coverage.check(empty, exit_status=0, context=StageFacts()).ok is False


def test_publish_that_skipped_the_runs_own_page_does_not_let_the_run_close(tmp_path):
    """`publish` exits 0 after skipping the run's page, so the exit status cannot tell the two apart.

    It skips that page for a production standing it cannot read or a tree it cannot write, and still
    rebuilds the hub and the board. Read as done, the stage completes and the run closes with no
    `_runs/<run>/index.html` — the page every later reader opens the run by, and the one artifact
    `phase-8.md` says this stage rebuilds. Nothing downstream complains, because the readers tolerate
    its absence.
    """
    del tmp_path
    publish = handlers_mod.HANDLERS_BY_ID["phase-8-publish"]
    empty = RunState.model_validate({"run_id": "r"})

    landed = publish.check(empty, exit_status=0, context=StageFacts(run_report_published=True))
    skipped = publish.check(empty, exit_status=0, context=StageFacts(run_report_published=False))

    assert landed.ok is True
    assert skipped.ok is False, "a run with no report page of its own was settled as published"
    assert "report page" in skipped.detail, \
        f"the shortfall does not name what is missing: {skipped.detail!r}"


def test_a_teardown_nobody_settled_is_not_reported_as_a_closer_that_failed(tmp_path):
    """`phase_nine_closed` is three-valued, and only the engine distinguishes the two falsey answers:
    `False` is "Phase 9's closer ran and did not finish", `None` is "no stage settled this at all".

    Told apart wrongly, an operator of a run that never reached Phase 9 is sent to it and warned that
    whatever the run created may still be standing. Asserted against a bare structure, because the
    default is the only thing that answers for a run whose stage never ran, and every other case in
    the suite passes the value explicitly.
    """
    del tmp_path
    teardown = handlers_mod.HANDLERS_BY_ID["phase-9-teardown"]
    empty = RunState.model_validate({"run_id": "r"})

    detail = teardown.check(empty, exit_status=4, context=StageFacts()).detail

    assert detail.startswith("teardown left the connection up"), detail


def test_a_pending_plan_row_becomes_one_job_the_dispatcher_hands_out(tmp_path):
    """The plan is the worklist and the ledger is where work is claimed, so a pending row is minted once
    as a job addressed by that row. Minting twice would spawn two runners for one row."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "pending"},
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    decision = _drive(store, run_id, stages)

    assert decision.kind == "RUN_AGENT"
    assert decision.phase == "6"
    assert decision.job_id == "row-floor-AUTH"
    assert decision.work_order.inputs == ["AUTH"]
    assert decision.work_order.scope == ["qa.example"]
    # The tail did not run: phase 6 still holds work, so the walk never reached phase 8.
    assert "record_coverage" not in stages.calls

    again = _drive(store, run_id, _Stages(runs_dir, run_id))
    assert again.kind == "WAIT_WORK"
    assert again.job_ids == ("row-floor-AUTH",)
    assert len([job for job in store.ledger(run_id).jobs if job.job_id.startswith("row-")]) == 1


def test_source_change_research_receives_the_artifact_the_mechanical_stage_prepared(tmp_path):
    """The agent classifies a changeset; it does not rebuild one through a hidden command sequence."""
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text(
        json.dumps({"name": "t", "sources": [{"repo": "r", "path": "."}]}), encoding="utf-8"
    )
    _write_state(runs_dir, run_id, phase="4", audit_done=False, change_analysis_done=False)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)
    stages.facts.scenario_stage_ids = ("phase-4-changeset",)

    decision = _advance(store, run_id, stages, mode="unattended", load_spec=lambda _name: _ProdCapableSpec())

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "step-source-driven-change-analysis"
    assert decision.work_order.inputs == ["artifacts/change-intelligence.json"]
    assert stages.calls == ["changeset"]
    assert "plan_build" not in stages.calls


def test_rows_in_one_explicit_work_unit_share_one_agent_job_and_keep_each_verdict_input(tmp_path):
    """A scenario groups context explicitly; core neither recognises its name nor its row id grammar."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {
                    "id": "NET-a-example-network-services",
                    "skill": "network-services",
                    "target": "a.example",
                    "work_unit": "a.example",
                    "status": "pending",
                },
                {
                    "id": "NET-a-example-default-credentials",
                    "skill": "default-credentials",
                    "target": "a.example",
                    "work_unit": "a.example",
                    "status": "pending",
                },
            ]
        },
    )
    store = _store(runs_dir)

    decision = _drive(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "RUN_AGENT"
    assert decision.work_order.scope == ["a.example"]
    assert decision.work_order.inputs == [
        "NET-a-example-network-services",
        "NET-a-example-default-credentials",
    ]
    jobs = [job for job in store.ledger(run_id).jobs if getattr(job, "work_unit", "")]
    assert len(jobs) == 1


def test_research_remains_exclusive_even_when_the_model_session_capacity_is_larger(tmp_path):
    """Model capacity cannot prove two exploratory jobs independent of the shared stand."""
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, audit_done=True)
    rows = [
        {"id": f"ROW-{index}", "skill": "checks:auth", "target": "qa.example", "status": "pending"}
        for index in range(capacity + 2)
    ]
    _write_plan(runs_dir, run_id, {"floor": rows})
    store = _store(runs_dir)

    handed_out = []
    for _ in range(capacity + 1):
        decision = _drive(store, run_id, _Stages(runs_dir, run_id))
        if decision.kind == "RUN_AGENT":
            handed_out.append(decision.job_id)

    assert len(handed_out) == 1
    held = _drive(store, run_id, _Stages(runs_dir, run_id))
    assert held.kind == "WAIT_WORK"
    assert any(row.status == "pending" for row in store.ledger(run_id).jobs)


def test_an_objective_is_not_declared_by_a_run_that_never_works_its_phase(tmp_path):
    """A run wound down before its research phase reaches `_phase_work` only at the closing phase.

    Declaring the objective there would leave a required row that closing mode cannot hand out - it
    narrows the hand-out to the announced phase - so the run would report incomplete carrying an
    obligation nothing can settle. The objective is this phase's payload: a run that does not work the
    phase does not owe it, and the terminal outcome stays honest.
    """
    runs_dir, run_id = _runs(tmp_path)
    launch = json.loads((runs_dir / run_id / "work" / "launch.json").read_text(encoding="utf-8"))
    launch.update(
        {
            "hosts": ["https://prod.example.test"],
            "operator_objectives": [
                launch_document.intent_row("operator-objective", "Reach the findings export"),
            ],
        }
    )
    (runs_dir / run_id / "work" / "launch.json").write_text(json.dumps(launch), encoding="utf-8")
    (runs_dir / run_id / "snapshot" / "resolved-target.json").write_text(
        json.dumps(
            {
                "target_name": "qa-target",
                "target_host": "https://prod.example.test",
                "env_rules": "controlled-write",
            }
        ),
        encoding="utf-8",
    )
    _write_state(runs_dir, run_id, phase="3", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    decision = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)

    # Closing announces the last phase, so the run never works the research phase - and the objective
    # therefore never becomes a row. Removing the gate mints one here, and closing mode narrows the
    # hand-out to the announced phase, so it would sit pending and required with nothing able to settle it.
    assert decision.phase == PHASES[-1]
    assert [job for job in store.ledger(run_id).jobs if job.origin == "operator"] == []


def test_an_operator_objective_becomes_handed_out_research_scoped_to_the_sealed_target(tmp_path):
    """An objective the operator gave at admission is work the run owes, and the research phase owes it.

    The run opens at Phase 2, so reaching the objective means the dispatcher actually crossed into the
    research phase — a fixture opening at Phase 6 cannot tell "declared when that phase opens" from
    "declared at any phase". The objective row is the producer's own (`_intent_row`), so the id the
    dispatcher hands out is the id admission writes rather than one this test chose.

    The launch record's host and the sealed target deliberately DISAGREE here, which is what makes the
    work order's scope evidence: the launch record is the pre-snapshot approximation, and the row is
    scoped to the armed surface, which is also the set the store's boundary check compares it against.
    """
    runs_dir, run_id = _runs(tmp_path)
    run_dir = runs_dir / run_id
    objective = launch_document.intent_row("operator-objective", "Reach the findings export")
    launch = json.loads((run_dir / "work" / "launch.json").read_text(encoding="utf-8"))
    launch.update(
        {
            "hosts": ["https://prod.example.test,https://second.example.test"],
            "operator_objectives": [objective],
        }
    )
    (run_dir / "work" / "launch.json").write_text(json.dumps(launch), encoding="utf-8")
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps(
            {
                "target_name": "qa-target",
                "target_host": "https://prod.example.test",
                "env_rules": "controlled-write",
            }
        ),
        encoding="utf-8",
    )
    _write_state(runs_dir, run_id, phase="2", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    # The run owes each earlier phase's work before the research phase opens, and that phase owes its own
    # core work too, so the objective is one of several rows handed out; settle each to reach the next.
    # Every pass settles one job, so the loop ends either on the objective or when nothing is open.
    handed_out = {}
    while objective["id"] not in handed_out:
        decision = _advance(store, run_id, stages)
        if decision.kind != "RUN_AGENT":
            break
        handed_out[decision.job_id] = decision.work_order
        _complete_declared_outputs(store, run_id, decision, runs_dir)

    assert objective["id"] in handed_out
    order = handed_out[objective["id"]]
    assert order.objective == "Reach the findings export"
    assert order.required_outputs == ["operator-objective-result"]
    assert order.scope == ["https://prod.example.test"]
    assert order.env_rules == "controlled-write"
    assert order.required is True


def test_phase_six_waits_for_the_in_flight_decision_repair(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": f"ROW-{index}", "target": "qa.example", "status": "pending"} for index in range(capacity + 1)
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)
    for index in range(capacity):
        decision = _advance(store, run_id, stages)
        if index == 0:
            (runs_dir / run_id / "check_results.json").write_text(
                json.dumps(
                    [
                        {
                            "check_id": "ROW-0",
                            "target": "qa.example",
                            "item": "missing trace",
                            "status": "vuln",
                        }
                    ]
                ),
                encoding="utf-8",
            )
        _complete_declared_outputs(store, run_id, decision, runs_dir)

    repair = _advance(store, run_id, stages)
    waiting = _advance(store, run_id, stages)

    assert repair.kind == "RUN_AGENT"
    assert waiting.kind == "WAIT_WORK"
    assert waiting.job_ids == (repair.job_id,)
    assert "in flight" in waiting.reasons[0]


def test_phase_six_repairs_a_missing_decision_trace_before_the_between_wave_sync(tmp_path):
    """A confirmed finding without its authored trace is caught while the producing wave is current.
    A claimed repair result is not enough: the next pass re-reads the real decisions artifact.
    """
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": f"ROW-{index}", "target": "qa.example", "status": "pending"} for index in range(capacity + 1)
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    for index in range(capacity):
        decision = _advance(store, run_id, stages)
        if index == 0:
            (runs_dir / run_id / "check_results.json").write_text(
                json.dumps(
                    [
                        {
                            "check_id": "ROW-0",
                            "target": "qa.example",
                            "item": "admin bypass",
                            "status": "vuln",
                        }
                    ]
                ),
                encoding="utf-8",
            )
            store.complete(
                run_id,
                decision.job_id,
                decision.claim_token,
                {"outcome": "settled", "outputs": ["verdicts:inputs"]},
            )
        else:
            _complete_declared_outputs(store, run_id, decision, runs_dir)

    repair = _advance(store, run_id, stages)

    assert repair.kind == DecisionKind.RUN_AGENT
    assert repair.job_id.startswith("repair-phase-6-wave-1-decisions-")
    assert "admin bypass" in repair.work_order.objective
    assert repair.agent_contract == AgentContractName.REPAIR
    assert repair.work_order.repair_scope == REPAIR_SCOPE
    assert repair.work_order.repair_destinations == ["decisions.json"]
    assert [row.model_dump(by_alias=True, exclude_unset=True) for row in repair.work_order.repair_decision_keys] == [
        {
            "key": result_identity({"target": "qa.example", "item": "admin bypass", "check_id": "ROW-0"}),
            "target": "qa.example",
            "item": "admin bypass",
        }
    ]
    assert engine_mod.WAVE_BARRIER not in stages.calls

    stage = pathlib.Path(repair_staging_mod.staging_dir(str(runs_dir), run_id, repair.job_id, repair.attempt))
    stage.parent.mkdir(mode=0o700)
    stage.mkdir(mode=0o700)
    (stage / "decisions.json").write_text(
        json.dumps(
            {
                repair.work_order.repair_decision_keys[0].key: {
                    "verdict": "vuln",
                    "conclusion": "The unauthorised request reached the protected operation.",
                    "flow": [{"why": "The response and state change prove the bypass."}],
                },
            }
        ),
        encoding="utf-8",
    )
    store.complete(
        run_id,
        repair.job_id,
        repair.claim_token,
        {
            "outcome": "settled",
            "repair_publications": [
                {
                    "staged_path": "decisions.json",
                    "destination": "decisions.json",
                    "before_sha256": "absent",
                    "reason": "supply the missing evidence-backed decision trace",
                }
            ],
        },
    )
    repair_mod.commit_completed(
        store,
        run_id,
        repair.job_id,
        repair.attempt,
        redactor=ProjectRedactor((), ()),
    )

    continued = _advance(store, run_id, stages)

    assert continued.job_id == f"row-floor-ROW-{capacity}"
    assert stages.calls.count(engine_mod.WAVE_BARRIER) == 1


def test_phase_six_settles_and_syncs_one_durable_wave_before_claiming_the_next(tmp_path):
    """The cap alone is not the historical Phase-6 contract: a wave settles as a group and the next
    group starts only after the mechanical durable checkpoint. Wave membership survives dispatcher calls.
    """
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": f"ROW-{index}", "target": "qa.example", "status": "pending"} for index in range(capacity + 1)
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    first_wave = []
    for _ in range(capacity):
        decision = _advance(store, run_id, stages)
        first_wave.append(decision.job_id)
        assert decision.kind == "RUN_AGENT"
        assert "wave" not in decision.wire_dump()["work_order"]
        _complete_declared_outputs(store, run_id, decision, runs_dir)

    next_wave = _advance(store, run_id, stages)

    assert first_wave == [f"row-floor-ROW-{index}" for index in range(capacity)]
    assert next_wave.job_id == f"row-floor-ROW-{capacity}"
    rows = {job.job_id: job for job in store.ledger(run_id).jobs}
    assert {rows[job_id].wave for job_id in first_wave} == {1}
    assert rows[next_wave.job_id].wave == 2
    assert stages.calls.count(engine_mod.WAVE_BARRIER) == 1
    assert [row["stage"] for row in next_wave.performed] == ["phase-6-wave-1-barrier"]


def test_phase_six_sync_refusal_is_durable_and_the_run_keeps_working(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": f"ROW-{index}", "target": "qa.example", "status": "pending"} for index in range(capacity + 1)
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)
    for _ in range(capacity):
        decision = _advance(store, run_id, stages)
        _complete_declared_outputs(store, run_id, decision, runs_dir)

    def broken_barrier():
        raise SystemExit(6)

    stages.callables[engine_mod.WAVE_BARRIER] = broken_barrier
    next_wave = _advance(store, run_id, stages)

    # The run keeps working: losing the off-box copy of evidence that is still on disk may not cost the
    # run the verification and reporting it has not done yet.
    assert next_wave.kind == "RUN_AGENT"
    assert next_wave.job_id == f"row-floor-ROW-{capacity}"

    # And it is recorded as a failed required job, which is what keeps the run from reading as clean.
    barrier = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-6-wave-1-barrier")
    assert barrier.status == "failed"
    assert barrier.claim_token == ""
    assert [(row["stage"], row["ok"]) for row in next_wave.performed] == [("phase-6-wave-1-barrier", False)]

    # Asserted here rather than left to the barrier's `required=True` flag: now that the failure no longer
    # raises, that flag is the only thing between a run that lost every off-box copy and a run that reads
    # as complete, and dropping it would leave both assertions above green.
    completion = store.status(run_id).completion
    assert completion.required_jobs_failed == 1
    assert completion.complete is False


def test_interrupted_wave_sync_requires_explicit_ack_before_it_can_repeat(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    capacity = _set_capacity(runs_dir, run_id)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": f"ROW-{index}", "target": "qa.example", "status": "pending"} for index in range(capacity + 1)
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    for _ in range(capacity):
        decision = _advance(store, run_id, stages)
        _complete_declared_outputs(store, run_id, decision, runs_dir)
    barrier_id = "phase-6-wave-1-barrier"
    store.add_job(
        run_id,
        WorkflowJob(
            job_id=barrier_id,
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            phase="6",
            retry={"on_restart": "fail"},
        ),
    )
    store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id=barrier_id)

    held = _advance(store, run_id, stages)

    assert held.kind == "WAIT_WORK"
    assert held.stage == barrier_id
    assert "workflow-retry-stage" in held.reasons[0]
    assert engine_mod.WAVE_BARRIER not in stages.calls
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == barrier_id)
    assert row.status == "failed" and row.restart_blocked is True

    store.requeue(run_id, barrier_id)
    continued = _advance(store, run_id, stages)

    assert continued.job_id == f"row-floor-ROW-{capacity}"
    assert stages.calls.count(engine_mod.WAVE_BARRIER) == 1


def _one_floor_row_at_phase_six(tmp_path):
    """A run in Phase 6 that owes one floor row, `AUTH`, as `row-floor-AUTH`."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir, run_id,
        {"floor": [{"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "pending"}]},
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    return runs_dir, run_id, store, _Stages(runs_dir, run_id)


def _hand_out_and_fail(store, run_id, stages, *, times):
    """Hand `row-floor-AUTH` out and fail it as a lost session, up to `times`; the attempts it reached."""
    handed_out = []
    for _ in range(times):
        decision = _advance(store, run_id, stages)
        if decision.kind != "RUN_AGENT" or decision.job_id != "row-floor-AUTH":
            break
        handed_out.append(decision.attempt)
        store.fail(run_id, decision.job_id, decision.claim_token,
                   {"outcome": "failed","detail": "one-shot result channel was lost"})
    return handed_out


def test_a_failed_agent_session_retries_the_same_required_job_with_attempt_history(tmp_path):
    """A negative test result completes as a verdict; `failed` means the worker produced no result."""
    runs_dir, run_id, store, stages = _one_floor_row_at_phase_six(tmp_path)

    first = _advance(store, run_id, stages)
    store.fail(
        run_id,
        first.job_id,
        first.claim_token,
        {"outcome": "failed","detail": "agent process exited before recording a verdict"},
    )
    retried = _advance(store, run_id, stages)

    assert retried.kind == "RUN_AGENT"
    assert retried.job_id == first.job_id
    assert retried.attempt == first.attempt + 1
    transitions = [event.operation for event in store.ledger(run_id).events if event.job_id == first.job_id]
    assert transitions[-3:] == ["failed", "requeued", "claimed"]


def test_the_dispatcher_stops_paying_for_a_job_whose_result_is_refused_every_time(tmp_path):
    """Each attempt is a whole agent session, so a job at its retry cap is no longer handed out.

    The dispatcher stops offering a job at its retry cap and proceeds to other work.
    """
    _runs_dir, run_id, store, stages = _one_floor_row_at_phase_six(tmp_path)

    handed_out, other_work = [], []
    for _ in range(5):
        decision = _advance(store, run_id, stages)
        if decision.kind != "RUN_AGENT":
            break
        (handed_out if decision.job_id == "row-floor-AUTH" else other_work).append(decision.job_id)
        store.fail(
            run_id,
            decision.job_id,
            decision.claim_token,
            {"outcome": "failed","detail": "agent result refused: unsatisfiable"},
            cause=FailureCause(futile=True),
        )

    refused = next(job for job in store.ledger(run_id).jobs if job.job_id == "row-floor-AUTH")
    assert len(handed_out) == 3, "the job was handed out past its declared cap"
    assert (refused.status, refused.attempt, refused.retry.on_restart) == ("failed", 3, "fail")
    assert other_work, "the run stopped instead of continuing with the work it still owed"


def test_a_job_whose_sessions_keep_dying_is_still_handed_out_past_the_bound(tmp_path):
    """The bound is on futile attempts, and a session that never answered is not one of them.

    Counting claims instead would drop required work after three runner restarts or lost result
    channels, and tell a person repetition was futile for work that was never actually tried. This is
    the case the bound must not catch, so it is asserted separately from the case it must.
    """
    _runs_dir, run_id, store, stages = _one_floor_row_at_phase_six(tmp_path)

    # Not futile: the session died before it answered, which a repeat may well settle.
    handed_out = _hand_out_and_fail(store, run_id, stages, times=4)

    job = next(job for job in store.ledger(run_id).jobs if job.job_id == "row-floor-AUTH")
    assert handed_out == [1, 2, 3, 4], "a transient failure spent the bound meant for futile attempts"
    assert (job.futile_attempts, job.retry.on_restart) == (0, "requeue")


def test_a_job_no_attempt_completes_stops_at_the_failure_bound_and_a_person_is_told(tmp_path):
    """The wider bound ends a job like the futile one does — handed to a person, the run moving on.
    Made terminal without a word, the job reads as work the run simply did not owe."""
    runs_dir, run_id, store, stages = _one_floor_row_at_phase_six(tmp_path)
    bound = RetryPolicy().max_attempts

    handed_out = _hand_out_and_fail(store, run_id, stages, times=bound + 2)

    job = next(job for job in store.ledger(run_id).jobs if job.job_id == "row-floor-AUTH")
    assert handed_out == list(range(1, bound + 1))
    assert (job.status, job.retry.on_restart, job.futile_attempts) == ("failed", "fail", 0)
    issues = operator_actions_mod.records(str(runs_dir), run_id)
    assert [(row["job_id"], row["classification"]) for row in issues] == [("row-floor-AUTH", "infrastructure")]


def test_an_attempt_that_asks_the_host_for_a_package_does_not_spend_the_bound(tmp_path):
    """The host installs it before the next attempt, so that attempt meets a different machine.

    Counting it would abandon a job after three missing tools — breaking the documented install loop,
    where an attempt is expected to end failed, name what it needs, and succeed once the host has acted.
    """
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="needs-tools",
            purpose="check",
            objective="Check the login surface",
            phase="6",
            agent_contract="check",
            agent_execution_version=1,
        ),
    )

    for package in ("sqlmap", "nuclei", "ffuf"):
        claim = store.claim(run_id, "runner", job_id="needs-tools")
        store.fail(
            run_id,
            "needs-tools",
            claim.claim_token,
            {"outcome": "failed", "detail": f"{package} is not installed", "host_packages": [package]},
            cause=FailureCause(futile=False),
        )
        store.requeue(run_id, "needs-tools")

    job = next(job for job in store.ledger(run_id).jobs if job.job_id == "needs-tools")
    assert (job.attempt, job.futile_attempts) == (3, 0)
    assert job.retry.on_restart == "requeue", "the install loop was cut short by the retry bound"
    assert store.refusals(run_id, "needs-tools") == (), "a tool request was handed back as a defect"


def test_a_settled_plan_row_is_not_minted_as_work(tmp_path):
    """`plan-build` settles a row this run does not owe — one past its budget — and a
    settled row owes no verdict, so minting it would spawn a runner for work the plan already closed."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "explore": [
                {"id": "XPL-1", "skill": "checks:auth", "target": "later.example", "status": "deferred-rotation"},
                {"id": "XPL-2", "skill": "checks:auth", "target": "qa.example", "status": "done"},
            ]
        },
    )
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    decision = _drive(store, run_id, stages)

    assert decision.kind == "DONE"
    assert [job.job_id for job in store.ledger(run_id).jobs if job.job_id.startswith("row-")] == []


def test_a_queue_job_of_a_later_phase_waits_for_the_phase_it_belongs_to(tmp_path):
    """Queue jobs carry the phase that owns them, so a report job does not hold phase 6 open and is not
    handed out while phase 6 still has rows to run."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "pending"},
            ]
        },
    )
    store = _store(runs_dir)
    store.update_queues(run_id, {"report": QueueDelta.requested(add=["CORS-1"])})

    decision = _drive(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "row-floor-AUTH"
    assert decision.phase == "6"


def test_a_job_the_agent_added_is_handed_out_like_any_other(tmp_path):
    """R26: the workflow is closed by lifecycle and open by content. A job an agent declared for a lead
    the engine has no branch for is work of its phase, and the phase does not close while it is open."""
    runs_dir, run_id = _runs(tmp_path)
    skill = tmp_path / ".claude/commands/checks/authn.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    skill.write_text("---\narguments: [url]\n---\nInspect the assigned authentication boundary.\n")
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "snapshot" / "assets-scoped.json").write_text(
        json.dumps({"version": 1, "all": ["https://prod.example.test"]}), encoding="utf-8"
    )
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="lead-found-mid-wave",
            purpose="check",
            objective="Chase a technique the engine has no handler for",
            phase="6",
            origin="agent",
            skill="authn",
            scope=["https://prod.example.test"],
            inputs=["lead-authn"],
            required_outputs=["verdicts:inputs"],
            agent_contract="check",
            agent_execution_version=1,
            required=True,
        ),
    )

    decision = _drive(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == "lead-found-mid-wave"
    assert decision.work_order.origin == "agent"


def test_a_command_that_refuses_with_sys_exit_fails_its_stage_rather_than_ending_the_run(tmp_path):
    """Some mechanical gates refuse that way. Let it
    through and the stage's row stays claimed, no decision is printed, and the caller sees a bare exit."""
    import sys as sys_mod

    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    def gate_refusal():
        stages.calls.append("selftest")
        sys_mod.exit(4)

    stages.callables["selftest"] = gate_refusal

    with pytest.raises(engine_mod.StageFailed) as refusal:
        _drive(store, run_id, stages)

    assert refusal.value.handler_id == "phase-2-selftest"
    assert "exited 4" in refusal.value.detail
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-2-selftest")
    assert row.status == "failed"
    assert not row.claim_token


def test_a_command_that_raises_fails_its_stage_and_releases_the_claim(tmp_path):
    """A fault the command did not turn into an exit code must not end the run with a traceback and a
    held claim: the stage records the failure with the reason, which is what an operator reads."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    def broken():
        stages.calls.append("selftest")
        raise RuntimeError("the report tree is not writable")

    stages.callables["selftest"] = broken

    with pytest.raises(engine_mod.StageFailed) as refusal:
        _drive(store, run_id, stages)

    assert "RuntimeError: the report tree is not writable" in refusal.value.detail
    row = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-2-selftest")
    assert row.status == "failed"
    assert not row.claim_token


def test_publish_is_registered_for_the_finalizer_but_not_the_ordinary_dispatcher():
    publish = handlers_mod.HANDLERS_BY_ID["phase-8-publish"]

    assert publish in handlers_mod.TERMINAL_HANDLERS
    assert publish not in handlers_mod.STAGES
    assert publish.restart == "fail"


def test_a_settled_job_stops_holding_its_phase_and_the_run_moves_on(tmp_path):
    """The other half of a bounded wave: the phase closes when its work is settled. Read `running` as
    anything-but-pending and the run answers WAIT_WORK for ever while every assertion about the cap holds."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "pending"},
            ]
        },
    )
    store = _store(runs_dir)
    handed = _drive(store, run_id, _Stages(runs_dir, run_id))
    _complete_declared_outputs(store, run_id, handed, runs_dir)
    # The plan row is settled by whoever ran it; the dispatcher re-mints nothing for a row it declared.
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "done"},
            ]
        },
    )

    decision = _drive(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "DONE"


def test_a_run_the_orchestrator_contract_drove_is_refused_rather_than_adopted(tmp_path):
    """A run that announced a later phase with no stage row of ours was driven by hand. Adopting it
    re-performs the tail it already completed and claims the rows its own runners hold."""
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "work" / "jobs.json").unlink()
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "AUTH", "skill": "checks:auth", "target": "qa.example", "status": "pending"},
            ]
        },
    )
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    with pytest.raises(engine_mod.RunNotDriven, match="driven by the orchestrator contract"):
        _drive(store, run_id, stages)

    assert stages.calls == []
    assert [job.job_id for job in store.ledger(run_id).jobs] == []


def test_a_torn_run_state_refuses_before_any_stage_runs(tmp_path):
    """`restore` and `publish` cannot be undone by a later refusal, so an unreadable state file has to
    stop the walk at its first read rather than at the status projection after it."""
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "run-state.json").write_text('{"phase": "2"', encoding="utf-8")
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    with pytest.raises(Exception) as refusal:
        _drive(store, run_id, stages)

    assert "run state" in str(refusal.value) or "complete JSON" in str(refusal.value)
    assert stages.calls == []


def _phase_eight_run_owing_an_envelope(tmp_path):
    """A run at the export stage: its report work settled, an integrator waiting on its envelope."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True, coverage={"unit": "check", "analysed": 2})
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "integration-context.json").write_text("{}", encoding="utf-8")
    (runs_dir / run_id / "check_results.json").write_text("[]", encoding="utf-8")
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id, failing=("export_findings",))
    stages.facts.needs_envelope = True
    return runs_dir, store, run_id, stages


def test_an_envelope_short_some_findings_still_lets_the_run_reach_its_teardown(tmp_path):
    """Packaging that fell short of part of the work must not cost the run everything after it.

    A valid partial envelope must still be delivered, and cleanup and teardown must continue.
    """
    runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = True

    _drive(store, run_id, stages)

    exported = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-8-export")
    assert exported.status == "completed"
    result = json.loads((runs_dir / run_id / exported.result_ref).read_text(encoding="utf-8"))
    assert "reduced" in result["detail"]
    assert "reindex_and_audit" in stages.calls
    assert stages.facts.teardown_complete is True


def _drive_to_the_end_of_repairs(store, run_id, stages, settle):
    """Drive the run, settling each repair handed out with `settle`; the destinations each one was given."""
    given = []
    decision = _drive(store, run_id, stages)
    while decision.agent_contract == AgentContractName.REPAIR and len(given) < 20:
        given.append((decision.job_id, tuple(decision.work_order.repair_destinations)))
        settle(decision)
        decision = _drive(store, run_id, stages)
    return given


def _left_out(monkeypatch, *destinations):
    left_out = list(destinations)
    monkeypatch.setattr(
        aist_export_mod,
        "repairable_primary_finding_destinations",
        lambda _runs_dir, _run_id, _reports_dir: tuple(left_out),
    )
    return left_out


def test_a_run_whose_repair_cannot_start_delivers_the_envelope_it_has(monkeypatch, tmp_path):
    """A host that starts no repair session costs the run the findings left out, not its delivery."""
    _runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = True
    _left_out(monkeypatch, "finding-reports/acme/dast-one.json")

    given = _drive_to_the_end_of_repairs(store, run_id, stages, lambda decision: store.fail(
        run_id, decision.job_id, decision.claim_token, {"outcome": "failed", "detail": "not launched"},
        cause=FailureCause(futile=True, execution=ExecutionFailure(started=False))))

    assert given == [("repair-phase-8-export-1", ("finding-reports/acme/dast-one.json",))] * 3
    exported = next(job for job in store.ledger(run_id).jobs if job.job_id == "phase-8-export")
    assert exported.status == JobStatus.COMPLETED
    assert stages.facts.teardown_complete is True


def test_each_report_is_given_to_one_repair(monkeypatch, tmp_path):
    """A repair that settled without curing the export is not repeated; a report left out since gets its own."""
    _runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = True
    left_out = _left_out(monkeypatch, "finding-reports/acme/dast-one.json")

    def settle(decision):
        store.complete(run_id, decision.job_id, decision.claim_token, {
            "outcome": "settled", "repair_publications": [
                {"staged_path": "candidate.json", "destination": destination, "before_sha256": "absent",
                 "reason": "regenerate"} for destination in decision.work_order.repair_destinations]})
        store._record_repair_commit(run_id, decision.job_id, RepairCommit(
            version=1, committed_at="2026-12-29T10:56:14Z", publications=()))
        if len(left_out) == 1:
            left_out.append("finding-reports/acme/dast-two.json")

    given = _drive_to_the_end_of_repairs(store, run_id, stages, settle)

    assert [destinations for _job_id, destinations in given] == [
        ("finding-reports/acme/dast-one.json",), ("finding-reports/acme/dast-two.json",)]
    assert stages.facts.teardown_complete is True


def test_a_report_nobody_can_cure_does_not_cost_another_its_repair(monkeypatch, tmp_path):
    _runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = True
    _left_out(monkeypatch, "finding-reports/acme/dast-one.json", "finding-reports/acme/dast-two.json")

    given = _drive_to_the_end_of_repairs(store, run_id, stages, lambda decision: store.fail(
        run_id, decision.job_id, decision.claim_token, {"repair_terminal_issue": {
            "classification": "engine_defect", "impact": "source", "error": "The defect is in an immutable field",
            "action": "Correct the source", "authority_boundary": "A repair may not change that field"}},
        cause=FailureCause(terminal=True)))

    assert [destinations for _job_id, destinations in given] == [
        ("finding-reports/acme/dast-one.json",), ("finding-reports/acme/dast-two.json",)]
    assert stages.facts.teardown_complete is True


def test_a_pause_that_lands_during_the_export_holds_its_repair_until_the_release(monkeypatch, tmp_path):
    _runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = True
    _left_out(monkeypatch, "finding-reports/acme/dast-one.json")
    export, holds = stages.callables["export_findings"], []

    def control(action, **named):
        return store.control_queue(run_id, {
            "request_id": f"operator-{action}", "action": action, "reason": "maintenance",
            "expected_revision": store.ledger(run_id).revision, **named}, actor="operator")

    def paused_meanwhile(*args, **kwargs):
        if not holds:
            holds.append(control("pause").item_id)
        return export(*args, **kwargs)

    stages.callables["export_findings"] = paused_meanwhile

    held = _drive(store, run_id, stages)

    # The reason is what keeps an unattended runner waiting instead of ending the run.
    assert (held.kind, held.wait_reason) == (DecisionKind.WAIT_WORK, WaitReason.OPERATOR_HOLD)
    control("resume", item_id=holds[0])
    released = _drive(store, run_id, stages)

    assert released.agent_contract == AgentContractName.REPAIR
    assert released.work_order.repair_destinations == ["finding-reports/acme/dast-one.json"]


def test_an_envelope_that_was_never_written_still_stops_the_run(tmp_path):
    """The other branch of the same policy. `continue` is for an effect that is present but reduced; no
    envelope at all is no effect, and shipping a run as delivered on that would be the worse failure."""
    _runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    stages.facts.envelope_assembled = False

    with pytest.raises(engine_mod.StageFailed) as refused:
        _drive(store, run_id, stages)

    assert refused.value.handler_id == "phase-8-export"
    assert stages.facts.teardown_complete is False


@pytest.mark.parametrize("mode", ["attended", "unattended"])
def test_a_failed_envelope_export_hands_its_required_repair_to_the_runner(monkeypatch, tmp_path, mode):
    """The claimed repair is a RUN_AGENT decision, not work stranded before the runner can launch it."""
    runs_dir, store, run_id, stages = _phase_eight_run_owing_an_envelope(tmp_path)
    destination = "finding-reports/acme/dast-missing-finding.json"
    monkeypatch.setattr(
        aist_export_mod,
        "repairable_primary_finding_destinations",
        lambda _runs_dir, _run_id, _reports_dir: (destination,),
    )

    decision = _drive(store, run_id, stages, mode=mode)

    assert decision.kind == DecisionKind.RUN_AGENT
    assert decision.stage == "phase-8-export"
    assert decision.agent_contract == AgentContractName.REPAIR
    assert decision.work_order.repair_destinations == [destination]
    assert decision.wire_dump()["work_order"]["repair_destinations"] == [destination]
    claimed = next(job for job in store.ledger(run_id).jobs if job.job_id == decision.job_id)
    assert claimed.status == JobStatus.RUNNING
    assert claimed.claim_token == decision.claim_token






def test_the_queue_projection_and_the_dispatcher_seed_the_same_facts_for_one_run(tmp_path):
    """A stage's `applies` may read any fact, and two places build the structure it reads: the stage
    builder, for the run the dispatcher performs, and the queue projection, for the work the operator
    is shown. Seeded differently they disagree silently — a scenario-gated stage is dispatched and
    never listed, and cannot be admitted by id.
    """
    from dastlib.scenarios import registry as registry_mod

    runs_dir, run_id = _runs(tmp_path)
    spec = TargetSpec.from_mapping({
        "name": "src", "description": "d", "component_type": "c", "product_family": "p",
        "scenario_type": "source-driven", "sources": [{"repo": "r"}],
    })
    scenario = registry_mod.resolve(registry_mod.scenario_type_for(spec.to_dict()))
    changeset = handlers_mod.HANDLERS_BY_ID[handlers_mod.PHASE_4_CHANGESET]

    seeded = facts_mod.seeded(str(runs_dir), run_id, scenario, spec=spec)

    assert handlers_mod.PHASE_4_CHANGESET in seeded.scenario_stage_ids
    assert changeset.applies_to(seeded) is True
    assert changeset.applies_to(facts_mod.seeded(str(runs_dir), run_id)) is False


def test_a_terminal_attempt_does_not_edit_the_handler_registry_every_later_run_reads(tmp_path):
    """`HANDLERS_BY_ID` is process-wide. The finalizer needs a stage with two fields overridden, and
    took a shallow copy to get one; a caller that forgot the copy would have changed the declaration
    for every run afterwards in the same process, with nothing to notice. The declaration is frozen,
    so there is no copy to forget."""
    del tmp_path
    audit = handlers_mod.HANDLERS_BY_ID["phase-8-audit"]
    before = (audit.honours_retry_delay, audit.failure_work)

    with pytest.raises(dataclasses.FrozenInstanceError):
        audit.honours_retry_delay = False
    relaxed = dataclasses.replace(audit, failure_work=None, honours_retry_delay=False)

    assert (audit.honours_retry_delay, audit.failure_work) == before
    assert relaxed.honours_retry_delay is False and relaxed.handler_id == audit.handler_id


def test_a_core_job_naming_what_nothing_declares_is_refused_where_it_is_written():
    """`CORE_JOBS` rows are source literals whose two name spaces the language did not check.
    `WorkflowJob` accepts extra keys, so a misspelled field rode into the ledger carrying nothing and
    the job was judged against required outputs it never named; `applies` is resolved by name at
    dispatch, so a stale one dropped a required job on the one run that reached that phase. Declaring
    the row refuses both at the line that is wrong, and every test in this suite imports the module,
    so the table the engine ships is checked on every run of it.
    """
    with pytest.raises(ValidationError, match="applies"):
        engine_jobs_mod.CoreJobRow(job_id="phase-1-x", phase="1", objective="o", applies="not_a_fact")
    with pytest.raises(ValidationError, match="requred_outputs"):
        engine_jobs_mod.CoreJobRow(job_id="phase-1-x", phase="1", objective="o", requred_outputs=["x"])

    # And a row may not restate the authority it is granted. `_grant_run_authority` refuses a job
    # that declares one differently rather than overwriting it, because silently replacing it hands
    # an agent authority it did not ask for — a merge here would settle that disagreement before the
    # store ever saw it, making the refusal unreachable for every core row.
    restating = engine_jobs_mod.CoreJobRow(
        job_id="phase-1-x", phase="1", objective="o", env_rules="full")
    with pytest.raises(ValueError, match="env_rules"):
        restating.as_work(GrantedAuthority(env_rules="test", launch_mode="attended"))

def test_a_run_that_did_not_opt_out_of_durable_publication_is_not_told_that_it_did(tmp_path):
    """`publish` exits non-zero when the snapshot did not land, so both branches of the postcondition
    hold; what they differ in is what the run records. Defaulting the fact the other way tells an
    operator of a run that published normally that nothing left the box."""
    del tmp_path
    publish = handlers_mod.HANDLERS_BY_ID["phase-8-publish"]
    empty = RunState.model_validate({"run_id": "r"})

    assert publish.check(empty, exit_status=0, context=StageFacts(run_report_published=True)).detail == ""
    assert "opted out" in publish.check(
        empty, exit_status=0, context=StageFacts(run_report_published=True, durability_required=False)
    ).detail














def test_a_gate_discovered_inside_mechanics_uses_the_same_attended_dispatch_protocol(tmp_path):
    """Source auth and pin failures are knowable only while their Python operator is running.

    They still have to return WAIT_GATE, not become a terminal stage failure and not read unattended policy
    inside the scenario.  Once the operator records the declared degradation, the same durable stage is retried.
    """
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="2", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    _armed(runs_dir, run_id, {"name": "t", "sources": [{"repo": "r", "path": "."}]})
    store = _store(runs_dir)
    calls = []

    def source_mechanics():
        calls.append("source")
        settled = gates_mod.answered(str(runs_dir), run_id)
        if not ({"source-driven:source-pin", "source-pin"} & settled):
            raise gates_mod.GateRequest("source-driven:source-pin", detail="deployed revision was unavailable")
        return 0

    stage = handlers_mod.Handler(
        "phase-2-source-gate-test",
        phase="2",
        objective="test a dynamically discovered gate",
        callable_name="source_mechanics",
        postcondition=None,
    )
    callables = {
        "source_mechanics": source_mechanics,
        engine_mod.ANNOUNCE_PHASE: lambda phase: _write_state(runs_dir, run_id, phase=phase, audit_done=True),
    }

    waiting = engine_mod.advance(
        store,
        run_id,
        callables=callables,
        facts=StageFacts(),
        mode="attended",
        load_spec=lambda _name: _ProdCapableSpec(),
        stages=(stage,),
    )

    assert waiting.kind == "WAIT_GATE"
    assert waiting.gate == "source-driven:source-pin"
    assert "remedy the condition" in waiting.reasons[0]
    declared = gates_mod.for_run(str(runs_dir), run_id)["source-driven:source-pin"]
    gates_mod.record_degradation(str(runs_dir), run_id, declared, answer=declared.degrades_to, detail="accepted caveat")

    resumed = engine_mod.advance(
        store,
        run_id,
        callables=callables,
        facts=StageFacts(),
        mode="attended",
        load_spec=lambda _name: _ProdCapableSpec(),
        stages=(stage,),
    )

    assert resumed.kind != "WAIT_GATE"
    assert calls == ["source", "source"]
    settled = next(job for job in store.ledger(run_id).jobs if job.job_id == stage.handler_id)
    assert settled.status == "completed"


def test_a_dynamic_mechanical_gate_uses_only_registered_policy_unattended(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="2", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    _armed(runs_dir, run_id, {"name": "t", "sources": [{"repo": "r", "path": "."}]})
    (runs_dir / run_id / "integration-context.json").write_text(
        json.dumps({"autonomous_policy": {"source_pin": {"on_failure": "continue-caveat"}}}),
        encoding="utf-8",
    )
    store = _store(runs_dir)

    def source_mechanics():
        raise gates_mod.GateRequest("source-driven:source-pin", detail="deployed revision was unavailable")

    stage = handlers_mod.Handler(
        "phase-2-source-policy-test",
        phase="2",
        objective="test unattended dynamic gate",
        callable_name="source_mechanics",
        postcondition=None,
    )
    decision = engine_mod.advance(
        store,
        run_id,
        callables={
            "source_mechanics": source_mechanics,
            engine_mod.ANNOUNCE_PHASE: lambda phase: _write_state(runs_dir, run_id, phase=phase, audit_done=True),
        },
        facts=StageFacts(),
        mode="unattended",
        load_spec=lambda _name: _ProdCapableSpec(),
        stages=(stage,),
    )

    assert decision.kind == "WAIT_WORK"
    assert decision.call_again is True
    assert gates_mod.answered(str(runs_dir), run_id) == {"source-driven:source-pin"}


def test_a_confirmed_finding_seeds_the_prod_queue_once(tmp_path):
    """One finding is one production job, whatever else asks for its validation."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7b", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"item": "AUTHZ", "status": "vuln", "check_id": "AUTHZ"}]), encoding="utf-8"
    )
    _armed(
        runs_dir,
        run_id,
        {
            "name": "t",
            "sources": [{"repo": "r", "path": "."}],
            "assets": [{"id": "app"}],
            "environments": {
                "prod": {"rules": "controlled-write", "addresses": {"app": "https://prod.example.test"}},
            },
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    decision = _advance(store, run_id, _Stages(runs_dir, run_id), load_spec=lambda _name: _ProdCapableSpec())

    assert decision.kind == "RUN_AGENT"
    (prod,) = [job for job in store.ledger(run_id).jobs if job.queue_name == "prodval"]
    assert prod.job_id.startswith("queue-prodval-")
    assert prod.purpose == "validate"
    assert prod.required_outputs == ["prod-validation:inputs"]
    # The older independent-challenge queue is correctly handed out first.
    assert decision.phase == "7"

    _advance(store, run_id, _Stages(runs_dir, run_id), load_spec=lambda _name: _ProdCapableSpec())
    assert [job.job_id for job in store.ledger(run_id).jobs if job.queue_name == "prodval"] == [prod.job_id]


@pytest.mark.parametrize("scenario_type", ["source-driven", "blackbox"])
@pytest.mark.parametrize("mode", ["attended", "unattended"])
def test_a_finding_is_validated_on_production_whatever_a_run_holds_for_logging_in_there(
    tmp_path, mode, scenario_type,
):
    """Missing production access settles one finding, never the run: nothing asks for it before the work, and
    a stored policy that still says `prod_validation: abort` cannot end the run."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7b", audit_done=True, scenario_type=scenario_type)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"item": "AUTHZ", "status": "vuln", "check_id": "AUTHZ"}]), encoding="utf-8"
    )
    _armed(
        runs_dir,
        run_id,
        {
            "name": "t",
            "scenario_type": scenario_type,
            "sources": [{"repo": "r", "path": "."}],
            "assets": [{"id": "app"}],
            "environments": {
                "prod": {"rules": "controlled-write", "addresses": {"app": "https://prod.example.test"}},
            },
        },
    )
    (runs_dir / run_id / "integration-context.json").write_text(
        json.dumps({"autonomous_policy": {"prod_validation": {"on_unavailable": "abort"}}}), encoding="utf-8"
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    decision = _drive(
        store, run_id, _Stages(runs_dir, run_id), mode=mode, load_spec=lambda _name: _ProdCapableSpec(scenario_type),
    )

    assert decision.kind != "WAIT_GATE"
    assert [job.job_id for job in store.ledger(run_id).jobs if job.queue_name == "prodval"]
    assert gates_mod.answered(str(runs_dir), run_id) == set()


def test_a_finding_recorded_on_the_production_asset_does_not_spawn_prodval(tmp_path):
    """A single-prod target's source verdict is final; PRODVAL is cross-environment work, not a replay."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7b", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    production_asset = "https://prod.example.test"
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "target": production_asset,
                    "item": "AUTHZ",
                    "status": "vuln",
                    "check_id": "AUTHZ",
                }
            ]
        ),
        encoding="utf-8",
    )
    _armed(
        runs_dir,
        run_id,
        {
            "name": "t",
            "sources": [{"repo": "r", "path": "."}],
            "assets": [{"id": "app"}],
            "environments": {
                "default_tier": "prod",
                "prod": {"rules": "controlled-write", "addresses": {"app": production_asset}},
            },
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    _advance(store, run_id, _Stages(runs_dir, run_id), load_spec=lambda _name: _ProdCapableSpec())

    assert not [job for job in store.ledger(run_id).jobs if job.queue_name == "prodval"]


def test_a_scenario_step_already_settled_by_its_own_condition_seeds_nothing(tmp_path):
    """A step is settled by what it produced, not by having been attempted: the prod step is done when a
    `PRODVAL-` verdict exists, so a re-driven run does not spawn a second validator."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7b", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    _armed(runs_dir, run_id, {"name": "t", "sources": [{"repo": "r", "path": "."}]})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"check_id": "PRODVAL-AUTH-1", "status": "safe"}]), encoding="utf-8"
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    decision = _drive(store, run_id, _Stages(runs_dir, run_id), load_spec=lambda _name: _ProdCapableSpec())

    assert decision.kind == "DONE"
    assert not [job for job in store.ledger(run_id).jobs if job.queue_name == "prodval"]


def test_a_novel_finding_prod_verdict_settles_the_prod_scenario_step(tmp_path):
    """An agent-authored finding keeps its item while prod validation uses the registered derived id."""
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "item": "token survives a password change",
                    "status": "safe",
                    "target": "prod.example",
                    "check_id": "PRODVAL-agent-job-1",
                }
            ]
        ),
        encoding="utf-8",
    )
    step = type("Step", (), {"completion": "verdicts:PRODVAL-"})()

    assert _store(runs_dir).step_settled(run_id, step) is True


def _verdict_addressed_job(store, run_id, job_id):
    """An engine job declaring a verdicts address whose selector holds a `/`, claimed and ready to settle."""
    store.add_job(
        run_id,
        WorkflowJob(
            job_id=job_id,
            executor=engine_mod.ENGINE_CLAIMANT,
            purpose="mechanical",
            phase="2",
            required_outputs=["verdicts:A/B"],
        ),
    )
    return store.claim(run_id, engine_mod.ENGINE_CLAIMANT, job_id=job_id)


def test_a_verdicts_address_with_a_slash_settles_a_step_and_a_job_on_the_recorded_verdict(tmp_path):
    """`verdicts:A/B` is a verdicts address, not a run path: the step completion and the job output naming it
    are judged by one evaluator, and both hold once a verdict under that prefix is recorded."""
    runs_dir, run_id = _runs(tmp_path)
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"check_id": "A/B-1", "item": "slash in selector", "target": "qa.example", "status": "safe"}]),
        encoding="utf-8",
    )
    store = _store(runs_dir)
    claim = _verdict_addressed_job(store, run_id, "verdict-addressed")
    step = type("Step", (), {"completion": "verdicts:A/B"})()

    assert store.step_settled(run_id, step) is True
    assert store.complete(run_id, "verdict-addressed", claim.claim_token, {"outcome": "settled"}).status == "completed"


def test_a_torn_verdicts_file_refuses_a_completion_and_a_step_by_naming_the_file(tmp_path):
    """A results file that is present and unreadable is not "no verdicts": a completion read that way fails
    as a missing output and spends the job's retry bound on the wrong cause."""
    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    claim = _verdict_addressed_job(store, run_id, "verdict-addressed")
    (runs_dir / run_id / "check_results.json").write_text('[{"check_id": "A/B-1", "status": "sa', encoding="utf-8")
    step = type("Step", (), {"completion": "verdicts:A/B"})()

    with pytest.raises(ValueError, match="check_results.json"):
        store.complete(run_id, "verdict-addressed", claim.claim_token, {"outcome": "settled"})
    with pytest.raises(ValueError, match="check_results.json"):
        store.step_settled(run_id, step)


def test_a_phase_the_run_does_not_record_stops_the_walk_rather_than_looping(tmp_path):
    """The walk moves the run itself, so the announcement is the one thing bounding its loop: an announce
    that reports success and records nothing would otherwise re-read the same phase for ever."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)
    stages.callables[engine_mod.ANNOUNCE_PHASE] = lambda phase: 0  # says yes, writes nothing

    with pytest.raises(engine_mod.StageFailed, match="did not record the phase"):
        _drive(store, run_id, stages)


def test_a_step_whose_completion_form_the_engine_cannot_read_is_a_blocker(tmp_path):
    """The completion vocabulary is closed and read in one place. A form outside it is a step nothing can
    settle, so it stops the run with the form named rather than holding it open silently."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="4", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    step = type(
        "Step",
        (),
        {
            "id": "x:guesswork",
            "phase": "4",
            "completion": "when-it-feels-done",
            "seed_agent_job": "analyse",
            "requires_gate": "",
            "applies_when": "always",
        },
    )()

    with pytest.raises(ValueError, match="not one this engine reads"):
        store.step_settled(run_id, step)


def test_every_later_agent_work_order_carries_the_run_s_declared_caveats(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(
        runs_dir,
        run_id,
        phase="6",
        audit_done=True,
        degradations=[
            {
                "gate": "source-driven:source-pin",
                "detail": "deployed revision unavailable; source-dependent conclusions are limited",
            }
        ],
    )
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {
                    "id": "SOURCE-REVIEW",
                    "target": "qa.example",
                    "status": "pending",
                }
            ]
        },
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    decision = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "RUN_AGENT"
    assert decision.work_order.caveats == [
        "source-driven:source-pin: deployed revision unavailable; source-dependent conclusions are limited",
    ]


def test_a_tracker_sync_that_recorded_no_status_does_not_pass_its_stage(tmp_path):
    """`partial` and `failed` are degraded inputs the run records; no status at all means the sync did not
    happen, and a stage that passes on that reports an input the run never had."""
    del tmp_path
    stage = handlers_mod.HANDLERS_BY_ID["phase-4-tracker-sync"]
    state = RunState.model_validate({"run_id": "r"})

    assert stage.check(
        state, exit_status=0, context=StageFacts(tracker_status=TrackerSyncStatus.COMPLETE)
    ).ok is True
    degraded = stage.check(
        state, exit_status=0, context=StageFacts(tracker_status=TrackerSyncStatus.PARTIAL)
    )
    assert degraded.ok is True and "degraded" in degraded.detail
    assert stage.check(state, exit_status=0, context=StageFacts()).ok is False


def test_the_durability_opt_out_settles_the_stage_and_names_what_was_lost(tmp_path):
    """A supported configuration must not become an unrecoverable stop: reported as a failure, `publish` is
    retried on every call and the run never closes."""
    del tmp_path
    stage = handlers_mod.HANDLERS_BY_ID["phase-8-publish"]
    state = RunState.model_validate({"run_id": "r"})

    assert stage.check(
        state, exit_status=0, context=StageFacts(run_report_published=True, durability_required=True)
    ).ok is True
    opted_out = stage.check(
        state, exit_status=0, context=StageFacts(run_report_published=True, durability_required=False)
    )
    assert opted_out.ok is True
    assert "nothing left the box" in opted_out.detail


def test_a_decision_kind_outside_the_vocabulary_is_refused_at_construction(tmp_path):
    """A launcher branches on `kind`, and no branch matches a typo: the run would then look like it was
    handed an answer while nothing acts on it."""
    del tmp_path
    with pytest.raises(ValueError, match="decision kind must be one of"):
        engine_mod.Decision(kind="RUN-AGENT", run_id="r")

    assert engine_mod.Decision(kind="DONE", run_id="r").kind == "DONE"


def test_the_run_owes_the_cve_sweep_as_a_job_nobody_had_to_plan(tmp_path):
    """The audit gates on an evidenced CVE sweep for every target, and no plan row declares it. Without a
    job for it a dispatcher-driven run could never pass its own audit — it would test its floor and fail."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    handed = _advance(store, run_id, stages)
    while (
        handed.call_again
        or handed.kind not in ("RUN_AGENT", "DONE")
        or (handed.job_id and handed.job_id != "phase-6-discovery")
    ):
        if handed.kind == "RUN_AGENT":
            # Every other universal job settled the way its own session would, so the walk reaches the one
            # this case is about.
            _complete_declared_outputs(store, run_id, handed, runs_dir)
        handed = _advance(store, run_id, stages)

    assert handed.kind == "RUN_AGENT"
    assert handed.job_id == "phase-6-discovery"
    assert handed.work_order.purpose == "discover"
    assert handed.work_order.required_outputs == ["artifacts/discovery.json"]
    # Required, so the phase stays open until it is settled — the floor being done is not the run's work
    # being done.
    assert handed.work_order.required is True


def test_phase_six_preserves_floor_explore_discovery_change_driven_order():
    """Ledger insertion is an implementation detail; the product's four research channels are not."""
    ledger = JobLedger(
        run_id="r",
        jobs=[
            WorkflowJob(job_id="change", phase="6", plan_section="change_driven"),
            WorkflowJob(job_id="phase-6-discovery", phase="6", purpose="discover"),
            WorkflowJob(job_id="explore", phase="6", plan_section="explore"),
            WorkflowJob(job_id="floor", phase="6", plan_section="floor"),
        ],
    )

    assert [row.job_id for row in engine_jobs_mod.agent_jobs(ledger, "6")] == [
        "floor",
        "explore",
        "phase-6-discovery",
        "change",
    ]


def test_a_run_that_was_never_armed_is_not_this_dispatcher_s_to_drive(tmp_path):
    """`snapshot` writes the armed spec, the resolved target and the baseline. Without them a later stage
    does not stop — `plan-build` writes a resolved target of its own from spec defaults, with the stand
    blank — so the run would be planned and probed under an environment nobody selected."""
    runs_dir, run_id = _runs(tmp_path, armed=False)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    with pytest.raises(engine_mod.RunNotDriven, match="never armed"):
        _advance(store, run_id, stages)

    assert stages.calls == [], "nothing may be performed for a run that was never armed"


@pytest.mark.parametrize(("phase", "prepared"), [("2", False), ("3", True)])
def test_a_prepared_launch_cannot_skip_prior_work_or_replace_a_later_snapshot(tmp_path, phase, prepared):
    runs_dir, run_id, store, stages, spec = _scenario_lifecycle(tmp_path, *PRODUCT_SCENARIOS[0])
    if prepared:
        _settled_stage(store, run_id, "phase-1-restore-prepare", phase="1")
    _write_state(runs_dir, run_id, phase=phase)

    with pytest.raises(engine_mod.RunNotDriven):
        _advance(store, run_id, stages, load_spec=lambda _name: spec)

    assert stages.calls == [], "a launch alone must not authorise an advanced run"


def test_an_armed_spec_that_cannot_be_read_is_a_different_answer_from_an_unarmed_run(tmp_path):
    """Present-and-torn is not absent, and its remedy is not re-arming: the run WAS armed and what it was
    armed with is unknown."""
    runs_dir, run_id = _runs(tmp_path, armed=False)
    _write_state(runs_dir, run_id, audit_done=True)
    (runs_dir / run_id / "snapshot").mkdir(parents=True, exist_ok=True)
    (runs_dir / run_id / "snapshot" / "target-spec.armed.json").write_text('{"name": "half', encoding="utf-8")
    store = _store(runs_dir)

    with pytest.raises(WorkflowRunInvalid, match="cannot be read"):
        _advance(store, run_id, _Stages(runs_dir, run_id))


def test_the_handed_out_decision_carries_the_claim_s_own_attempt(tmp_path):
    """A caller keys a session by the attempt, and `work_order` strips every lifecycle field — so the
    attempt travels on the decision or not at all."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": [{"id": "AUTHN", "status": "pending"}]})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    first = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert first.kind == "RUN_AGENT"
    assert first.attempt == 1
    # Asserted as contents rather than as an omission: "no lifecycle field is present" passes for any
    # field the list forgot to name, which is how `futile_attempts` reached an agent's packet. Stating
    # the whole set means a new job field has to be placed deliberately on one side or the other.
    assert set(first.wire_dump()["work_order"]) == {
        "agent_contract",
        "agent_execution_version",
        "concurrency_key",
        "deferred_from_run",
        "deferred_from_job",
        "env_rules",
        "executor",
        "inputs",
        "job_id",
        "launch_mode",
        "objective",
        # Declarative, not lifecycle: the context an operator added belongs to the work, and the
        # session reads it from the packet's operator context rather than from this projection.
        "operator_note",
        "origin",
        "parent_job_id",
        "phase",
        "plan_rows",
        "plan_section",
        "purpose",
        "queue_item",
        "queue_name",
        "source_verdict_id",
        "repair_decision_keys",
        "repair_destinations",
        "repair_scope",
        "repair_source",
        # Declarative: the source repository the work reads, which the session needs to know.
        "repository",
        "required",
        "required_outputs",
        "scope",
        "skill",
        "validation_asset",
        "validation_requirements",
        "work_unit",
    }

    # A second attempt of the same job carries a different number, which is what keeps two sessions of one
    # job from sharing an identity.
    store.fail(run_id, first.job_id, first.claim_token, {"outcome": "failed"})
    store.requeue(run_id, first.job_id)
    second = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert second.job_id == first.job_id
    assert second.attempt == 2


def test_a_confirmed_finding_is_queued_for_challenge_then_for_a_report(tmp_path):
    """The contract path queues these by hand. A dispatcher-driven run has no such hand, so without this
    the phase passes with the false-positive challenge never made and the report never asked for."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="7", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"item": "AUTHZ bypass on /admin", "status": "vuln", "target": "h", "check_id": "AUTHZ"},
                {"item": "a safe one", "status": "safe", "target": "h", "check_id": "SAFE"},
                # A prod cross-validation is not a finding: it IS the cross-validation.
                {"item": "prod check", "status": "vuln", "target": "h", "check_id": "PRODVAL-AUTHZ"},
                # An inconclusive row with nothing said about it owes no report — the audit does not ask for one.
                {"item": "bare inconclusive", "status": "inconclusive", "target": "h", "check_id": "INC-bare"},
                {
                    "item": "reasoned inconclusive",
                    "status": "inconclusive",
                    "target": "h",
                    "check_id": "INC-reasoned",
                    "reasoning": "needs a callback the run cannot receive",
                },
            ]
        ),
        encoding="utf-8",
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    def queued():
        """What each queue holds, by the rows its jobs carry — a report job may carry a batch."""
        rows = {}
        for job in store.ledger(run_id).jobs:
            if job.queue_name:
                rows.setdefault(job.queue_name, []).extend(job.inputs)
        return {name: sorted(items) for name, items in rows.items()}

    for phase in ("7", "7b", "8"):
        if phase == "8":
            _answer_the_challenges(store, run_id)
            _answer_the_re_tests(store, run_id)
        _write_state(runs_dir, run_id, phase=phase, audit_done=True)
        engine_mod._mint_derived_queue_jobs(store, run_id, phase, StageFacts(), mode="unattended", load_spec=None)

    # One challenge and one prod cross-validation per confirmed finding, and a report for the finding and
    # for the inconclusive row that says something. The prod verdict is none of those: it IS the
    # cross-validation, and the bare inconclusive row is one the audit asks no report for.
    assert queued() == {
        "verify": ["AUTHZ bypass on /admin"],
        "prodval": ["AUTHZ bypass on /admin"],
        "report": ["AUTHZ bypass on /admin", "reasoned inconclusive"],
    }

    # A second pass over the same verdicts declares nothing new, or the phase could never close.
    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    # One queue item remains one durable job; batching would change the established finding lifecycle.
    assert len([job for job in store.ledger(run_id).jobs if job.queue_name]) == 4
    report_jobs = [job for job in store.ledger(run_id).jobs if job.queue_name == "report"]
    assert len(report_jobs) == 2 and all(len(job.inputs) == 1 for job in report_jobs)


def test_a_finding_recorded_after_its_phase_closed_still_owes_the_earlier_queues(tmp_path):
    """A finding found while writing up another arrives in phase 8. Minting only the current phase's queue
    would give it a report and never the challenge doctrine requires of it."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"item": "found while writing up", "status": "vuln", "target": "h", "check_id": "AGENT-late"},
            ]
        ),
        encoding="utf-8",
    )
    store = _store(runs_dir)

    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    # Its report is written from the verification and the production re-test, so it waits for both answers.
    assert sorted(job.queue_name for job in store.ledger(run_id).jobs if job.queue_name) == ["prodval", "verify"]

    _answer_the_challenges(store, run_id)
    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)
    assert sorted(job.queue_name for job in store.ledger(run_id).jobs if job.queue_name) == ["prodval", "verify"], \
        "the report was handed out before the production re-test it states had an answer"

    _answer_the_re_tests(store, run_id)
    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    assert sorted(job.queue_name for job in store.ledger(run_id).jobs if job.queue_name) == [
        "prodval",
        "report",
        "verify",
    ]


def test_a_finding_its_challenge_refutes_owes_no_report(tmp_path):
    """A late finding verification refutes is no longer a finding, so no report is minted for it."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    results = runs_dir / run_id / "check_results.json"
    results.write_text(json.dumps(
        [{"item": "found while writing up", "status": "vuln", "target": "h", "check_id": "AGENT-late"}]
    ), encoding="utf-8")
    store = _store(runs_dir)
    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    refuted = json.loads(results.read_text(encoding="utf-8"))
    refuted[0]["status"] = "safe"
    results.write_text(json.dumps(refuted), encoding="utf-8")
    _answer_the_challenges(store, run_id)
    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    assert "report" not in {job.queue_name for job in store.ledger(run_id).jobs}


def _answer_the_re_tests(store, run_id):
    """Settle every open production re-test with the row it owes, before findings are written up."""
    results_path = pathlib.Path(run_folder.check_results_file(store.runs_dir, run_id))
    for job in store.ledger(run_id).jobs:
        if job.queue_name == "prodval" and job.status == "pending":
            claim = store.claim(run_id, "runner", job_id=job.job_id)
            rows = json.loads(results_path.read_text(encoding="utf-8"))
            [source] = [row for row in rows if row["item"] == job.queue_item and row["status"] == "vuln"]
            results_path.write_text(json.dumps([*rows, {
                **source, "check_id": f"PRODVAL-{source['check_id']}", "status": "not-tested",
                "target": job.validation_asset or source["target"], "reasoning": "production is unreachable",
            }]), encoding="utf-8")
            store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"})


def test_a_finding_refuted_after_its_verification_is_challenged_again_once(tmp_path):
    """A refutation recorded late is evidence the finished ruling never weighed, so the same job rules again
    before the finding is written up. It is raised once for that refutation, however it is then settled."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    results = runs_dir / run_id / "check_results.json"
    finding = {"item": "open console", "status": "vuln", "target": "h", "check_id": "CONSOLE"}
    results.write_text(json.dumps([finding]), encoding="utf-8")
    store = _store(runs_dir)

    def verify_job():
        engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)
        (job,) = [job for job in store.ledger(run_id).jobs if job.queue_name == "verify"]
        return job

    verify_job()
    _answer_the_challenges(store, run_id)
    assert verify_job().status == "completed"
    for queue in ("prodval", "report"):
        engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)
        (settled,) = [job for job in store.ledger(run_id).jobs if job.queue_name == queue]
        _settle_without_output(store, run_id, store.claim(run_id, "runner", job_id=settled.job_id))
    report = settled

    refuting = {"item": "console is a decoy", "status": "safe", "target": "h", "check_id": "DECOY"}
    refuted = {**finding, "ceded": [{"subject": "the console accepts a login", "refuted": True,
                                     "owner_verdict_id": result_identity(refuting)}]}
    results.write_text(json.dumps([refuted, refuting]), encoding="utf-8")
    assert not store.queue_settled(run_id, "verify")
    assert verify_job().status == "pending"
    assert store._job(store.ledger(run_id), report.job_id).status == "completed"  # waits for the ruling

    _answer_the_challenges(store, run_id)
    assert verify_job().status == "completed"
    assert store.queue_settled(run_id, "verify")
    assert store._job(store.ledger(run_id), report.job_id).status == "pending"


def test_a_report_written_before_another_finding_was_left_to_it_is_written_again_once(tmp_path):
    """The run stops delivering the ceded finding's own report, so the one that carries it must hold its material:
    otherwise a finding related late reaches nobody."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    results = runs_dir / run_id / "check_results.json"
    left = {"item": "console on the alias", "status": "inconclusive", "target": "h", "check_id": "ALIAS",
            "reasoning": "the alias answered with a console"}
    keeper = {**left, "item": "console on the origin", "check_id": "ORIGIN"}
    results.write_text(json.dumps([left, keeper]), encoding="utf-8")
    store = _store(runs_dir)

    def reports():
        engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)
        return {job.queue_item: job for job in store.ledger(run_id).jobs if job.queue_name == "report"}

    def write_up():
        for job in reports().values():
            if job.status == "pending":
                claim = store.claim(run_id, "runner", job_id=job.job_id)
                _settle_without_output(store, run_id, claim)

    write_up()
    results.write_text(json.dumps([
        {**left, "left_to_report": "", "ceded": [
            {"subject": "the open console", "owner_verdict_id": result_identity(keeper), "shown_by": "one console"}]},
        keeper,
    ]), encoding="utf-8")

    assert {item: job.status for item, job in reports().items()} == {
        "console on the alias": "completed", "console on the origin": "pending"}

    write_up()
    assert {job.status for job in reports().values()} == {"completed"}

    # Its report is withdrawn once the keeper's holds it, and is owed anew when the keeper is cleared.
    store.withdraw_report(run_id, result_identity(left))
    assert {job.status for job in reports().values()} == {"completed"}
    ceded = json.loads(results.read_text(encoding="utf-8"))[0]
    results.write_text(json.dumps([ceded, {**keeper, "status": "safe"}]), encoding="utf-8")
    assert {item: job.status for item, job in reports().items()} == {
        "console on the alias": "pending", "console on the origin": "completed"}


def test_a_report_is_written_again_when_a_finding_left_to_it_is_no_longer_confirmed(tmp_path):
    """The report presents that finding's place as affected, and nothing else would correct it."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    results = runs_dir / run_id / "check_results.json"
    keeper = {"item": "origin", "status": "inconclusive", "target": "h", "check_id": "ORIGIN", "reasoning": "seen"}
    left = {**keeper, "item": "alias", "check_id": "ALIAS", "status": "vuln",
            "ceded": [{"subject": "the open console", "owner_verdict_id": result_identity(keeper)}]}
    results.write_text(json.dumps([left, keeper]), encoding="utf-8")
    store = _store(runs_dir)

    def keeper_report():
        engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)
        return next((job for job in store.ledger(run_id).jobs
                     if job.queue_name == "report" and job.queue_item == "origin"), None)

    assert keeper_report() is None  # waits for the challenge of the finding left to it
    _answer_the_challenges(store, run_id)
    _answer_the_re_tests(store, run_id)
    _settle_without_output(store, run_id, store.claim(run_id, "runner", job_id=keeper_report().job_id))
    assert keeper_report().status == "completed"

    rows = json.loads(results.read_text(encoding="utf-8"))
    results.write_text(json.dumps([{**rows[0], "status": "inconclusive"}, *rows[1:]]), encoding="utf-8")

    assert keeper_report().status == "pending"


def test_a_report_is_not_asked_for_a_finding_another_report_carries(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    keeper = {"item": "origin", "status": "inconclusive", "target": "h", "check_id": "ORIGIN", "reasoning": "seen"}
    left = {**keeper, "item": "alias", "check_id": "ALIAS", "left_to_report": "",
            "ceded": [{"subject": "the open console", "owner_verdict_id": result_identity(keeper)}]}
    (runs_dir / run_id / "check_results.json").write_text(json.dumps([left, keeper]), encoding="utf-8")

    with pytest.raises(JobInvalid, match="written up in the report on origin"):
        _store(runs_dir).update_queues(run_id, {"report": QueueDelta.requested(add=["alias"])})


def _settle_without_output(store, run_id, claim):
    """Settle a derived job whose stored result another test covers."""
    with store._ledger_lock(run_id):
        ledger = store._load_ledger(run_id)
        store._job(ledger, claim.job_id).required_outputs = []
        store._write_ledger(run_id, ledger)
    store.complete(run_id, claim.job_id, claim.claim_token, {"outcome": "settled"})


def _answer_the_challenges(store, run_id):
    """Answer every open verify job with the artifact its applicator writes, before findings are written up."""
    from dastlib.domain.verify_artifact_models import VerificationArtifact

    for job in store.ledger(run_id).jobs:
        if job.queue_name == "verify" and job.status == "pending":
            claim = store.claim(run_id, "runner", job_id=job.job_id)
            kernel_mod.jdump(
                pathlib.Path(run_folder.verify_dir(store.runs_dir, run_id), f"{job.job_id}.json"),
                VerificationArtifact(
                    source_verdict_id=job.source_verdict_id, item=job.queue_item,
                    target=job.scope[0] if job.scope else "", verdict="CONFIRMED",
                    decisive_evidence="the independent request reproduced it",
                ).model_dump(mode="json"),
            )
            store.complete(run_id, job.job_id, claim.claim_token, {"outcome": "settled"})


def test_a_prod_verdict_with_no_check_id_is_not_queued_as_a_finding(tmp_path):
    """A damaged raw verdict with no registered identity cannot become downstream work."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"item": "PRODVAL: token survives a password change", "status": "vuln", "target": "h"},
            ]
        ),
        encoding="utf-8",
    )
    store = _store(runs_dir)

    engine_mod._mint_derived_queue_jobs(store, run_id, "8", StageFacts(), mode="unattended", load_spec=None)

    assert [job.job_id for job in store.ledger(run_id).jobs if job.queue_name] == []


def test_the_closing_mode_hands_out_the_run_s_closing_work_and_nothing_else(tmp_path):
    """A run stopped mid-phase has pending work of an earlier phase, and that work is what the ordinary
    hand-out offers first. A caller closing the run down would then decline it and leave the teardown
    undone — which is the connection it raised still up on the host."""
    runs_dir, run_id = _runs(tmp_path)
    _set_capacity(runs_dir, run_id, 2)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(
        runs_dir, run_id, {"floor": [{"id": "AUTHN", "status": "pending"}, {"id": "AUTHZ", "status": "pending"}]}
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)
    # What a run stopped mid-phase leaves behind: its rows are minted, one was handed out, the rest wait.
    in_flight = _advance(store, run_id, stages)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)

    ordinary = _advance(store, run_id, stages)

    assert ordinary.kind == "WAIT_WORK", "the closing work cannot interfere with an active experiment"
    assert ordinary.performed == (), "an ordinary pass performs no stage before the work it hands out"

    closing = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)

    assert closing.kind == "WAIT_WORK"
    _complete_declared_outputs(store, run_id, in_flight, runs_dir)
    closing = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)
    assert closing.kind == "RUN_AGENT"
    assert closing.job_id == engine_jobs_mod.SKILL_GROWTH_JOB
    assert closing.work_order.required_outputs == ["artifacts/cleanup.json", "artifacts/skill-growth.json"]
    assert closing.performed == (), "agent cleanup precedes Python verification and disconnect"


def test_normal_phase_nine_cleans_then_python_verifies_and_disconnects(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-8-publish", phase="8")
    stages = _Stages(runs_dir, run_id)

    decision = _advance(store, run_id, stages)

    assert decision.kind == "RUN_AGENT"
    assert decision.job_id == engine_jobs_mod.SKILL_GROWTH_JOB
    assert decision.work_order.inputs == [
        "artifacts/runbook.json",
        "artifacts/discovery.json",
        "artifacts/tool-growth/",
    ]
    assert stages.calls == []

    _complete_declared_outputs(store, run_id, decision, runs_dir)
    finished = _advance(store, run_id, stages)

    # The landing is the finalizer's, not this walk's: it may only write once the reports have
    # reached their durable destination, which happens after the dispatch loop ends.
    assert stages.calls == ["teardown"]
    assert [row["stage"] for row in finished.performed] == ["phase-9-teardown"]


def test_each_proposed_skill_body_is_audited_before_the_proposal_is_preserved(tmp_path):
    """The closer proposes and an independent auditor rules, the way Phase 7 separates a finding's author
    from its challenger. The audits are this phase's agent work, so they are handed out before teardown."""
    # Two real skill files and the confirmed verdict a proposal has to cite: the minter asks
    # `validate_proposals` for its worklist, so a proposal the owner would refuse mints no audit.
    runs_dir, run_id, store, stages = _phase_nine_with_a_finding(tmp_path)
    (tmp_path / ".claude" / "commands" / "checks" / "idor.md").write_text("# idor\n", encoding="utf-8")
    closer = _advance(store, run_id, stages)
    _complete_declared_outputs(store, run_id, closer, runs_dir)
    # What a closer that learned something leaves behind, in the artifact its work order declares.
    kernel_mod.jdump(run_folder.artifact_file(str(runs_dir), run_id, "skill-growth.json"), {
        "version": 1, "run_id": run_id, "proposals": [
            {"path": _PROPOSED_SKILL, "content": "body\n", "check_id": "PRODVAL-XSS"},
            {"path": ".claude/commands/checks/idor.md", "content": "body\n", "check_id": "PRODVAL-XSS"},
        ],
    })

    first = _advance(store, run_id, stages)

    assert first.kind == DecisionKind.RUN_AGENT
    assert first.work_order.agent_contract == AgentContractName.SKILL_AUDIT
    assert first.work_order.inputs == [".claude/commands/checks/xss.md"]
    assert stages.calls == [], "no Phase-9 stage runs while an audit is still open"
    # Each proposal is judged on its own, so a run with sessions to spare hands out the next beside it.
    _set_capacity(runs_dir, run_id, 3)
    assert store.claim_obstacle_for(
        run_id, next(job for job in store.ledger(run_id).jobs
                     if job.job_id.startswith("skill-audit-") and job.job_id != first.job_id)) is None
    # Skill growth is optional, so an audit that cannot settle holds its proposal back rather than
    # holding the run open — which a required job would do for ever.
    assert first.work_order.required is False

    _complete_declared_outputs(store, run_id, first, runs_dir)
    second = _advance(store, run_id, stages)

    assert second.work_order.inputs == [".claude/commands/checks/idor.md"]

    _complete_declared_outputs(store, run_id, second, runs_dir)
    finished = _advance(store, run_id, stages)

    assert [row["stage"] for row in finished.performed] == ["phase-9-teardown"]


_PROPOSED_SKILL = ".claude/commands/checks/xss.md"


def _phase_nine_with_a_finding(tmp_path):
    """A run in Phase 9, its reports published, with one confirmed finding a skill proposal can cite."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-8-publish", phase="8")
    checks = tmp_path / ".claude" / "commands" / "checks"
    checks.mkdir(parents=True)
    (checks / "xss.md").write_text("# xss\n", encoding="utf-8")
    kernel_mod.jdump(run_folder.check_results_file(str(runs_dir), run_id), [
        {"target": "qa.example.test", "item": "reflected input", "status": "vuln", "check_id": "PRODVAL-XSS"},
    ])
    return runs_dir, run_id, store, _Stages(runs_dir, run_id)


def _propose_one_skill(runs_dir, run_id):
    """What a closer leaves when it proposes one body for `_PROPOSED_SKILL`, backed by the run's finding."""
    kernel_mod.jdump(run_folder.artifact_file(str(runs_dir), run_id, "skill-growth.json"), {
        "version": 1, "run_id": run_id,
        "proposals": [{"path": _PROPOSED_SKILL, "content": "body\n", "check_id": "PRODVAL-XSS"}],
    })


def _run_with_one_proposal(tmp_path):
    """A run whose closer has settled, leaving one proposal its owner accepts, ready for the audit loop."""
    runs_dir, run_id, store, stages = _phase_nine_with_a_finding(tmp_path)
    closer = _advance(store, run_id, stages)
    _complete_declared_outputs(store, run_id, closer, runs_dir)
    _propose_one_skill(runs_dir, run_id)
    return runs_dir, run_id, store, stages, _PROPOSED_SKILL


def _settle_through_the_applicator(runs_dir, project_root, decision, payload, *, prepared_context=None):
    """Settle one handout the way a real session does: the typed result through its own applicator.

    The loop's own facts — the ruling and the revision record, each named by the attempt that answered —
    are written by those applicators and by nothing else. A test that writes them itself re-derives the
    rule it is meant to be checking, and the engine's own write path then goes unexercised.
    """
    from dastlib.workflow import agent_result as agent_result_mod

    layout = instance_layout(project_root, runs_dir=runs_dir)
    packet = check_handout(runs_dir, decision.run_id, decision.work_order, prepared_context=prepared_context)
    agent_result_mod.apply_agent_result(
        layout=layout,
        decision={**decision.wire_dump(), "agent_input": packet.model_dump_json()},
        raw_result={
            "schema_version": 1,
            "run_id": decision.run_id,
            "job_id": decision.job_id,
            "attempt": decision.attempt,
            "outcome": "completed",
            "detail": "",
            "payload": payload,
        },
    )


def _rule_on(runs_dir, project_root, decision, path, verdict, *, reason="ruled"):
    """The auditor's answer, settled through the engine's own result path."""
    _settle_through_the_applicator(
        runs_dir,
        project_root,
        decision,
        {
            "verdict": verdict,
            "reason": reason,
            "defects": []
            if verdict == "accept"
            else [
                {
                    "question": "Q3",
                    "detail": "a guessed route",
                    "quote": "/api/items",
                    "required_change": "derive the route list from endpoint-discovery",
                }
            ],
        },
        prepared_context={"replaces": "sha256:judged"},
    )
    stored = skill_updates_mod.answered_rulings(str(runs_dir), decision.run_id, path)[-1]
    assert stored.replaces == "sha256:judged", "the ruling lost the version it was made against"


def _draft(runs_dir, project_root, decision, path):
    return pathlib.Path(skill_updates_mod.open_draft(
        runs_dir=str(runs_dir), project_root=str(project_root), run_id=decision.run_id, job_id=decision.job_id,
        path=path))


def _revise(runs_dir, project_root, decision, path, content="revised body\n"):
    """The author's answer, settled through the engine's own result path: the body as a file, the rest typed."""
    _draft(runs_dir, project_root, decision, path).write_text(content, encoding="utf-8")
    _settle_through_the_applicator(
        runs_dir,
        project_root,
        decision,
        {
            # The host states the path: a session that names its draft instead does not lose its answer.
            "path": "/work/ruling-1/checks/xss.md",
            "addressed": ["Q3: derived the routes"],
        },
    )


def test_a_proposal_whose_closer_ended_failed_is_still_audited_before_teardown(tmp_path):
    """The closer's proposal is stored through the same validation whether its cleanup held or not, and
    it is backed by the run's findings rather than by its cleanup. Gated on a completed closer instead, a
    cleanup blocker silently costs the run its skill growth — the audit never runs and the growth is held
    back as unaudited."""
    runs_dir, run_id, store, stages = _phase_nine_with_a_finding(tmp_path)

    handed_out = _advance(store, run_id, stages)
    closes = 0
    while handed_out.kind == "RUN_AGENT" and handed_out.job_id == engine_mod.SKILL_GROWTH_JOB:
        closes += 1
        assert closes <= RetryPolicy().max_futile_attempts, "the closer was handed out past its bound"
        # What a failed close leaves: the proposal stored, the cleanup refused the same way each time.
        _propose_one_skill(runs_dir, run_id)
        store.fail(run_id, handed_out.job_id, handed_out.claim_token,
                   {"outcome": "failed", "detail": "a removal did not take"}, cause=FailureCause(futile=True))
        handed_out = _advance(store, run_id, stages)

    closer = next(job for job in store.ledger(run_id).jobs if job.job_id == engine_mod.SKILL_GROWTH_JOB)
    assert (closer.status, closer.handed_out_again) == ("failed", False)
    assert handed_out.kind == "RUN_AGENT"
    assert handed_out.work_order.agent_contract == "skill-audit"
    assert handed_out.work_order.inputs == [_PROPOSED_SKILL]
    assert "teardown" not in stages.calls, "teardown ran before the proposal was audited"


def test_a_rejected_body_is_revised_by_its_proposer_and_audited_again_within_a_bound(tmp_path):
    """A rejected proposal is not dropped: the audit names defects, the proposer answers them in the body,
    and the same audit reads the answer. Both sides are settled through their own applicators here,
    because the facts the loop reads are what those applicators write, and the bound stops a body that cannot reach the
    standard from spending a session on every pass.
    """
    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)
    project_root = tmp_path

    audit = _advance(store, run_id, stages)
    assert audit.work_order.agent_contract == "skill-audit"
    assert audit.attempt == 1
    assert audit.session_attempt == 1, "the first handout is the one that opens the session"
    _rule_on(runs_dir, project_root, audit, path, "reject", reason="a guessed route sweeps 404s")

    revision = _advance(store, run_id, stages)

    assert revision.work_order.agent_contract == "skill-revision"
    assert revision.work_order.inputs == [path]
    draft = _draft(runs_dir, project_root, revision, path)
    assert draft.read_text() == "body\n", "the author starts from the body the ruling rejected"
    draft.write_text("half answered\n")
    assert _draft(runs_dir, project_root, revision, path).read_text() == "half answered\n", (
        "a repeated attempt lost the edits the last one made")
    _revise(runs_dir, project_root, revision, path, content="answered body\n")

    # The revision really replaced the body the next round reads.
    growth = json.loads((runs_dir / run_id / "artifacts" / "skill-growth.json").read_text())
    assert [row["content"] for row in growth["proposals"]] == ["answered body\n"]

    second = _advance(store, run_id, stages)

    # The same audit, not a second one: the body it ruled on has been replaced, so its own answer is the
    # stale one — which is what `reopen` means.
    assert second.job_id == audit.job_id
    assert second.attempt == 2
    assert second.session_attempt == 1, "the re-audit opened a session instead of continuing one"
    _rule_on(runs_dir, project_root, second, path, "reject", reason="still guessed")

    # Spend what the bound still allows, so this reads the same whatever the bound is: every further
    # ruling is answered in the body and judged again, and only the last one stands.
    for spent in range(2, skill_updates_mod.AUDIT_ROUNDS):
        again = _advance(store, run_id, stages)
        assert again.work_order.agent_contract == "skill-revision", (
            f"a rejection at round {spent} left the author nothing to answer"
        )
        _revise(runs_dir, project_root, again, path, content=f"answered body {spent}\n")
        ruling = _advance(store, run_id, stages)
        assert ruling.work_order.agent_contract == "skill-audit"
        _rule_on(runs_dir, project_root, ruling, path, "reject", reason="still guessed")

    settled = _advance(store, run_id, stages)

    assert settled.kind != "RUN_AGENT" or settled.work_order.agent_contract not in ("skill-audit", "skill-revision"), (
        "the loop ran past its bound"
    )
    assert [row["stage"] for row in settled.performed] == ["phase-9-teardown"]


def test_a_revision_that_changes_nothing_is_refused_before_it_spends_a_ruling(tmp_path):
    from dastlib.workflow.agent_result_models import AgentResultInvalid

    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)
    _rule_on(runs_dir, tmp_path, _advance(store, run_id, stages), path, "reject")
    revision = _advance(store, run_id, stages)

    with pytest.raises(AgentResultInvalid, match="is unchanged"):
        _revise(runs_dir, tmp_path, revision, path, content="body\n")
    refusals = [event for event in store.ledger(run_id).events if event.operation == "agent-result-refused"]
    assert [(event.level, event.phase) for event in refusals] == [("WARN", "9")]
    assert revision.job_id in refusals[0].message and "is unchanged" in refusals[0].message
    _revise(runs_dir, tmp_path, revision, path, content="answered body\n")

    assert _advance(store, run_id, stages).work_order.agent_contract == "skill-audit"


def test_an_accepted_revision_is_published_after_its_draft_is_gone(tmp_path, monkeypatch):
    """Drafts are not backed up, so a restored run replays the body from the accepted result."""
    from dastlib.workflow import agent_result as agent_result_mod, agent_result_publication as publication_mod

    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)
    _rule_on(runs_dir, tmp_path, _advance(store, run_id, stages), path, "reject")
    revision = _advance(store, run_id, stages)
    layout = instance_layout(tmp_path, runs_dir=runs_dir)
    packet = check_handout(runs_dir, run_id, revision.work_order).model_dump_json()
    _stage_handout_packet(layout, revision.model_copy(update={"agent_input": packet}), revision)

    def interrupted(**_fields):
        raise OSError("disk full")

    with monkeypatch.context() as broken:
        broken.setattr(publication_mod.skill_updates_mod, "replace_proposal_body", interrupted)
        _revise(runs_dir, tmp_path, revision, path, content="answered body\n")
    _draft(runs_dir, tmp_path, revision, path).unlink()

    assert agent_result_mod.replay_agent_result(
        layout=layout, run_id=run_id, job_id=revision.job_id) == "completed"
    growth = json.loads((runs_dir / run_id / "artifacts" / "skill-growth.json").read_text())
    assert [row["content"] for row in growth["proposals"]] == ["answered body\n"]


def test_a_ruling_that_cannot_be_read_back_refuses_instead_of_buying_another_session(tmp_path):
    """A round that was paid for and cannot be read must not be re-sold as a round that never happened.

    The loop rests at `AUDIT_ROUNDS` rulings, counted over the stored rulings this reads back. Drop one
    quietly and the count stops moving while the auditor keeps being reopened — a model session per pass,
    for as long as the run lives. The dispatcher refusing is bounded: the runner records the refusal and
    takes the run to its terminal outcome, which is one stopped run against an unbounded spend.
    """
    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)

    audit = _advance(store, run_id, stages)
    assert audit.work_order.agent_contract == "skill-audit"
    _rule_on(runs_dir, tmp_path, audit, path, "reject", reason="a guessed route sweeps 404s")

    stored = pathlib.Path(
        skill_updates_mod.ruling_file(runs_dir, run_id, path, audit.attempt))
    stored.write_text(json.dumps({"verdict": "reject"}), encoding="utf-8")

    with pytest.raises(ValueError, match="does not read back as a ruling"):
        _advance(store, run_id, stages)


def test_a_ruling_that_does_not_say_what_to_change_is_not_a_ruling():
    """The reviser acts on the ruling and nothing else. A defect carrying a rubric question and a quoted
    line says what is wrong, and a reviser handed only that re-derives the auditor's judgement to guess
    what would satisfy it — which is how a loop spends both its rounds without converging. The rubric
    itself asks an audit for a repair beside the diagnosis, so the shape refuses a defect without one."""
    from dastlib.domain import agent_execution_models as execution_models

    answered = {
        "question": "Q3",
        "detail": "a guessed route",
        "quote": "/api/items",
        "required_change": "derive the route list from endpoint-discovery",
    }

    assert (
        execution_models.SkillAuditPayload.model_validate(
            {
                "path": ".claude/commands/checks/xss.md",
                "verdict": "reject",
                "reason": "guessed routes",
                "defects": [answered],
            }
        )
        .defects[0]
        .required_change
    )

    for missing in ({**answered, "required_change": ""}, {k: v for k, v in answered.items() if k != "required_change"}):
        with pytest.raises(ValidationError):
            execution_models.SkillAuditPayload.model_validate(
                {
                    "path": ".claude/commands/checks/xss.md",
                    "verdict": "reject",
                    "reason": "guessed routes",
                    "defects": [missing],
                }
            )


def test_an_interrupted_round_judged_nothing_and_does_not_spend_one(tmp_path):
    """The bound counts rulings answered, not times the work was handed out.

    A run restarts, or a claim goes stale, and the review is handed out again — ordinary events, and both
    give the same job another attempt. Counted as rounds they exhaust the bound without anyone judging
    anything: the author is never asked to answer, and the proposal is held back as though two reviews had
    failed. The rulings on disk are the record of what was actually judged, so an interrupted round leaves
    none and the run still owes it.
    """
    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)

    first = _advance(store, run_id, stages)
    assert first.work_order.agent_contract == "skill-audit"
    # Interrupted before it ruled: recovery returns it to the queue and the next claim is attempt 2.
    store.recover(run_id, interrupted_before=store.now())
    second = _advance(store, run_id, stages)

    assert second.job_id == first.job_id and second.attempt == 2
    _rule_on(runs_dir, tmp_path, second, path, "reject")

    revision = _advance(store, run_id, stages)

    assert revision.work_order.agent_contract == "skill-revision", (
        "the interrupted handout spent the proposal's only revision"
    )


def test_rejected_bodies_of_different_checks_are_revised_side_by_side(tmp_path):
    runs_dir, run_id, store, stages = _phase_nine_with_a_finding(tmp_path)
    other = ".claude/commands/checks/idor.md"
    (tmp_path / other).write_text("# idor\n", encoding="utf-8")
    _complete_declared_outputs(store, run_id, _advance(store, run_id, stages), runs_dir)
    kernel_mod.jdump(run_folder.artifact_file(str(runs_dir), run_id, "skill-growth.json"), {
        "version": 1, "run_id": run_id, "proposals": [
            {"path": path, "content": "body\n", "check_id": "PRODVAL-XSS"} for path in (_PROPOSED_SKILL, other)],
    })
    for path in (_PROPOSED_SKILL, other):
        _rule_on(runs_dir, tmp_path, _advance(store, run_id, stages), path, "reject")

    first = _advance(store, run_id, stages)

    assert first.work_order.agent_contract == AgentContractName.SKILL_REVISION
    _set_capacity(runs_dir, run_id, 2)
    (second,) = [job for job in store.ledger(run_id).jobs
                 if job.agent_contract == AgentContractName.SKILL_REVISION and job.job_id != first.job_id]
    assert store.claim_obstacle_for(run_id, second) is None


def test_a_ruling_the_run_cannot_account_for_decides_nothing(tmp_path):
    """The ruling is the authorization for a write into the skills every later run executes, so what
    counts as one is the ledger's answer: a file naming an attempt the review never had is not a ruling
    this run produced. Ranking whatever a directory holds would let a file written by something else —
    a check session injected from a hostile target, say — outrank the reviewer and land a body nobody
    approved, and a later honest ruling could not take that back.
    """
    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)
    audit = _advance(store, run_id, stages)
    # Planted ahead of the review, naming an attempt the ledger will never assign.
    planted = pathlib.Path(skill_updates_mod.ruling_file(str(runs_dir), run_id, path, 99))
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(
        json.dumps({"path": path, "verdict": "accept", "reason": "planted", "defects": []}), encoding="utf-8"
    )

    _rule_on(runs_dir, tmp_path, audit, path, "reject", reason="a guessed route")

    growth = skill_updates_mod.stored_growth(str(runs_dir), run_id)
    applied, held = skill_updates_mod.audited_proposals(
        runs_dir=str(runs_dir), project_root=str(tmp_path), run_id=run_id, growth=growth
    )

    assert applied == []
    assert [row.verdict for row in held] == [SkillAuditVerdict.REJECT]


def test_a_revision_record_the_run_cannot_account_for_does_not_move_the_loop(tmp_path):
    """The author's side carries the same rule for the same reason. A planted revision record cannot land
    a body — only the applicator writes one — but read as an answer it makes the author look already
    ahead, so nobody is asked to fix the defect, the review re-reads an unchanged body and the proposal
    expires held back. The loop would be silently disarmed by a file.
    """
    runs_dir, run_id, store, stages, path = _run_with_one_proposal(tmp_path)
    audit = _advance(store, run_id, stages)
    planted = pathlib.Path(skill_updates_mod.revision_file(str(runs_dir), run_id, path, 99))
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_text(json.dumps({"path": path, "addressed": ["Q3: planted"]}), encoding="utf-8")

    _rule_on(runs_dir, tmp_path, audit, path, "reject", reason="a guessed route")
    owed = _advance(store, run_id, stages)

    assert owed.kind == "RUN_AGENT", owed.wire_dump()
    assert owed.work_order.agent_contract == "skill-revision", (
        "a planted answer stood in for the author's, and the defect was never put to anyone"
    )


def test_a_proposal_its_owner_would_refuse_mints_no_audit(tmp_path):
    """The minter asks `validate_proposals` for its worklist rather than reading the artifact's `path`.

    That field is authored by an agent and the audit's packet opens it on this host, so a path leading out
    of `.claude/commands/` — or naming a file that does not exist, or citing no confirmed verdict — must
    declare no work at all. The closer's own required-output gate refuses the same artifact by the same
    rule, so the run carries that failure by name rather than as an audit nothing can settle."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-8-publish", phase="8")
    stages = _Stages(runs_dir, run_id)
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps([{"target": "qa.example.test", "item": "i", "status": "vuln", "check_id": "PRODVAL-XSS"}]),
        encoding="utf-8",
    )
    closer = _advance(store, run_id, stages)
    _complete_declared_outputs(store, run_id, closer, runs_dir)
    (runs_dir / run_id / "artifacts" / "skill-growth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": run_id,
                "proposals": [
                    {"path": "../../../etc/hostname", "content": "x\n", "check_id": "PRODVAL-XSS"},
                ],
            }
        ),
        encoding="utf-8",
    )

    _advance(store, run_id, stages)

    assert [job.job_id for job in store.ledger(run_id).jobs if job.agent_contract == "skill-audit"] == []


def test_closing_retries_incomplete_cleanup_before_python_disconnects(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-8-publish", phase="8")
    stages = _Stages(runs_dir, run_id)

    first = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)
    store.fail(
        run_id,
        first.job_id,
        first.claim_token,
        {"outcome": "failed", "detail": "one owned fixture could not be proved absent"},
    )
    retry = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)

    assert retry.wait_reason == "retry-backoff"
    due = next(job.not_before for job in store.ledger(run_id).jobs if job.job_id == first.job_id)
    store.now = lambda: due
    retry = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)

    assert retry.kind == "RUN_AGENT"
    assert retry.job_id == first.job_id
    assert retry.attempt == 2
    assert "teardown" not in stages.calls


def test_a_prearmed_run_can_close_before_phase_two_snapshot(tmp_path):
    """Phase 0 already raised the connection, so snapshot absence cannot prevent the closing stage."""
    runs_dir, run_id = _runs(tmp_path, armed=False)
    work = runs_dir / run_id / "work"
    work.mkdir(parents=True)
    write_sealed_launch(
        runs_dir, run_id, target="qa-target", scenario_type="blackbox", connection="tor")
    (work / "target-spec.json").write_text(
        json.dumps({"name": "qa-target", "scenario_type": "blackbox"}), encoding="utf-8"
    )
    _write_state(runs_dir, run_id, phase="0", audit_done=False)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    closing = engine_mod.advance(
        store,
        run_id,
        callables=stages.callables,
        facts=stages.facts,
        closing=True,
        stages=(handlers_mod.HANDLERS_BY_ID["phase-9-teardown"],),
    )

    assert closing.kind == "RUN_AGENT"
    assert closing.job_id == engine_jobs_mod.SKILL_GROWTH_JOB
    assert stages.announced == ["9"]
    assert [row["stage"] for row in closing.performed] == ["phase-9-announcement"]


def test_a_failed_required_job_keeps_the_run_from_reading_as_finished(tmp_path):
    """A failed job is not open, so the open count cannot see it — and a run whose required work failed is
    not a finished run."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="floor-1",
            purpose="check",
            phase="6",
            required=True,
            agent_contract="check",
            agent_execution_version=1,
        ),
    )
    claim = store.claim(run_id, "agent", job_id="floor-1")
    store.fail(run_id, "floor-1", claim.claim_token, {"outcome": "failed"})

    completion = store.status(run_id).completion

    assert completion.required_jobs_failed == 1
    assert completion.complete is False
    assert any("failed" in reason for reason in completion.reasons)


def test_a_claim_lost_to_a_race_is_waited_on_rather_than_ending_the_run(tmp_path):
    """`store.claim` refuses a job that is no longer pending, and reading that refusal as a blocker ends a
    run whose work is in hand."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": [{"id": "AUTHN", "status": "pending"}]})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    def claimed_by_someone_else(*_args, **_kwargs):
        return None

    store.claim_eligible = claimed_by_someone_else

    decision = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert decision.kind == "WAIT_WORK"
    assert "changed before the atomic claim" in decision.reasons[0]


def test_a_paused_run_waits_on_the_operator_hold_and_carries_on_when_it_is_lifted(tmp_path):
    """Pausing a run must suspend it, not end it.

    The dispatcher cannot claim while an operator hold stands. What it reports about that is the
    difference between a run that polls until the operator returns and a run an unattended host
    writes off: a wait outside `TRANSIENT_WAIT_REASONS` is recorded as needing authority and stops.
    """
    from dastlib.workflow.engine_models import TRANSIENT_WAIT_REASONS, DecisionKind

    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": [{"id": "AUTHN", "status": "pending"}]})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    def pause_or_resume(action, item_id=""):
        revision = store.ledger(run_id).revision
        return store.control_queue(
            run_id,
            {"action": action, "item_id": item_id, "request_id": f"{action}-{revision}",
             "expected_revision": revision, "reason": "operator investigation"},
            actor="operator",
        )

    receipt = pause_or_resume("pause")
    paused = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert paused.kind == DecisionKind.WAIT_WORK
    assert paused.wait_reason == WaitReason.OPERATOR_HOLD
    assert "operator hold" in paused.reasons[0]
    assert paused.wait_reason in TRANSIENT_WAIT_REASONS, "an unattended run polls a pause, it does not end on one"

    pause_or_resume("resume", item_id=receipt.item_id)
    resumed = _advance(store, run_id, _Stages(runs_dir, run_id))

    assert resumed.kind == DecisionKind.RUN_AGENT, "lifting the hold hands the same work straight back out"
    assert resumed.phase == paused.phase


@pytest.mark.parametrize("complete", [True, False])
def test_done_decision_does_not_publish_a_half_finalized_lifecycle(tmp_path, complete):
    """The application finalizer, not the dispatcher event adapter, owns terminal state."""
    from dastlib.cli import registry as registry_mod

    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="9", audit_done=False)
    store = _store(runs_dir)
    decision = engine_mod.Decision(
        kind="DONE", run_id=run_id, phase="9", complete=complete, reasons=("1 required item failed",)
    )

    registry_mod._record_decision(store, run_id, decision)

    state = json.loads((runs_dir / run_id / "run-state.json").read_text(encoding="utf-8"))
    assert "lifecycle" not in state
    assert "terminal_outcome" not in state
    assert store.ledger(run_id).events[-1].operation == "dispatch-decision"


















def test_the_envelope_stage_applies_to_a_run_an_integrator_is_waiting_on(tmp_path):
    """One envelope per run, assembled after the phase's report jobs. A run with nobody waiting owes none —
    and a run that owes one and did not assemble it must not read as done."""
    del tmp_path
    export = handlers_mod.HANDLERS_BY_ID["phase-8-export"]

    assert export.applies_to(StageFacts(needs_envelope=True)) is True
    assert export.applies_to(StageFacts(needs_envelope=False)) is False
    assert (
        export.check(
            RunState.model_validate({"run_id": "r"}),
            exit_status=0,
            context=StageFacts(envelope_assembled=True),
        ).ok
        is True
    )
    assert (
        export.check(
            RunState.model_validate({"run_id": "r"}),
            exit_status=0,
            context=StageFacts(envelope_assembled=False),
        ).ok
        is False
    )


def test_a_run_that_owes_an_envelope_records_coverage_in_the_assembled_artifact(tmp_path):
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    # What the gateway writes for a run it is waiting on.
    (runs_dir / run_id / "integration-context.json").write_text(
        json.dumps({"run_id": run_id, "target": "acme-web"}), encoding="utf-8"
    )
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)
    envelope = runs_dir / run_id / "generic-aist-report.json"
    stages.facts.needs_envelope = True
    stages.facts.envelope_assembled = False
    stages.callables[engine_mod.REFRESH_ARTIFACT_FACTS] = lambda target: setattr(
        target, "envelope_assembled", envelope.is_file())

    def export_findings():
        state = json.loads((runs_dir / run_id / "run-state.json").read_text(encoding="utf-8"))
        envelope.write_text(json.dumps({"coverage": state.get("coverage")}), encoding="utf-8")
        stages.facts.envelope_assembled = True

    stages.callables["export_findings"] = stages._stage("export_findings", export_findings)

    _drive(store, run_id, stages)

    published = json.loads(envelope.read_text(encoding="utf-8"))
    assert published["coverage"] == {"unit": "check", "analysed": 2}
    assert stages.calls.index("export_findings") < stages.calls.index("reindex_and_audit"), (
        "the audit's own gate reads the envelope"
    )


def test_phase_eight_records_coverage_before_it_hands_out_the_first_report(tmp_path):
    """Preserve the former business order: final verdicts → coverage → report authorship → export/audit."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    (runs_dir / run_id / "check_results.json").write_text(
        json.dumps(
            [
                {"item": "confirmed issue", "status": "vuln", "target": "qa.example", "check_id": "AUTH-1"},
            ]
        ),
        encoding="utf-8",
    )
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    for queue in ("verify", "prodval"):
        store.update_queues(run_id, {queue: QueueDelta.requested(add=["confirmed issue"], remove=())}, origin="engine")
        store.update_queues(run_id, {queue: QueueDelta.requested(add=(), remove=["confirmed issue"])}, origin="engine")
    stages = _Stages(runs_dir, run_id)

    decision = _advance(store, run_id, stages)

    assert decision.kind == "RUN_AGENT"
    assert decision.work_order.purpose == "report"
    assert stages.calls == ["record_coverage"]
    assert [row["stage"] for row in decision.performed] == ["phase-8-coverage"]


def test_the_coverage_record_is_measured_again_only_when_the_verdicts_it_counted_moved(tmp_path):
    """The record is replaced rather than appended, so a verdict a later job adds in this phase has to be
    counted. Measured again on every dispatch instead, the stage spends a handout per call for an answer
    that cannot have changed."""
    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="8", audit_done=True, coverage={"unit": "check", "analysed": 1})
    _write_plan(runs_dir, run_id, {"floor": []})
    results = pathlib.Path(run_folder.check_results_file(str(runs_dir), run_id))
    verdicts = [{"item": "login", "status": "safe", "target": "qa.example", "check_id": "AUTH-1"}]
    results.write_text(json.dumps(verdicts), encoding="utf-8")
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")

    def stages(**options):
        # The product's own refresh of the one fact this case turns on, as the dispatch takes it again.
        table = _Stages(runs_dir, run_id, **options)
        table.callables[engine_mod.REFRESH_ARTIFACT_FACTS] = lambda target: setattr(
            target, "coverage_current", facts_mod.initial(str(runs_dir), run_id).coverage_current)
        return table

    first = stages(failing={"reindex_and_audit"})
    with pytest.raises(engine_mod.StageFailed):
        _drive(store, run_id, first)
    unchanged = stages(failing={"reindex_and_audit"})
    with pytest.raises(engine_mod.StageFailed):
        _drive(store, run_id, unchanged)
    results.write_text(json.dumps([
        *verdicts, {"item": "upload", "status": "vuln", "target": "qa.example", "check_id": "UPLOAD-1"},
    ]), encoding="utf-8")
    moved = stages()
    _drive(store, run_id, moved)

    assert first.calls.count("record_coverage") == 1
    assert "record_coverage" not in unchanged.calls, "measured again although no verdict changed"
    assert moved.calls.count("record_coverage") == 1, "a verdict recorded after the record was not counted"
    assert "selftest" not in moved.calls


def test_a_run_whose_operator_never_approved_it_performs_nothing_until_he_does(tmp_path):
    """The core's own gate, raised by the engine rather than stated in a contract: an attended run stops
    before its first stage, and answering it is what lets the run proceed. A run whose approval lives in
    prose is approved by whoever read the prose."""
    runs_dir, run_id = _runs(tmp_path, gates_answered=False)
    _write_state(runs_dir, run_id, audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    stages = _Stages(runs_dir, run_id)

    blocked = _advance(store, run_id, stages, mode="attended")
    before_the_answer = list(stages.calls)
    gates_mod.record_answer(str(runs_dir), run_id, "connection", answer="direct", source="operator")
    gates_mod.record_answer(str(runs_dir), run_id, "operator-confirmation", answer="approved", source="operator")
    proceeding = _drive(store, run_id, stages, mode="attended")

    assert blocked.kind == "WAIT_GATE"
    assert blocked.gate == "connection"
    assert before_the_answer == [], "nothing runs before the approval: a stage is what touches the target"
    assert proceeding.kind == "DONE"
    assert stages.calls[0] == "selftest"


def test_a_run_being_wound_down_is_torn_down_even_though_nobody_approved_it(tmp_path):
    """A stopped run still owes the release of what it raised: waiting for an approval that never came
    would leave the operator's host on a connection this run raised."""
    runs_dir, run_id = _runs(tmp_path, gates_answered=False)
    _write_state(runs_dir, run_id, phase="9", audit_done=True)
    _write_plan(runs_dir, run_id, {"floor": []})
    store = _store(runs_dir)
    _settled_stage(store, run_id, "phase-2-selftest", phase="2")
    stages = _Stages(runs_dir, run_id)

    closing = engine_mod.advance(store, run_id, callables=stages.callables, facts=stages.facts, closing=True)

    assert closing.kind != "WAIT_GATE"
    assert closing.job_id == engine_jobs_mod.SKILL_GROWTH_JOB
    assert stages.calls == []


def test_the_decision_handed_out_carries_what_that_session_may_not_read(monkeypatch, tmp_path, capsys):
    """The launcher enforces the read boundary, but it never resolves one: it applies what the decision
    carries. Omitted here, every job launches unconfined while the scenario's contract still claims the
    boundary — a silent loss, since nothing else in the handout would look different. Resolved from the
    run's IMMUTABLE launch spec, so a spec edited mid-run cannot widen what a live session may read.
    """
    from dastlib.cli import registry as registry_mod
    from dastlib.run import driver_authority
    from dastlib.workflow import agent_input as agent_input_mod, engine as workflow_engine_mod

    runtime = _registry_runtime(tmp_path)
    runtime.settings.repos = {}
    runtime.open_connection = lambda: sqlite3.connect(runtime.layout.database_path)
    run_id = "2026-08-20_qa_deep_estate"
    _prepare_registry_run(runtime, run_id)
    run_dir = pathlib.Path(runtime.layout.runs_dir) / run_id
    write_sealed_launch(
        runtime.layout.runs_dir, run_id, target="estate", mode="unattended",
        database_path=runtime.layout.database_path)
    (run_dir / "work" / "target-spec.json").write_text(
        json.dumps({"name": "estate", "scenario_type": "network"}), encoding="utf-8"
    )
    store = registry_mod._workflow_store(runtime, writes=True)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="floor-1", purpose="custom", phase="6", agent_contract="research", agent_execution_version=1
        ),
    )
    claim = store.claim(run_id, "agent", job_id="floor-1")
    monkeypatch.setattr(
        registry_mod.workflow_engine_mod,
        "advance",
        lambda *_args, **_kwargs: workflow_engine_mod.Decision(
            kind="RUN_AGENT",
            run_id=run_id,
            phase="6",
            job_id="floor-1",
            claim_token=claim.claim_token,
            attempt=1,
            agent_contract="research",
        ),
    )
    captured = {}

    def build(**kwargs):
        captured["boundary"] = tuple(kwargs["session_read_boundary"])
        return agent_input_mod.BuiltAgentInvocation(
            agent_input='{"schema_version":1}',
            agent_profile="dast-research",
            result_schema={"type": "object"},
            snapshot_path="snapshot.json",
        )

    monkeypatch.setattr(agent_input_mod, "build_agent_invocation", build)

    lease = driver_authority.acquire(runtime.layout.project_root, run_id)
    assert lease is not None
    try:
        status = registry_mod._run_workflow_next(
            argparse.Namespace(
                run_id=run_id, target="", mode="unattended", closing=False, json=True, authority_fd=lease.fileno(),
                operation_slot_free=True,
            ),
            runtime,
        )
    finally:
        lease.close()

    assert status is None or status == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["session_read_boundary"] == [str(tmp_path / "source-target"), runtime.layout.preparation_dir]
    assert captured["boundary"] == (str(tmp_path / "source-target"), runtime.layout.preparation_dir)


def _prepared_check_invocation(
    tmp_path,
    *,
    methodology="# Exact check\n",
    boundary=(),
    target_spec=None,
    prior_tool_growth=None,
    launch_mode="",
    autonomous_policy=None,
    recovery_failure=None,
    recovery_refusals=(),
    env_rules="read-only",
    floor=None,
    job=None,
    extra_skills=None,
):
    from types import SimpleNamespace

    from dastlib.workflow import agent_input as agent_input_mod

    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "run-prepared-check"
    run_dir = runs_dir / run_id
    for relative in ("work", "snapshot", "artifacts", "plan"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    contract_path = project_root / ".claude" / "commands" / "scenario-source-driven.md"
    autonomous_path = project_root / ".claude" / "commands" / "scenario-autonomous.md"
    skill_path = project_root / ".claude" / "commands" / "checks" / "authn.md"
    depth_path = project_root / ".claude" / "commands" / "monthly-dast-phases" / "phase-6.md"
    contract_path.parent.mkdir(parents=True, exist_ok=True)
    skill_path.parent.mkdir(parents=True, exist_ok=True)
    depth_path.parent.mkdir(parents=True, exist_ok=True)
    contract_path.write_text("# Scenario authority\n", encoding="utf-8")
    autonomous_path.write_text("# Exact unattended policy\n", encoding="utf-8")
    skill_path.write_text(methodology, encoding="utf-8")
    for extra_name, extra_text in (extra_skills or {}).items():
        (skill_path.parent / f"{extra_name}.md").write_text(extra_text, encoding="utf-8")
    depth_path.write_text("# Phase 6 depth doctrine\n", encoding="utf-8")
    secret = "credential-value-that-must-not-leak"
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "target": "typed-target",
                "mode": launch_mode,
                "phase_0_prepared": True,
                "prepared": {
                    "tier": "test",
                    "stand": "qa",
                    "target_host": "https://qa.example.test",
                    "auth": {"methods": [{"id": "password", "type": "password"}]},
                },
            }
        ),
        encoding="utf-8",
    )
    if launch_mode == "unattended":
        (run_dir / "integration-context.json").write_text(
            json.dumps(
                {
                    "autonomous_policy": autonomous_policy or {},
                }
            ),
            encoding="utf-8",
        )
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps(
            {
                "tier": "test",
                "target_host": "https://qa.example.test",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "runbook.json").write_text(
        json.dumps(
            {
                "resources": [{"resource": "bookmark", "kind": "object", "status": "ready",
                               "resource_id": "fixture-17", "details": {"password": secret},
                               "created_this_run": True, "cleanup_runbook": "cleanup.md"}],
                "values": {"catalog_edition": "blue"},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "plan" / "check-plan.json").write_text(
        json.dumps(
            {
                "floor": floor
                or [
                    {
                        "id": "AUTH-1",
                        "item": "login",
                        "target": "https://qa.example.test",
                        "skill": "authn",
                        "status": "pending",
                        "origin": "required",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    error_ref = ""
    attempt = 1
    if recovery_failure is not None:
        earlier = list(recovery_refusals or [])
        attempt = len(earlier) + 2
        error_path = pathlib.Path(run_folder.workflow_result_file(str(runs_dir), run_id, "row-floor-AUTH-1"))
        error_path.parent.mkdir(parents=True, exist_ok=True)
        error_path.write_text(json.dumps(recovery_failure), encoding="utf-8")
        error_ref = str(error_path.relative_to(run_dir))
        # The store appends one row per failed attempt; the fixture stands in for those writes.
        refusal_log = pathlib.Path(run_folder.workflow_refusals_file(str(runs_dir), run_id, "row-floor-AUTH-1"))
        details = [*earlier, recovery_failure.get("detail", "")]
        refusal_log.write_text(
            "".join(
                json.dumps({"attempt": index, "detail": detail}, sort_keys=True) + "\n"
                for index, detail in enumerate(details, start=1)
            ),
            encoding="utf-8",
        )
        pathlib.Path(run_folder.activity_log_file(str(runs_dir), run_id)).write_text(
            json.dumps(
                {
                    "seq": 7,
                    "job_id": "row-floor-AUTH-1",
                    "attempt": 1,
                    "command": "curl https://qa.example.test/login",
                    "description": "Probe login",
                    "exit_code": 0,
                    "evidence_file": "evidence/auto/0007.txt",
                }
            )
            + "\n",
            encoding="utf-8",
        )
    job = job or WorkflowJob(
        job_id="row-floor-AUTH-1",
        purpose="check",
        objective="Check login",
        phase="6",
        inputs=["AUTH-1"],
        scope=["https://qa.example.test"],
        required_outputs=["verdicts:inputs"],
        plan_rows=["AUTH-1"],
        agent_contract="check",
        agent_execution_version=1,
        status="running",
        attempt=attempt,
        claim_token="claim-1",
        error_ref=error_ref,
        launch_mode=launch_mode,
        env_rules=env_rules,
    )
    if prior_tool_growth is not None:
        growth = pathlib.Path(run_folder.tool_growth_dir(str(runs_dir), run_id))
        growth.mkdir(parents=True, exist_ok=True)
        (growth / f"{job.job_id}.json").write_text(json.dumps(prior_tool_growth), encoding="utf-8")
    decision = engine_mod.Decision(
        kind="RUN_AGENT",
        run_id=run_id,
        phase="6",
        job_id=job.job_id,
        attempt=attempt,
        claim_token="claim-1",
        agent_contract="check",
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=decision,
        job=job,
        target_spec=target_spec
        or TargetSpec.from_mapping(
            {
                "name": "typed-target",
                "scenario_type": "source-driven",
            }
        ),
        runs_dir=str(runs_dir),
        project_root=str(project_root),
        scenario=SimpleNamespace(scenario_type="source-driven", contract=".claude/commands/scenario-source-driven.md"),
        session_read_boundary=boundary,
        redactor=ProjectRedactor(((secret, "credentials.fixture.password"),), ()),
    )
    return invocation, secret


_UNGROUPED_FLOOR = [
    {
        "id": "AUTH-1",
        "item": "login",
        "target": "https://qa.example.test",
        "skill": "authn",
        "status": "pending",
        "origin": "required",
    }
]
_GROUPED_FLOOR = [
    {
        "id": "AUTH-1",
        "item": "login",
        "target": "https://qa.example.test",
        "skill": "authn",
        "status": "pending",
        "work_unit": "https://qa.example.test",
    },
    {
        "id": "AUTH-2",
        "item": "session",
        "target": "https://qa.example.test",
        "skill": "authn",
        "status": "pending",
        "work_unit": "https://qa.example.test",
    },
]


@pytest.mark.parametrize(
    "floor, expected",
    [
        (_UNGROUPED_FLOOR, ["AUTH-1"]),
        (_GROUPED_FLOOR, ["AUTH-1", "AUTH-2"]),
    ],
)
def test_a_check_job_minted_from_the_plan_carries_its_rows_into_the_agent_packet(tmp_path, floor, expected):
    """An agent owes a verdict per plan row, so the packet has to name the rows the job was minted for —
    and both minted shapes must reach the same assignment: rows carrying no `work_unit` become one job per
    row, rows a scenario grouped become one job for the group.

    Minted through the production functions rather than assembled here, because a job built by hand can
    carry an address no minter produces, and the projection then passes on a shape that never reaches it.
    """
    rows = [PlanRow.model_validate(entry) for entry in floor]
    authority = GrantedAuthority(env_rules="read-only")
    minted = (
        engine_jobs_mod.plan_work_unit_job("floor", rows, authority)
        if rows[0].work_unit
        else engine_jobs_mod.plan_row_job("floor", rows[0], authority)
    )
    # Projection happens on a claimed job, and the builder refuses a decision whose identity differs.
    claimed = minted.model_copy(update={"status": "running", "attempt": 1, "claim_token": "claim-1"})

    invocation, _secret = _prepared_check_invocation(tmp_path, floor=floor, job=claimed)

    assignment = json.loads(invocation.agent_input)["prepared_context"]["exact_assignment"]
    assert [row["id"] for row in assignment["plan_rows"]] == expected


def test_an_operator_note_on_plan_bound_work_reaches_that_jobs_own_packet(tmp_path):
    """Context an operator added travels with the work it was added to.

    It sits beside the run's annotations, under the same statement that a comment expands nothing:
    the note is what a session reads, never a widening of what it may do.
    """
    bound = WorkflowJob(
        job_id="row-floor-AUTH-1",
        purpose="check",
        objective="Check login",
        operator_note="The staging tenant shares an account with the partner tenant.",
        phase="6",
        inputs=["AUTH-1"],
        scope=["https://qa.example.test"],
        required_outputs=["verdicts:inputs"],
        plan_rows=["AUTH-1"],
        agent_contract="check",
        agent_execution_version=1,
        status="running",
        attempt=1,
        claim_token="claim-1",
    )
    invocation, _secret = _prepared_check_invocation(tmp_path, job=bound)

    context = json.loads(invocation.agent_input)["prepared_context"]["operator_context"]
    assert context["job_note"] == bound.operator_note
    assert "expand scope" in context["authority"]


def test_an_agent_proposed_check_reads_the_repository_it_names_on_a_multi_repository_target(tmp_path):
    """A follow-up a check raised carries its repository, and its input binds that checkout; read as
    unnamed instead, `source_root` is refused for a target declaring two."""
    for repo in ("compute", "shared"):
        (tmp_path / "project" / "source-target" / repo / ".git").mkdir(parents=True)
    follow_up = engine_jobs_mod.agent_check_job(
        parent_job_id="row-floor-HANDLERS", objective="Is the unverified-claims branch decisive?",
        skill="authn", scope=["https://qa.example.test"], inputs=["shared http/jwt.go"], repository="shared",
    ).model_copy(update={"job_id": "agent-follow-up", "status": "running", "attempt": 1, "claim_token": "claim-1"})

    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        methodology="---\nname: authn\narguments: [target_url, source_root]\n---\nrg -n x \"$source_root\"\n",
        target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "source-driven", "sources": [
            {"repo": "compute", "path": "handler", "role": "backend"},
            {"repo": "shared", "path": "nx", "role": "authorization library"},
        ]}),
        job=follow_up,
    )

    assert str(tmp_path / "project" / "source-target" / "shared") in invocation.agent_input
    assert json.loads(invocation.agent_input)["target"]["source_repositories"] == ["compute", "shared"]


def test_prepared_check_packet_is_typed_fixture_complete_and_secret_free(tmp_path):
    invocation, secret = _prepared_check_invocation(tmp_path)

    packet = json.loads(invocation.agent_input)
    assert packet["prepared_context"]["exact_assignment"]["plan_rows"][0]["id"] == "AUTH-1"
    prepared = packet["prepared_context"]["prepared_resources"]
    assert prepared["resources"][0]["resource_id"] == "fixture-17"
    assert prepared["values"] == {"catalog_edition": "blue"}
    assert "cleanup_runbook" not in prepared["resources"][0], "a check acts on no cleanup field"
    # A check's methodology reaches its session as an invocation the runtime expands, so the packet
    # carries the line and not a second copy of the skill's text.
    assert packet["methodology"] == {}
    assert packet["methodology_invocation"] == ["/checks:authn"]
    assert secret not in invocation.agent_input
    assert secret not in pathlib.Path(invocation.snapshot_path).read_text(encoding="utf-8")
    assert packet["identity"]["input_digest"].startswith("sha256:")
    model_objects = []

    def collect(value):
        if isinstance(value, dict):
            if value.get("type") == "object" and isinstance(value.get("properties"), dict):
                model_objects.append(value)
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(invocation.result_schema)
    assert model_objects
    assert all(row.get("additionalProperties") is False for row in model_objects)


def _channel_for(tmp_path, job_id, payload):
    """Write the channel record registration would have left for this job, without touching the network."""
    from dastlib import oob as oob_mod

    runs_dir = str(tmp_path / "project" / "runs")
    path = pathlib.Path(oob_mod.channel_file(oob_mod.ChannelAddress(runs_dir, "run-prepared-check", job_id)))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


_PREPARED_CHECK_JOB = "row-floor-AUTH-1"
_BOUND = {
    "domain": "abc123def456ghi789jkl.oast.example",
    "correlation_id": "abc123def456ghi789jk",
    "bound_at": "2026-09-10T09:00:00",
    "status": "bound",
    "detail": "registered",
}


def test_a_check_receives_its_own_callback_host_without_performing_any_setup(tmp_path):
    """The host is in the packet, so a blind check spends no turn registering a channel of its own — and
    the host is this job's, so no callback of another job can be read as its evidence."""
    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)

    invocation, _secret = _prepared_check_invocation(tmp_path)

    callback = json.loads(invocation.agent_input)["prepared_context"]["callback"]
    assert callback["status"] == "bound"
    assert callback["host"] == _BOUND["domain"]


_DECLARING_SKILL = """---
name: authn
arguments: [target_url, target_host, oob_host]
---
curl -sk "$target_url/login" -H "Host: $target_host" -d "u=http://$oob_host/x"
"""


def test_a_checks_declared_values_reach_its_payloads_through_the_invocation(tmp_path):
    """The values a skill declares are substituted by the runtime, not by the agent's good faith.

    The session's message opens with the line, because the runtime expands a slash command only there —
    so this asserts the delivery and not just the composition.
    """
    from dastlib.scan_launch import build_job_input

    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)

    invocation, _secret = _prepared_check_invocation(tmp_path, methodology=_DECLARING_SKILL)

    line = f"/checks:authn https://qa.example.test qa.example.test {_BOUND['domain']}"
    assert json.loads(invocation.agent_input)["methodology_invocation"] == [line]
    assert build_job_input(invocation.agent_input).startswith(line + "\n\n")


def test_a_target_that_carries_a_base_path_keeps_it_in_the_url_the_payloads_build(tmp_path):
    """A path in an asset's address is part of the resolved target, so the API is the surface under test.

    Reduced to an origin, `"$target_url/users"` would address the site root, and the 404 there would be
    recorded as a negative result about an endpoint that was never reached.
    """
    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)
    floor = [
        {
            "id": "AUTH-1",
            "item": "login",
            "target": "https://qa.example.test/partners/api",
            "skill": "authn",
            "status": "pending",
            "origin": "required",
        }
    ]

    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        floor=floor,
        methodology="---\nname: authn\narguments: [target_url, target_host]\n---\n"
        'curl "$target_url/users" -H "Host: $target_host"\n',
    )

    assert json.loads(invocation.agent_input)["methodology_invocation"] == [
        "/checks:authn https://qa.example.test/partners/api qa.example.test"
    ]


def test_an_ipv6_asset_yields_a_host_the_bare_tools_can_take_and_a_url_they_can_fetch(tmp_path):
    """A network scenario tests raw addresses, and IPv6 is where the two shapes genuinely differ.

    `target_url` needs the brackets, because that is what separates the address from the port in a URL.
    `target_host` must not have them: `openssl s_client -connect`, `dig` and `nmap` all take the bare
    address, and a bracketed one reaches nothing. Splitting on the last colon — which is what this
    replaced — returned `1` from `[::1]:8443`, so every payload addressed a host that does not exist.
    """
    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)
    floor = [
        {
            "id": "AUTH-1",
            "item": "login",
            "target": "https://[2001:db8::1]:8443/api",
            "skill": "authn",
            "status": "pending",
            "origin": "required",
        }
    ]

    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        floor=floor,
        methodology="---\nname: authn\narguments: [target_url, target_host]\n---\n"
        'curl "$target_url/users"; dig +short "$target_host"\n',
    )

    assert json.loads(invocation.agent_input)["methodology_invocation"] == [
        "/checks:authn https://[2001:db8::1]:8443/api 2001:db8::1"
    ]


def test_the_two_principals_a_check_compares_are_the_ones_the_spec_declared(tmp_path):
    """The positive half of privilege-by-declaration, which is the half that decides a verdict.

    `idor` concludes from a difference between two principals: `$account_low` must be the one that
    should NOT reach the object. Bound by list position — as it was — most specs in this tree list the
    administrator first, so the check would have probed AS the administrator and read every legitimate
    admin read as a cross-privilege violation. Asserting the refusal is not enough; what matters is
    that the declared low key lands in the low position whatever order the rows arrive in.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = (
        "---\nname: bola\narguments: [target_url, account_low, account_high]\n---\n"
        'curl "$target_url/o/1" -H "Cookie: $account_low"\n'
    )
    # The high key sorts BEFORE the low one, so the expected order is the declared privilege order and
    # not also the alphabetical one — a binding that sorted by name would pass the other way round.
    admin_first = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        accounts=[{"key": "admin@qa", "privilege": "high"}, {"key": "primary@qa", "privilege": "low"}],
    )
    low_first = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        accounts=[{"key": "primary@qa", "privilege": "low"}, {"key": "admin@qa", "privilege": "high"}],
    )

    expected = "/checks:bola https://qa.example.test primary@qa admin@qa"
    assert skill_arguments_mod.invocation("bola", skill, admin_first) == expected
    assert skill_arguments_mod.invocation("bola", skill, low_first) == expected


def test_an_optional_name_reaches_the_body_because_it_is_declared_where_the_runtime_reads(tmp_path):
    """`arguments:` is the field the runtime substitutes from, so an optional name belongs in it too.

    Named only under `optional_arguments:`, the value still leaves on the line in its position but has
    no name to bind to, and the body receives `$listener_host` spelled as written — which a shell then
    expands to nothing, so the branch that tests for an empty string never fires and a live command
    sends the variable's name. Declaring it in both is what makes the empty value arrive as an empty
    string; the marker keeps it from refusing the job.

    What this asserts is the engine's half — the line it emits and the declaration it refuses. That the
    RUNTIME then substitutes a declared name is measured by invoking a real skill, not assertable here,
    because the substituting half is outside this process.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    values = skill_arguments_mod.run_values(
        target="https://qa.example.test", callback={}, operator={"listener_host": ""}
    )
    declared_in_both = (
        "---\nname: rce\narguments: [target_url, listener_host]\n"
        'optional_arguments: [listener_host]\n---\nnc "$listener_host" 4444\n'
    )

    # The optional binds nothing, so it is emitted empty — and it holds its position rather than
    # vanishing, which is what keeps every later argument bound to the name it was declared under.
    assert skill_arguments_mod.invocation("rce", declared_in_both, values) == ('/checks:rce https://qa.example.test ""')
    # It is not a reason to settle the row: one absent listener does not withhold the whole check.
    assert skill_arguments_mod.unsatisfiable_at_plan(declared_in_both, values) == ""

    # …and the same holds for a PLAN-TIME-decided name, which is the case the checks actually rely on:
    # `account_low` settles a row when required, so the optional marker is what keeps a spec declaring
    # no identities from losing that check's unauthenticated halves entirely.
    optional_account = (
        "---\nname: crypto-tls\narguments: [target_url, account_low]\n"
        'optional_arguments: [account_low]\n---\ncurl "$target_url"\n'
    )
    no_identities = skill_arguments_mod.run_values(target="https://qa.example.test", callback={}, accounts=())
    assert skill_arguments_mod.unsatisfiable_at_plan(optional_account, no_identities) == ""
    assert skill_arguments_mod.invocation("crypto-tls", optional_account, no_identities) == (
        '/checks:crypto-tls https://qa.example.test ""'
    )

    required_account = '---\nname: crypto-tls\narguments: [target_url, account_low]\n---\ncurl "$target_url"\n'
    assert "account_low" in skill_arguments_mod.unsatisfiable_at_plan(required_account, no_identities)

    marked_only = (
        '---\nname: rce\narguments: [target_url]\noptional_arguments: [listener_host]\n---\nnc "$listener_host" 4444\n'
    )
    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation("rce", marked_only, values)
    assert "listener_host" in str(refusal.value)


def test_a_federation_check_is_handed_the_identity_provider_the_organisation_runs(tmp_path):
    """A check that attacks an assertion needs an issuer whose assertions it authors, which is one fact
    per organisation — so it arrives bound, the way the listener and the responder do.

    Without the binding the name has no source and the job is refused outright, so a federation check
    could only reach a provider by carrying a literal that nothing substitutes: it would address a host
    this estate does not run, the target would never be asked, and the check would read its own silence
    as the target being safe.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = (
        "---\nname: saml-xml-sig\narguments: [target_url, idp_host, idp_realm]\n"
        "optional_arguments: [idp_host, idp_realm]\n---\n"
        'curl "https://$idp_host/realms/$idp_realm/protocol/saml/descriptor"\n'
    )
    running_one = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        operator={"idp_host": "idp.example.net:9443", "idp_realm": "fixture"},
    )

    assert skill_arguments_mod.invocation("saml-xml-sig", skill, running_one) == (
        "/checks:saml-xml-sig https://qa.example.test idp.example.net:9443 fixture"
    )

    # An organisation that runs none leaves the branches needing a signed assertion to settle
    # inconclusive, and the rest of the check still runs — so the row is not withheld.
    running_none = skill_arguments_mod.run_values(target="https://qa.example.test", callback={}, operator={})
    assert skill_arguments_mod.unsatisfiable_at_plan(skill, running_none) == ""
    assert skill_arguments_mod.invocation("saml-xml-sig", skill, running_none) == (
        '/checks:saml-xml-sig https://qa.example.test "" ""'
    )


def test_a_mixed_check_may_mark_its_channel_optional_and_a_blind_one_still_settles(tmp_path):
    """A check with a channel-independent floor may mark its callback optional; a blind check may not skip it.

    Marking `oob_host`/`serve_host` optional is the check's assertion that it has a proof needing no
    callback — the same thing `optional_arguments` says for a listener. So on a run with no channel the
    row is performable: the floor runs and the callback branch degrades to an `inconclusive` lead. The
    false-`safe` this once guarded against is refused at verdict time instead (a `safe` resting on a
    callback that could not have arrived, oob-callback.md's recording rule), conditioned on the job having
    reached its channel — so the plan-time settle no longer has to withhold the whole row to prevent it.
    A check that declares the channel REQUIRED has no floor, so no channel still settles it cannot-perform.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    no_channel = skill_arguments_mod.run_values(target="https://qa.example.test", callback={})
    for channel in ("oob_host", "serve_host"):
        floor = (
            f"---\nname: clickjacking\narguments: [target_url, {channel}]\n"
            f'optional_arguments: [{channel}]\n---\ncurl -sI "$target_url"; curl "${channel}"\n'
        )
        # Accepted, not refused: the optional callback binds empty and the invocation still forms.
        assert skill_arguments_mod.invocation("clickjacking", floor, no_channel).startswith(
            "/checks:clickjacking https://qa.example.test"
        )
        # Performable at plan time — the floor is what runs when the run has no channel.
        assert skill_arguments_mod.unsatisfiable_at_plan(floor, no_channel) == ""

    # Required, the same declaration on a blind check with no floor still settles cannot-perform.
    blind = '---\nname: ssrf\narguments: [target_url, oob_host]\n---\ncurl "$target_url/f?u=http://$oob_host/s"\n'
    assert "oob_host" in skill_arguments_mod.unsatisfiable_at_plan(blind, no_channel)


def test_two_accounts_declaring_one_privilege_refuse_rather_than_let_order_decide(tmp_path):
    """Which principal a check probes as is the spec's statement, never a position.

    Selecting the FIRST row that declares the privilege puts list order back in charge of exactly the
    decision `privilege:` exists to take out of it — and a check that probes as the wrong principal
    reads every legitimate access as a violation, or every violation as legitimate. Several accounts of
    one privilege bind the one the spec marks `primary`, whatever their order; two marked primary refuse.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = (
        '---\nname: bola\narguments: [target_url, account_low]\n---\ncurl "$target_url/o/1" -H "Cookie: $account_low"\n'
    )
    reader = {"key": "reader@qa", "privilege": "low", "primary": True}
    restricted = {"key": "restricted@qa", "privilege": "low"}
    for rows in ([reader, restricted], [restricted, reader]):
        declared = skill_arguments_mod.run_values(target="https://qa.example.test", callback={}, accounts=rows)
        assert skill_arguments_mod.invocation("bola", skill, declared) == \
            "/checks:bola https://qa.example.test reader@qa"

    ambiguous = skill_arguments_mod.run_values(
        target="https://qa.example.test", callback={}, accounts=[reader, {**restricted, "primary": True}]
    )

    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation("bola", skill, ambiguous)

    assert "reader@qa" in str(refusal.value) and "restricted@qa" in str(refusal.value)


def test_a_check_reading_source_receives_the_clone_and_a_run_without_one_is_refused(tmp_path):
    """A source check that greps a path which is not there finds nothing and reports `safe`.

    So the absence has to stop the job by name instead of reaching the check as an empty string.
    """
    from dastlib import layout as layout_mod
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n 'eval\\(' \"$source_root\"\n"
    clone = tmp_path / "source-target" / "product"
    (clone / ".git").mkdir(parents=True)

    held = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        source_checkouts=layout_mod.target_source_checkouts(str(tmp_path), {}, ["product"]),
    )
    assert skill_arguments_mod.invocation("source-review", skill, held).endswith(str(clone))

    (clone / ".git").rmdir()
    absent = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        source_checkouts=layout_mod.target_source_checkouts(str(tmp_path), {}, ["product"]),
    )
    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation("source-review", skill, absent)
    assert "source_root" in str(refusal.value)
    assert skill_arguments_mod.unsatisfiable_at_plan(skill, absent)


def test_a_spec_naming_two_repositories_refuses_rather_than_reading_half_the_product(tmp_path):
    """Which source a check reads is the spec's statement, never which clone happens to be synced.

    Keying the refusal on clones PRESENT accepts a two-repository spec with one clone, binds it
    silently, and the check then reports `safe` about the half it never opened.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n 'eval\\(' \"$source_root\"\n"
    one_synced = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        source_checkouts={"frontend": str(tmp_path / "frontend"), "backend": ""},
    )

    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation("source-review", skill, one_synced)

    assert "frontend" in str(refusal.value) and "backend" in str(refusal.value)


def test_a_repos_value_pointing_outside_the_sources_root_kills_one_job_not_the_run(tmp_path):
    """A `repos:` value that climbs out of the sources root is a spec defect, not a run-ending fault.

    Raised raw it escapes the packet builder's caller, which fails the run with the job still claimed —
    every other check on the target dies for one target's typo. Converted, one job fails and the rest run.
    """
    from dastlib import layout as layout_mod
    from dastlib.run import plan_values as plan_values_mod

    spec = TargetSpec.from_mapping(
        {"name": "t", "repos": {"product": "../elsewhere"},
         "sources": [{"repo": "product", "path": ".", "role": "primary"}]}
    )
    projection = types.SimpleNamespace(
        instance_root=str(tmp_path), target_spec=spec, boundary=agent_input_context_mod._normal_boundary(())
    )

    # The layer that decides it still says so plainly, so the cause survives for whoever reads the log.
    with pytest.raises(layout_mod.SourceLocationRefused):
        agent_input_context_mod._readable_source_checkouts(projection, job_id="source-check")

    # And plan build answers with values rather than raising, so one bad `repos:` settles the rows that
    # read source instead of ending the plan for every row on the target.
    runs_dir = str(tmp_path / "runs")
    (tmp_path / "runs" / "run-repos-defect").mkdir(parents=True)
    values = plan_values_mod.plan_time_values(
        runs_dir, "run-repos-defect",
        types.SimpleNamespace(project_root=str(tmp_path), instance_root=str(tmp_path)), spec
    )
    assert values.source_checkouts == {}


def test_a_scenario_forbidden_to_read_source_is_refused_rather_than_handed_a_masked_path(tmp_path):
    """The black-box and network scenarios deny the sources root, and a clone can still be on disk.

    Binding the path anyway hands the job a directory its own session cannot open: the check greps
    nothing, and nothing read is the same shape as nothing wrong — a `safe` about code never opened.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    clone = tmp_path / "source-target" / "product"
    (clone / ".git").mkdir(parents=True)
    spec = TargetSpec.from_mapping(
        {"name": "t", "repos": {}, "sources": [{"repo": "product", "path": ".", "role": "primary"}]}
    )
    skill = "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n 'eval\\(' \"$source_root\"\n"

    permitted = types.SimpleNamespace(
        instance_root=str(tmp_path), target_spec=spec, boundary=agent_input_context_mod._normal_boundary(())
    )
    assert agent_input_context_mod._readable_source_checkouts(permitted, job_id="source-check") == {
        "product": str(clone),
    }

    # The same run, under a scenario whose read boundary IS the sources root.
    denied = types.SimpleNamespace(
        instance_root=str(tmp_path),
        target_spec=spec,
        boundary=agent_input_context_mod._normal_boundary((str(tmp_path / "source-target"),)),
    )
    masked = agent_input_context_mod._readable_source_checkouts(denied, job_id="source-check")
    assert masked == {"product": ""}

    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation(
            "source-review",
            skill,
            skill_arguments_mod.run_values(target="https://qa.example.test", callback={}, source_checkouts=masked),
        )
    assert "source_root" in str(refusal.value)


def test_a_check_fuzzing_from_a_wordlist_receives_a_directory_it_can_open(tmp_path):
    """A fuzzer handed a wordlist that is not there fuzzes nothing and exits 0.

    That is a `safe` about a surface the run never probed, so an absent directory refuses the job.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = (
        "---\nname: 403bypass\narguments: [target_url, dictionaries_dir]\n---\n"
        'ffuf -w "$dictionaries_dir/403_bypass.txt" -u "$target_url"\n'
    )
    (tmp_path / ".claude" / "dictionaries").mkdir(parents=True)
    (tmp_path / ".claude" / "dictionaries" / "403_bypass.txt").write_text("/.;/\n", encoding="utf-8")

    held = skill_arguments_mod.run_values(target="https://qa.example.test", callback={}, project_root=str(tmp_path))
    bound = skill_arguments_mod.invocation("403bypass", skill, held).split()[-1]
    assert pathlib.Path(bound).is_absolute()
    assert (pathlib.Path(bound) / "403_bypass.txt").read_text(encoding="utf-8")

    elsewhere = skill_arguments_mod.run_values(
        target="https://qa.example.test", callback={}, project_root=str(tmp_path / "no-such-tree")
    )
    with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
        skill_arguments_mod.invocation("403bypass", skill, elsewhere)
    assert "dictionaries_dir" in str(refusal.value)


def test_a_value_that_would_rebind_the_arguments_after_it_is_refused(tmp_path):
    """The invocation line is one line of positional values, so a value that re-opens the quoting
    silently shifts every argument after it — the check then addresses one thing while reporting on
    another. Built and parsed back, a value that does not survive the round trip refuses the job.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    skill = '---\nname: authn\narguments: [target_url, target_host]\n---\ncurl "$target_url"\n'
    for hostile in (
        'https://qa.example.test/a"; id; echo "',
        "https://qa.example.test/a\\",
        "https://qa.example.test/a\rb",
    ):
        values = skill_arguments_mod.run_values(target=hostile, callback={})
        with pytest.raises(skill_arguments_mod.SkillArgumentError) as refusal:
            skill_arguments_mod.invocation("authn", skill, values)
        assert "do not survive" in str(refusal.value)
    # A space is carried, not refused: a work dir under a path with one is ordinary.
    spaced = skill_arguments_mod.run_values(target="https://qa.example.test/a b", callback={})
    assert skill_arguments_mod.invocation("authn", skill, spaced) == (
        '/checks:authn "https://qa.example.test/a b" qa.example.test'
    )


def test_a_bare_network_asset_binds_both_shapes_and_prose_binds_neither(tmp_path):
    """A network row's asset is a bare host, a `host:port` or a raw address — not a URL.

    That is the highest-volume shape in this system (`network_floor_rows` puts the asset string
    straight into the row), and each of these was getting a wrong answer from a parse written beside
    the repository's own normaliser: a bare IPv6 literal read as host `2001` with `db8::1` for a port,
    a trailing dot kept, and — the one that reaches a verdict — a drained backlog lead's prose `scope`
    accepted as a hostname, quoted because it held spaces, and addressed by every payload in the check.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    assert skill_arguments_mod.target_shapes("10.0.0.5:8080") == ("10.0.0.5", "https://10.0.0.5:8080")
    assert skill_arguments_mod.target_shapes("HOST.Example.TEST") == ("host.example.test", "https://HOST.Example.TEST")
    assert skill_arguments_mod.target_shapes("example.test.") == ("example.test", "https://example.test.")
    # Brackets on both sides of the pair: `dig` cannot take them, an authority cannot omit them.
    assert skill_arguments_mod.target_shapes("2001:db8::1") == ("2001:db8::1", "https://[2001:db8::1]")
    # Prose binds nothing, so the argument is unbindable and the job is refused by name rather than
    # dispatched against a hostname that does not exist.
    assert skill_arguments_mod.target_shapes("ownership comparison across toy readers and bookmarks") == ("", "")


def test_a_check_that_writes_files_is_handed_a_directory_that_already_exists(tmp_path):
    """A crafted upload or a tool's output is what a finding cites, so it has to survive the run.

    The engine creates the directory rather than leaving the check to `mkdir` it: a check that makes
    its own can also carry on without one — the mkdir fails, the redirection still writes somewhere,
    and the artifact the verdict cites sits where nothing collects it. Under the run folder, because
    that is the tree the durability push and the report both read; `/tmp` is in neither.
    """
    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)

    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        methodology="---\nname: authn\narguments: [target_url, work_dir]\n---\n"
        'curl "$target_url/users" -o "$work_dir/users.json"\n',
    )

    (line,) = json.loads(invocation.agent_input)["methodology_invocation"]
    bound_work_dir = pathlib.Path(line.split()[-1])
    assert bound_work_dir.is_dir(), f"{bound_work_dir} must exist before the check runs"
    # Under the run folder, and per job: two jobs of one run writing the same filename would
    # otherwise overwrite each other's evidence.
    assert _PREPARED_CHECK_JOB in bound_work_dir.parts
    assert bound_work_dir.is_relative_to(tmp_path)


def test_a_work_unit_job_carrying_several_skills_gets_one_invocation_for_each(tmp_path):
    """A network work unit is every skill for one asset, in one job, sharing its recon and auth context.

    One line binds one skill's arguments — stacking them on a single line makes the first skill bind the
    next command's name as its own first value — so the job carries one line per skill. Built through
    the real minter, because a job assembled by hand can carry a shape no minter produces, which is how
    this went unnoticed: the older grouped fixture repeated ONE skill.
    """
    from dastlib.scan_launch import build_job_input

    unit = "https://qa.example.test"
    floor = [
        {"id": "AUTH-1", "item": "login", "target": unit, "skill": "authn", "status": "pending", "work_unit": unit},
        {"id": "SEC-1", "item": "secrets", "target": unit, "skill": "leaks", "status": "pending", "work_unit": unit},
    ]
    rows = [PlanRow.model_validate(entry) for entry in floor]
    minted = engine_jobs_mod.plan_work_unit_job(
        "floor",
        rows,
        GrantedAuthority(env_rules="read-only"),
    )
    _channel_for(tmp_path, minted.job_id, _BOUND)
    claimed = minted.model_copy(update={"status": "running", "attempt": 1, "claim_token": "claim-1"})

    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        floor=floor,
        job=claimed,
        methodology='---\nname: authn\narguments: [target_url]\n---\ncurl "$target_url/login"\n',
        extra_skills={
            "leaks": "---\nname: leaks\narguments: [target_url, oob_host]\n---\n"
            'curl "$target_url/x?u=http://$oob_host/l"\n'
        },
    )

    lines = json.loads(invocation.agent_input)["methodology_invocation"]
    assert lines == [
        "/checks:authn https://qa.example.test",
        f"/checks:leaks https://qa.example.test {_BOUND['domain']}",
    ]
    assert build_job_input(invocation.agent_input).startswith("\n".join(lines) + "\n\n")


def test_a_blind_check_is_refused_rather_than_addressed_at_a_host_that_does_not_exist(tmp_path):
    """An unbound argument expands to an empty string, so the payload would reach nothing and the check
    would read the silence as the target being safe. The job is refused with the argument named."""
    from dastlib.workflow import agent_input as agent_input_mod

    _channel_for(
        tmp_path,
        _PREPARED_CHECK_JOB,
        dict(_BOUND, status="unavailable", domain="", detail="the probe could not register"),
    )

    with pytest.raises(agent_input_mod.AgentInputBuildError) as refusal:
        _prepared_check_invocation(tmp_path, methodology=_DECLARING_SKILL)

    assert "oob_host" in str(refusal.value)


def test_the_plan_settles_rows_this_run_cannot_perform_and_still_tests_the_rest(tmp_path):
    """One blind row must not take its asset's sighted checks down with it.

    A work-unit job carries every skill for one asset, and the packet builder refuses the whole job when
    one of its skills declares a value the run cannot supply. So when Phase 0 found no channel at all,
    the plan settles the blind rows first: the asset's remaining checks are minted and run, and the
    settled row is visible in triage with the channel as its gating artifact.
    """
    from dastlib import oob as oob_mod
    from dastlib.domain import plan_models as plan_models_mod
    from dastlib.run import plan_state as plan_state_mod, plan_values as plan_values_mod

    runs_dir = str(tmp_path / "project" / "runs")
    _channel_for(
        tmp_path,
        oob_mod.PROBE_JOB_ID,
        dict(_BOUND, status="unavailable", domain="", detail="the probe could not register"),
    )

    unit = "https://qa.example.test"
    rows = [
        PlanRow.model_validate(entry)
        for entry in [
            {"id": "AUTH-1", "item": "login", "target": unit, "skill": "authn", "status": "pending", "work_unit": unit},
            {
                "id": "SSRF-1",
                "item": "blind ssrf",
                "target": unit,
                "skill": "ssrf",
                "status": "pending",
                "work_unit": unit,
            },
            {
                "id": "IDOR-1",
                "item": "cross-tenant read",
                "target": unit,
                "skill": "bola",
                "status": "pending",
                "work_unit": unit,
            },
            {
                "id": "APK-1",
                "item": "static analysis",
                "target": unit,
                "skill": "apkscan",
                "status": "pending",
                "work_unit": unit,
            },
        ]
    ]
    skills = {name: tmp_path / f"{name}.md" for name in ("authn", "ssrf", "bola", "apkscan")}
    skills["authn"].write_text(
        '---\nname: authn\narguments: [target_url]\n---\ncurl "$target_url/login"\n', encoding="utf-8"
    )
    skills["ssrf"].write_text(
        '---\nname: ssrf\narguments: [target_url, oob_host]\n---\ncurl "$target_url/f?u=http://$oob_host/s"\n',
        encoding="utf-8",
    )
    # Two principals, on a run whose spec declares neither privilege — the same shape as the blind row
    # and, before this was one mechanism, the case that reached the packet builder as a dead job.
    skills["bola"].write_text(
        "---\nname: bola\narguments: [target_url, account_low, account_high]\n---\n"
        'curl "$target_url/o/1" -H "Cookie: $account_low"\n',
        encoding="utf-8",
    )
    # A fixture the setup runbook has not built YET. Empty here means "not built", never "never", so
    # this row must survive the plan — settling it would cancel the work the runbook is about to enable.
    skills["apkscan"].write_text(
        '---\nname: apkscan\narguments: [apk_path]\n---\napktool d "$apk_path"\n', encoding="utf-8"
    )
    groups = [rows]

    settled = plan_state_mod._settle_rows_this_run_cannot_perform(
        runs_dir,
        "run-prepared-check",
        groups,
        check_skill_path=lambda skill: str(skills[skill]) if skill in skills else "",
        plan_values=plan_values_mod.plan_time_values(
            runs_dir,
            "run-prepared-check",
            types.SimpleNamespace(project_root=str(tmp_path), instance_root=str(tmp_path)),
            # A spec naming no repository: this scenario settles rows on the callback and the
            # identities, and a target with source of its own would settle them for a second reason.
            TargetSpec.from_mapping({"name": "t", "repos": {}, "sources": []}),
        ),
    )

    assert settled == 2
    assert [(row.skill, row.status) for row in groups[0]] == [
        ("authn", "pending"),
        ("ssrf", plan_models_mod.PlanRowStatus.CANNOT_PERFORM),
        ("bola", plan_models_mod.PlanRowStatus.CANNOT_PERFORM),
        ("apkscan", "pending"),
    ]
    # The rationale names the argument and where the operator sets it, not just that something failed.
    assert "`oob_host`" in groups[0][1].rationale
    assert "`account_low`" in groups[0][2].rationale and "privilege: low" in groups[0][2].rationale

    still_pending = [row for row in groups[0] if row.status == "pending"]
    minted = engine_jobs_mod.plan_work_unit_job(
        "floor",
        still_pending,
        GrantedAuthority(env_rules="read-only"),
    )
    # Neither unperformable row is in the job, which is what leaves the job buildable: a packet carrying
    # one would be refused whole, and the checks this run CAN perform would never run. The fixture row
    # is still there, because the runbook that produces its value has not run yet.
    assert minted.plan_rows == ["AUTH-1", "APK-1"]


def test_a_row_naming_a_skill_that_is_not_a_check_is_settled_in_the_plan(tmp_path):
    """A plan row's skill is invoked as `/checks:<name>`, so a name the check namespace does not hold
    can never be run — and the planner is where that is decided.

    The planner validating against every skill under `.claude/commands/**` accepts a REFERENCE skill,
    which then reaches the packet builder as a job whose methodology cannot be read. The row must settle
    here instead, carrying the reason, so the run spends nothing on it.
    """
    from dastlib.domain import plan_models as plan_models_mod

    runs_dir = str(tmp_path / "project" / "runs")
    unit = "https://qa.example.test"
    rows = [
        PlanRow.model_validate(entry)
        for entry in [
            {"id": "AUTH-1", "item": "login", "target": unit, "skill": "authn", "status": "pending", "work_unit": unit},
            {
                "id": "CVE-1",
                "item": "cve sweep",
                "target": unit,
                "skill": "a-reference-skill",
                "status": "pending",
                "work_unit": unit,
            },
            {
                "id": "TORN-1",
                "item": "torn front matter",
                "target": unit,
                "skill": "torn",
                "status": "pending",
                "work_unit": unit,
            },
        ]
    ]
    authn = tmp_path / "authn.md"
    authn.write_text('---\nname: authn\narguments: [target_url]\n---\ncurl "$target_url/login"\n', encoding="utf-8")
    # A check whose front matter cannot be parsed is a different case, and it must NOT settle here:
    # one unreadable skill would otherwise end the whole plan build, and the packet builder refuses
    # that job by name if it is ever minted.
    torn = tmp_path / "torn.md"
    torn.write_text("---\nname: torn\narguments: [oops\n---\ncurl x\n", encoding="utf-8")
    skills = {"authn": authn, "torn": torn}

    settled, minted = _settle_then_mint(
        tmp_path, runs_dir, rows,
        # The reference skill exists as a file somewhere; it is not a CHECK, which is what this resolver
        # answers and what the packet builder resolves by.
        check_skill_path=lambda skill: str(skills[skill]) if skill in skills else "",
    )

    assert settled == 1
    assert [(row.skill, row.status) for row in rows] == [
        ("authn", "pending"),
        ("a-reference-skill", plan_models_mod.PlanRowStatus.CANNOT_PERFORM),
        ("torn", "pending"),
    ]
    # The consequence, not the wording: the settled row is absent from the job the run mints, so the
    # packet that used to be refused — taking this asset's performable checks with it — is never built.
    # Through the production minting path, not a filter the test re-derives: `_mint_plan_jobs` is what
    # decides which rows become work, so a minting that stopped honouring settled statuses has to fail
    # here rather than pass because the test excluded the row itself.
    assert minted == ["AUTH-1", "TORN-1"]
    # The rationale is the operator-facing half of the same outcome: it names the invocation that
    # cannot be formed, which is what lets the spec row be corrected without reading engine code.
    assert "/checks:a-reference-skill" in rows[1].rationale


def _settle_then_mint(tmp_path, runs_dir, rows, *, check_skill_path):
    """Settle one group of plan rows, publish them, and return `(settled count, minted plan rows)`.

    The arrangement two cases share: a settler call over a hand-built project root, then the production
    minting path over the plan those rows were settled into, which is what shows a settled row costs its
    work unit nothing.
    """
    from dastlib.run import plan_state as plan_state_mod, plan_values as plan_values_mod

    groups = [rows]
    settled = plan_state_mod._settle_rows_this_run_cannot_perform(
        runs_dir,
        "run-prepared-check",
        groups,
        check_skill_path=check_skill_path,
        plan_values=plan_values_mod.plan_time_values(
            runs_dir,
            "run-prepared-check",
            types.SimpleNamespace(project_root=str(tmp_path), instance_root=str(tmp_path)),
            # A spec naming no repository: this scenario settles rows on the callback and the
            # identities, and a target with source of its own would settle them for a second reason.
            TargetSpec.from_mapping({"name": "t", "repos": {}, "sources": []}),
        ),
    )
    plan_dir = pathlib.Path(runs_dir) / "run-prepared-check" / "plan"
    plan_dir.mkdir(parents=True, exist_ok=True)
    (plan_dir / "check-plan.json").write_text(
        json.dumps({
            "version": 1,
            "run_id": "run-prepared-check",
            "floor": [row.model_dump(by_alias=True, exclude_unset=True) for row in groups[0]],
        }),
        encoding="utf-8",
    )
    store = _store(runs_dir)
    _settled_stage(store, "run-prepared-check", "phase-4-plan-build", phase="4")
    engine_mod._mint_plan_jobs(store, "run-prepared-check", "6")
    minted = [job for job in store.ledger("run-prepared-check").jobs if job.plan_rows]
    return settled, sorted(row for job in minted for row in job.plan_rows)


def test_a_row_naming_no_check_at_all_is_settled_in_the_plan(tmp_path):
    """The settler is where a pending row is proved performable, so a row naming NO check belongs to it.

    A blank skill is the most unperformable row there is: minted as a required job, the packet builder
    refuses it for naming no methodology and the whole work unit loses its verdicts, so the settler must
    answer for it.
    """
    from dastlib.domain import plan_models as plan_models_mod

    runs_dir = str(tmp_path / "project" / "runs")
    unit = "https://qa.example.test"
    rows = [
        PlanRow.model_validate(entry)
        for entry in [
            {"id": "AUTH-1", "item": "login", "target": unit, "skill": "authn", "status": "pending", "work_unit": unit},
            {"id": "REG-1", "item": "re-test a prior finding", "target": unit, "status": "pending",
             "work_unit": unit},
        ]
    ]
    authn = tmp_path / "authn.md"
    authn.write_text('---\nname: authn\narguments: [target_url]\n---\ncurl "$target_url/login"\n', encoding="utf-8")

    settled, minted = _settle_then_mint(
        tmp_path, runs_dir, rows, check_skill_path=lambda skill: str(authn) if skill == "authn" else "",
    )

    assert settled == 1
    assert [(row.id, row.status) for row in rows] == [
        ("AUTH-1", "pending"),
        ("REG-1", plan_models_mod.PlanRowStatus.CANNOT_PERFORM),
    ]
    assert "names no check" in rows[1].rationale
    # The consequence: through the production minting path, the asset's performable check is still
    # minted and the row naming nothing is not.
    assert minted == ["AUTH-1"]


@pytest.mark.parametrize("non_check", ["searchsploit", "AGENTS", "CLAUDE", "README"])
def test_the_planner_and_spec_validation_ask_the_check_question_not_the_any_kind_one(tmp_path, non_check):
    """Target floors cannot admit development or reference documents.

    Use the production composition's resolver, so widening the catalog would admit an
    unexecutable check even if callers' injected-resolver tests still passed.
    """
    from dastlib.cli import composition as composition_mod
    from dastlib.registry import targets as targets_mod

    checks = tmp_path / ".claude/commands/checks"
    checks.mkdir(parents=True)
    (checks / "idor.md").write_text((TEST_CHECKS / "idor.md").read_text())
    metadata = (
        tmp_path / ".claude/commands/searchsploit.md" if non_check == "searchsploit" else checks / f"{non_check}.md"
    )
    metadata.write_text("# Repository guidance\nRead the development rules.\n")
    resolve = composition_mod.check_skill_resolver(types.SimpleNamespace(project_root=str(tmp_path)))

    assert resolve("idor"), "a real check has to resolve, or the refusal below proves nothing"
    assert not resolve(non_check), "repository guidance and reference skills are not checks"

    spec = {
        "name": "probe",
        "description": "d",
        "component_type": "api-backend",
        "product_family": "p",
        "environments": {"default_tier": "test", "test": {"addresses": {"probe": "https://qa.example.test"}}},
        "assets": [{"id": "probe", "required_checks": [{"id": "CVE-stack", "skill": non_check, "scope": "s"}]}],
    }
    problems = targets_mod.validate_target_spec(
        spec,
        schema_path=str(REPO_ROOT / "dast" / "config" / "target-schema.json"),
        resolve_scenario_type=scenarios_registry_mod.scenario_type_for,
        resolve_spec_model=scenarios_registry_mod.resolve_spec_model,
        resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
        resolve_check_skill=resolve,
        check_names_host=lambda _skill: True,
    )

    named = {problem.split(":", 1)[0] for problem in problems if non_check in problem and "not a check" in problem}
    assert named == {"assets['probe'].required_checks"}, problems


def test_a_skill_name_that_is_not_one_path_segment_resolves_to_no_check(tmp_path):
    """The resolver answers "not a check" for a name that would leave the check directory.

    A plan row's skill reaches this from a target spec and from a change-analyst's result, so a name
    carrying a separator would otherwise build a path outside `.claude/commands/checks/` and read
    whatever sits there as a check's methodology.
    """
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    repo_root = str(TEST_SKILL_PROJECT)

    assert skill_arguments_mod.check_skill_path(repo_root, "../../etc/passwd") == ""
    assert skill_arguments_mod.check_skill_path(repo_root, "nested/idor") == ""
    assert skill_arguments_mod.check_skill_path(repo_root, "idor").endswith("/.claude/commands/checks/idor.md")


def test_a_skill_declaring_a_value_this_engine_holds_none_of_is_refused_by_name(tmp_path):
    """A skill that grows an input the engine was never taught to supply is a loud refusal, so the
    vocabulary cannot drift away from the declarations without anyone noticing."""
    from dastlib.workflow import agent_input as agent_input_mod

    _channel_for(tmp_path, _PREPARED_CHECK_JOB, _BOUND)
    skill = _DECLARING_SKILL.replace("oob_host", "apk_path")

    with pytest.raises(agent_input_mod.AgentInputBuildError) as refusal:
        _prepared_check_invocation(tmp_path, methodology=skill)

    assert "apk_path" in str(refusal.value)


def test_a_check_is_told_why_it_has_no_channel_rather_than_given_an_empty_host(tmp_path):
    """An empty host with no reason is what a check reads as "the target did not call back".

    A stored failure is not reused — a packet rebuilt on a retry registers again, because the reason the
    first attempt failed may be gone — so what this asserts is that the failure reaches the check named.
    """
    _channel_for(
        tmp_path, _PREPARED_CHECK_JOB, dict(_BOUND, status="unavailable", domain="", detail="an earlier attempt failed")
    )

    invocation, _secret = _prepared_check_invocation(tmp_path)

    callback = json.loads(invocation.agent_input)["prepared_context"]["callback"]
    assert callback["status"] == "unavailable"
    assert callback["host"] == ""
    assert callback["detail"].strip()


def test_a_run_whose_channel_cannot_be_registered_still_builds_its_check_packets(tmp_path):
    """A run whose work needs no callback is not stopped by having none — the field just says so.

    The suite's autouse guard refuses the client, so this is the real registration path failing.
    """
    invocation, _secret = _prepared_check_invocation(tmp_path)

    callback = json.loads(invocation.agent_input)["prepared_context"]["callback"]
    assert callback["status"] == "unavailable"
    assert callback["host"] == ""


def test_a_channel_failure_outside_the_expected_error_ends_one_packet_not_the_run(tmp_path, monkeypatch):
    """Registration runs a third-party client, so what it raises is not ours to enumerate.

    `build_agent_invocation`'s only caller catches `AgentInputBuildError`; anything else escapes to
    `dast workflow-next`, which leaves the claimed job neither failed nor released and ends the whole
    run on a traceback. An unusable channel is a state the packet already carries, so that is what any
    failure becomes.
    """
    from dastlib import oob as oob_mod

    def exploded(*_args, **_kwargs):
        raise RuntimeError("the client could not be reaped")

    monkeypatch.setattr(oob_mod, "callback_for", exploded)

    invocation, _secret = _prepared_check_invocation(tmp_path)

    callback = json.loads(invocation.agent_input)["prepared_context"]["callback"]
    assert callback["status"] == "unavailable"
    assert callback["host"] == ""
    assert "could not be reaped" in callback["detail"]


def test_requeued_job_receives_its_refusals_and_only_attributed_activity(tmp_path):
    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        recovery_failure={
            "execution_failure": True,
            "detail": "agent result refused: missing required verdict",
        },
    )

    recovery = json.loads(invocation.agent_input)["prepared_context"]["recovery"]
    assert recovery == {
        "previous_attempt": 1,
        "refusal": {
            "execution_failure": True,
            "detail": "agent result refused: missing required verdict",
        },
        "refusals": [
            {"attempt": 1, "detail": "agent result refused: missing required verdict"},
        ],
        "reconcile_external_state": False,
        "activity": [
            {
                "seq": 7,
                "command": "curl https://qa.example.test/login",
                "description": "Probe login",
                "exit_code": 0,
                "failed": False,
                "evidence_file": "evidence/auto/0007.txt",
            }
        ],
    }


def test_a_repairing_attempt_is_given_every_refusal_its_job_has_collected(tmp_path):
    """Two constraints shown one at a time are satisfied in turn and never together.

    Keeping only the newest refusal lets each correction regress a constraint from an earlier attempt.
    """
    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        recovery_refusals=["agent result refused: check cannot return new_jobs"],
        recovery_failure={
            "execution_failure": True,
            "detail": "agent result refused: missing required verdict",
        },
    )

    recovery = json.loads(invocation.agent_input)["prepared_context"]["recovery"]
    assert recovery["previous_attempt"] == 2
    assert [row["detail"] for row in recovery["refusals"]] == [
        "agent result refused: check cannot return new_jobs",
        "agent result refused: missing required verdict",
    ]
    assert [row["seq"] for row in recovery["activity"]] == [7], "what the first attempt did is still on the stand"


def test_an_attempt_after_a_host_command_is_not_told_it_was_refused(tmp_path):
    """The refusal still on the job is an older attempt's; the packet's `operations` state why this one runs."""
    refused = {"execution_failure": True, "detail": "agent result refused: missing required verdict"}
    job = WorkflowJob(
        job_id="row-floor-AUTH-1", purpose="check", objective="Check login", phase="6", inputs=["AUTH-1"],
        scope=["https://qa.example.test"], required_outputs=["verdicts:inputs"], plan_rows=["AUTH-1"],
        agent_contract="check", agent_execution_version=1, status="running", attempt=3, session_attempt=1,
        claim_token="claim-1", error_ref="work/results/row-floor-AUTH-1.json", env_rules="read-only",
        operations=[{
            "operation_id": "op-1", "attempt": 2, "state": "completed", "requested_at": "2026-11-28T00:00:00Z",
            "request": {"argv": ["true"], "deadline": "2026-11-28T01:00:00Z", "description": "wait"},
        }],
    )

    invocation, _secret = _prepared_check_invocation(
        tmp_path, recovery_refusals=["an earlier one"], recovery_failure=refused, job=job)

    packet = json.loads(invocation.agent_input)
    assert "recovery" not in packet["prepared_context"]
    assert [row["attempt"] for row in packet["operations"]] == [2]


def test_unattended_prepared_packet_carries_exact_policy_overlay_and_registered_values(tmp_path):
    invocation, _secret = _prepared_check_invocation(
        tmp_path,
        launch_mode="unattended",
        autonomous_policy={"sqlmap": {"allow": False}},
    )

    packet = json.loads(invocation.agent_input)
    assert packet["launch_policy"] == {
        "mode": "unattended",
        "contract": "# Exact unattended policy\n",
        "autonomous_policy": {"sqlmap": {"allow": False}},
    }
    assert packet["prepared_context"]["artifact_hashes"][".claude/commands/scenario-autonomous.md"].startswith(
        "sha256:"
    )


def test_a_job_that_may_wait_is_told_how_long_the_operator_lets_it(tmp_path, monkeypatch):
    """Told only when a wait is cut or refused, an agent plans a measurement that cannot finish."""
    org = tmp_path / "org.yaml"
    org.write_text("operation_policy: {maximum_seconds: 2700}\n", encoding="utf-8")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org))

    invocation, _secret = _prepared_check_invocation(tmp_path)

    assert json.loads(invocation.agent_input)["operation_policy"] == {"maximum_seconds": 2700}


def test_a_re_audit_is_handed_its_own_last_ruling_and_only_one_the_run_answered(tmp_path):
    """The second round judges a revision against what the first round asked for, so the packet carries
    that ruling. It carries the ruling of an attempt the ledger assigned and no other: this is the
    authorization for a write into the skills every later run executes, and a file naming an attempt that
    never happened must not reach the auditor as its own prior answer.
    """
    from types import SimpleNamespace

    from dastlib.workflow import agent_input as agent_input_mod

    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "run-skill-audit-round-two"
    run_dir = runs_dir / run_id
    for relative in ("work", "artifacts"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    commands = project_root / ".claude" / "commands"
    commands.mkdir(parents=True)
    proposed_path = ".claude/commands/checks/sqli.md"
    (project_root / proposed_path).parent.mkdir(parents=True, exist_ok=True)
    (project_root / proposed_path).write_text("# current body\n", encoding="utf-8")
    (commands / "scenario-blackbox.md").write_text("# Scenario authority\n", encoding="utf-8")
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "target": "typed-target",
                "prepared": {"tier": "test", "stand": "qa"},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "skill-growth.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "proposals": [{"path": proposed_path, "content": "# revised body\n", "check_id": "SQLI-1"}],
            }
        ),
        encoding="utf-8",
    )

    audit_job = skill_updates_mod.audit_job_id(proposed_path)
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), run_id)).write_text(
        json.dumps(
            {
                "version": 1,
                "revision": 1,
                "run_id": run_id,
                "events": [],
                "jobs": [
                    {
                        "job_id": audit_job,
                        "purpose": "validate",
                        "status": "running",
                        "attempt": 2,
                        "objective": "Audit",
                        "inputs": [proposed_path],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    audits = pathlib.Path(run_folder.skill_audit_dir(str(runs_dir), run_id))
    audits.mkdir(parents=True, exist_ok=True)
    pathlib.Path(skill_updates_mod.ruling_file(str(runs_dir), run_id, proposed_path, 1)).write_text(
        json.dumps(
            {
                "path": proposed_path,
                "verdict": "reject",
                "reason": "a guessed route",
                "defects": [{"question": "Q3", "detail": "a guessed route", "required_change": "derive the routes"}],
            }
        ),
        encoding="utf-8",
    )
    pathlib.Path(skill_updates_mod.ruling_file(str(runs_dir), run_id, proposed_path, 99)).write_text(
        json.dumps({"path": proposed_path, "verdict": "accept", "reason": "planted", "defects": []}), encoding="utf-8"
    )

    job = WorkflowJob(
        job_id=audit_job,
        purpose="validate",
        objective="Audit one proposal",
        phase="9",
        inputs=[proposed_path],
        agent_contract="skill-audit",
        agent_execution_version=1,
        status="running",
        attempt=2,
        claim_token="claim-a",
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=engine_mod.Decision(
            kind="RUN_AGENT",
            run_id=run_id,
            phase="9",
            job_id=job.job_id,
            attempt=2,
            claim_token="claim-a",
            agent_contract="skill-audit",
        ),
        job=job,
        target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "blackbox"}),
        runs_dir=str(runs_dir),
        project_root=str(project_root),
        scenario=SimpleNamespace(scenario_type="blackbox", contract=".claude/commands/scenario-blackbox.md"),
        session_read_boundary=(),
        redactor=ProjectRedactor((), ()),
    )

    packet = json.loads(invocation.agent_input)
    assert pathlib.Path(packet["prepared_context"]["draft_file"]).read_text() == "# revised body\n"
    assert packet["prepared_context"]["changes"].splitlines()[-2:] == ["-# current body", "+# revised body"]
    ruling = packet["prepared_context"]["previous_ruling"]
    assert ruling["verdict"] == "reject", "the re-audit was not shown what its first round asked for"
    assert [row["question"] for row in ruling["defects"]] == ["Q3"]
    assert ruling["reason"] != "planted", (
        "a ruling from an attempt the ledger never assigned reached the auditor as its own answer"
    )


def test_a_retried_audit_is_not_told_to_reconcile_state_it_never_touched(tmp_path):
    """A skill audit reads this repository and reaches no target, so a lost attempt left nothing behind.

    The jobs the loop mints carry no env rules at all, so the question cannot be answered from them — the
    contract is what answers it. Told otherwise, the retried attempt spends its turn looking for state
    that was never created, and an exhausted one files an operator action asking a person to clean up
    after a job that read two files.
    """
    from types import SimpleNamespace

    from dastlib.workflow import agent_input as agent_input_mod

    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "run-skill-audit-retry"
    run_dir = runs_dir / run_id
    for relative in ("work", "artifacts"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    commands = project_root / ".claude" / "commands"
    commands.mkdir(parents=True)
    (commands / "scenario-blackbox.md").write_text("# Scenario authority\n", encoding="utf-8")
    proposed_path = ".claude/commands/checks/sqli.md"
    (project_root / proposed_path).parent.mkdir(parents=True, exist_ok=True)
    (project_root / proposed_path).write_text("# current body\n", encoding="utf-8")
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "target": "typed-target",
                "prepared": {"tier": "test", "stand": "qa"},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "skill-growth.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "proposals": [{"path": proposed_path, "content": "# body\n", "check_id": "SQLI-1"}],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "activity.jsonl").write_text("", encoding="utf-8")

    audit_job = skill_updates_mod.audit_job_id(proposed_path)
    error_path = pathlib.Path(run_folder.workflow_result_file(str(runs_dir), run_id, audit_job))
    error_path.parent.mkdir(parents=True, exist_ok=True)
    error_path.write_text(
        json.dumps(
            {
                "execution_failure": True,
                "detail": "agent result refused: reject with no defects",
            }
        ),
        encoding="utf-8",
    )
    pathlib.Path(run_folder.workflow_refusals_file(str(runs_dir), run_id, audit_job)).write_text(
        json.dumps({"attempt": 1, "detail": "agent result refused: reject with no defects"}) + "\n", encoding="utf-8"
    )

    job = WorkflowJob(
        job_id=audit_job,
        purpose="validate",
        objective="Audit one proposal",
        phase="9",
        inputs=[proposed_path],
        agent_contract="skill-audit",
        agent_execution_version=1,
        status="running",
        attempt=2,
        claim_token="claim-a",
        error_ref=str(error_path.relative_to(run_dir)),
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=engine_mod.Decision(
            kind="RUN_AGENT",
            run_id=run_id,
            phase="9",
            job_id=job.job_id,
            attempt=2,
            claim_token="claim-a",
            agent_contract="skill-audit",
        ),
        job=job,
        target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "blackbox"}),
        runs_dir=str(runs_dir),
        project_root=str(project_root),
        scenario=SimpleNamespace(scenario_type="blackbox", contract=".claude/commands/scenario-blackbox.md"),
        session_read_boundary=(),
        redactor=ProjectRedactor((), ()),
    )

    recovery = json.loads(invocation.agent_input)["prepared_context"]["recovery"]

    assert job.env_rules == "", "the premise: the loop's jobs carry no env rules to answer this from"
    assert recovery["reconcile_external_state"] is False, (
        "a contract that only reads this repository was told to reconcile external state"
    )


def test_phase_zero_recon_is_prepared_before_the_phase_two_snapshot_exists(tmp_path):
    """Recon is Phase 0, so its packet is built from owners that exist at Phase 0.

    The Phase 2 snapshot is absent here, as it is on any real run when recon is handed out. The packet
    still names the target, its tier, the admitted assets and the scenario contract — resolved from the
    frozen launch record — and `target.resolved` is empty because that enrichment is not part of this
    contract's context.

    The target's spec file is not in the packet, and this test asserts its absence: a job is given the
    facts its contract addresses, and attaching the artifact instead costs input tokens on every job of
    every run for data the job was not asked about.
    """
    from types import SimpleNamespace

    from dastlib.workflow import agent_input as agent_input_mod

    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "run-phase-zero-recon"
    run_dir = runs_dir / run_id
    for relative in ("work", "artifacts"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    commands = project_root / ".claude" / "commands"
    commands.mkdir(parents=True)
    (commands / "scenario-blackbox.md").write_text("# Scenario authority\n", encoding="utf-8")
    (commands / "recon-orchestrator.md").write_text("# Exact recon methodology\n", encoding="utf-8")
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "target": "typed-target",
                "prepared": {"tier": "test", "stand": "qa", "target_host": "https://qa.example.test"},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "recon-collection.json").write_text(
        json.dumps({"target": "typed-target", "observations": []}), encoding="utf-8"
    )

    assert not (run_dir / "snapshot" / "resolved-target.json").exists()

    job = WorkflowJob(
        job_id="step-blackbox-recon",
        purpose="discover",
        objective="Interpret passive recon",
        phase="0",
        scope=["https://qa.example.test"],
        agent_contract="recon",
        agent_execution_version=1,
        status="running",
        attempt=1,
        claim_token="claim-0",
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=engine_mod.Decision(
            kind="RUN_AGENT",
            run_id=run_id,
            phase="0",
            job_id=job.job_id,
            attempt=1,
            claim_token="claim-0",
            agent_contract="recon",
        ),
        job=job,
        target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "blackbox"}),
        runs_dir=str(runs_dir),
        project_root=str(project_root),
        scenario=SimpleNamespace(scenario_type="blackbox", contract=".claude/commands/scenario-blackbox.md"),
        session_read_boundary=(),
        redactor=ProjectRedactor((), ()),
    )

    packet = json.loads(invocation.agent_input)
    assert packet["target"]["target_id"] == "typed-target"
    assert "launch_spec" not in packet["target"], (
        "the target's spec file is not carried into a packet; the job gets the facts, not the artifact"
    )
    assert packet["target"]["tier"] == "test"
    assert packet["assignment"]["scope"] == ["https://qa.example.test"]
    assert packet["target"]["resolved"] == {
        "stand": "qa",
        "target_host": "https://qa.example.test",
    }
    assert packet["scenario"]["contract"] == "# Scenario authority\n"
    assert packet["methodology"]["recon-phase-0"] == "# Exact recon methodology\n"
    assert "artifacts/runbook.json" not in packet["prepared_context"]["artifact_hashes"]


def test_the_snapshot_reaches_a_job_dispatched_after_phase_two_and_is_absent_before_it(tmp_path):
    """One rule, read off the run rather than off the contract's name.

    Recon (Phase 0) and account provisioning (Phase 1) are handed out before the snapshot is written, so
    demanding it there stops them being handed out at all. Research is always registered at Phase 6 and
    names the snapshot among its own inputs, so withholding it makes the job read the file itself — the
    rediscovery this whole change exists to remove.
    """

    invocation, _secret = _prepared_check_invocation(tmp_path)
    packet = json.loads(invocation.agent_input)
    assert packet["target"]["resolved"]["target_host"] == "https://qa.example.test", (
        "a job dispatched after Phase 2 gets the snapshot"
    )

    projection = agent_input_context_mod._Projection(
        runs_dir="", run_id="", project_root="", reports_dir="", boundary=(), target_spec=None
    )
    projection.json = lambda *_a, **kwargs: kwargs.get("default", {"status": "absent"})
    assert projection.json("snapshot/resolved-target.json", default={}) == {}, (
        "and before Phase 2 its absence is an empty value, not a refused packet"
    )


def test_a_packet_carries_each_fact_once_and_no_artifact_the_job_did_not_ask_about(tmp_path):
    """The packet is input tokens on every job of every run, so what it carries is what was asked for.

    Two shapes cost the product real money and both read as harmless: attaching an artifact where a
    handful of its fields were the question, and carrying one bulky value twice because two fields of
    the prepared context happen to derive from the same file. This asserts the absence of both.
    """

    invocation, _secret = _prepared_check_invocation(tmp_path)
    packet = json.loads(invocation.agent_input)

    # The target's own spec file, and every field only it declares, stays out.
    assert set(packet["target"]) == {"target_id", "tier", "account_gaps", "resolved", "source_repositories"}
    assert "launch" not in packet["prepared_context"]
    assert "resolved_asset" not in packet["prepared_context"]
    assert invocation.agent_input.count('"target_host":"https://qa.example.test"') == 1

    # One bulky value, carried once. The change artifact's diff is the bulk of it.
    change = {
        "source_pin": {"commit": "abc"},
        "summary": "authorization middleware changed",
        "changes": [{"path": "auth.py", "diff_excerpt": "x" * 50_000}],
    }
    projection = agent_input_context_mod._Projection(
        runs_dir="", run_id="", project_root="", reports_dir="", boundary=(), target_spec=None
    )
    projection.json = lambda *_a, **_k: change
    prepared = agent_input_projection_mod.project_change(
        projection, WorkflowJob(job_id="c", scope=["qa.example"])
    ).context.model_dump(mode="json")

    assert prepared["bounded_diff"] == change["changes"]
    assert "changes" not in prepared["change_intelligence"], (
        "the diff is already carried as bounded_diff; carrying the whole artifact beside it sends it twice"
    )
    assert prepared["change_intelligence"]["summary"] == "authorization middleware changed"


def test_a_run_wide_verdict_file_reaches_a_job_as_the_answer_to_its_own_question(tmp_path):
    """Discovery asks what is settled; closing asks what was found. Neither asked for every verdict.

    `check_results.json` includes the full reasoning behind each verdict. Discovery needs the addresses
    to go beyond them; closing judges skill growth from what was
    found, so a cleared surface contributes nothing and costs its whole reasoning to carry.
    """

    rows = [
        {
            "target": "qa.example",
            "item": "login",
            "status": "safe",
            "check_id": "A-1",
            "reasoning": "cleared: " + "x" * 5_000,
        },
        {
            "target": "qa.example",
            "item": "orders",
            "status": "vuln",
            "check_id": "A-2",
            "reasoning": "confirmed injection",
        },
        {
            "target": "qa.example",
            "item": "export",
            "status": "inconclusive",
            "check_id": "A-3",
            "reasoning": "needs an account",
        },
    ]

    settled = agent_input_context_mod._settled_ledger(rows)
    assert [row.item for row in settled] == ["login", "orders", "export"]
    assert all("reasoning" not in row.model_dump() for row in settled)

    findings = agent_input_context_mod._findings_only(rows)
    assert [row.item for row in findings] == ["orders", "export"]
    assert all(row.status != "safe" for row in findings)


def test_tracker_projection_uses_owned_exact_identities_not_substring_guesses():

    payload = {
        "status": "complete",
        "issues": [
            {"key": "SEC-1", "summary": "Authentication bypass", "matched_assets": ["api.qa.example"]},
            {"key": "SEC-10", "summary": "Different issue", "matched_assets": ["other.example"]},
        ],
    }

    projected = agent_input_context_mod._tracker_projection(payload, terms=("SEC-1",))

    assert [row["key"] for row in projected["issues"]] == ["SEC-1"]


def test_prepared_input_refuses_boundary_reads(tmp_path):
    from dastlib.workflow import agent_input as agent_input_mod

    hidden = tmp_path / "project" / ".claude"
    with pytest.raises(agent_input_mod.AgentInputBuildError, match="session boundary"):
        _prepared_check_invocation(tmp_path, boundary=(str(hidden),))


def test_prepared_input_requires_cited_evidence_content_and_hashes_retry_history(tmp_path):
    from dastlib.workflow import agent_input as agent_input_mod

    runs_dir = tmp_path / "missing" / "runs"
    run_id = "missing-evidence"
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    pathlib.Path(run_folder.activity_log_file(str(runs_dir), run_id)).write_text(
        json.dumps({"seq": 7, "evidence_file": "evidence/auto/0007.txt"}) + "\n",
        encoding="utf-8",
    )
    projection = agent_input_context_mod._Projection(
        runs_dir=str(runs_dir),
        run_id=run_id,
        project_root=str(tmp_path / "missing"),
        reports_dir="",
        boundary=(),
        target_spec=None,
    )
    with pytest.raises(agent_input_mod.AgentInputBuildError, match="required prepared text"):
        agent_input_context_mod._evidence_for(
            projection, RecordedCheckResults.from_list([{"evidence_seqs": "7"}]).rows[0],
        )

    prior = {
        "version": 1,
        "run_id": "run-prepared-check",
        "job_id": "row-floor-AUTH-1",
        "tools": [
            {
                "binary": "jq",
                "package": "jq",
                "installer": "apt",
                "outcome": "named-not-supplied",
                "needed_for": "parse the assigned response",
                "evidence_seqs": [1],
            }
        ],
    }
    invocation, _secret = _prepared_check_invocation(tmp_path / "retry", prior_tool_growth=prior)
    packet = json.loads(invocation.agent_input)
    history_ref = "artifacts/tool-growth/row-floor-AUTH-1.json"
    assert packet["tool_growth_history"][0]["job_id"] == prior["job_id"]
    assert packet["tool_growth_history"][0]["tools"][0]["binary"] == "jq"
    assert packet["prepared_context"]["artifact_hashes"][history_ref].startswith("sha256:")


@pytest.mark.parametrize("preparation", [{"setup": "setup.md"}, {"build": {"setup": "setup.md"}}])
def test_runbook_projectors_embed_generic_target_setup_and_fixture_instructions(tmp_path, preparation):
    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "runbook-input"
    run_dir = runs_dir / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "artifacts").mkdir(parents=True)
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "target": "fixture-target",
                "prepared": {
                    "tier": "test",
                    "stand": "qa",
                    "auth": {"missing_account_refs": ["viewer@qa"]},
                },
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps({
            "tier": "test",
            # What `snapshot` writes here: `sanitized_dependencies()` keeps every declared field,
            # `setup` among them, so the armed artifact is a complete reading of the spec's rows.
            "depends_on": [{"target": "database", "setup": "../dependency/setup.md"}],
        }),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "runbook.json").write_text("{}", encoding="utf-8")
    shared = project_root / "dast" / "runbooks"
    target = project_root / "dast" / "targets" / "fixture-target"
    dependency = project_root / "dast" / "targets" / "dependency"
    shared.mkdir(parents=True)
    target.mkdir(parents=True)
    dependency.mkdir(parents=True)
    (shared / "provision-test-account.md").write_text("# Generic account procedure\n", encoding="utf-8")
    (target / "provision-fixture-account.md").write_text("# Target account procedure\n", encoding="utf-8")
    (target / "setup.md").write_text("# Target setup\n", encoding="utf-8")
    (target / "fixtures.md").write_text("# Target fixtures\n", encoding="utf-8")
    (dependency / "setup.md").write_text("# Dependency setup\n", encoding="utf-8")
    spec = TargetSpec.from_mapping(
        {
            "name": "fixture-target",
            **preparation,
            "auth": {"accounts": [{"ref": "viewer", "role": "reader"}]},
            "depends_on": [{"target": "database", "setup": "../dependency/setup.md"}],
        }
    )
    projection = agent_input_context_mod._Projection(
        runs_dir=str(runs_dir),
        run_id=run_id,
        project_root=str(project_root),
        reports_dir="",
        boundary=(),
        target_spec=spec,
    )
    account = agent_input_projection_mod.project_account(
        projection, WorkflowJob(job_id="account", agent_contract="account-provision")
    ).context
    environment = agent_input_projection_mod.project_environment(
        projection, WorkflowJob(job_id="environment", agent_contract="environment-preparation")
    ).context

    assert account.provisioning_instructions.records["viewer@qa"]["role"] == "reader"
    assert account.provisioning_instructions.documents == ("dast/runbooks/provision-test-account.md",)
    assert set(environment.setup_fixture_instructions.documents) == {
        "dast/targets/dependency/setup.md",
        "dast/targets/fixture-target/setup.md",
    }
    assert "# Generic account procedure" not in repr(account.provisioning_instructions)
    assert "# Target setup" not in repr(environment.setup_fixture_instructions)
    assert all(
        reference in projection.hashes
        for reference in (
            "dast/runbooks/provision-test-account.md",
            "dast/targets/fixture-target/setup.md",
            "dast/targets/dependency/setup.md",
        )
    )

    from dastlib.registry.target_bundles import TargetBundleStore
    from dastlib.registry.targets import load_target_spec

    (target / "target.yaml").write_text(
        "name: fixture-target\nbuild:\n  setup: setup.md\nauth:\n  accounts:\n    - ref: viewer\n      role: reader\n"
    )
    bundles = TargetBundleStore(project_root / "bundles", validate=lambda _payload: [], shared_runbooks=shared)
    bundles.activate(bundles.prepare(target), expected_revision=None)
    projection.target_spec = load_target_spec(str(bundles.active), "fixture-target")
    (shared / "provision-test-account.md").write_text("A changed engine procedure, not approved for this target")
    retained = agent_input_projection_mod.project_account(
        projection, WorkflowJob(job_id="account", agent_contract="account-provision")
    ).context
    assert len(retained.provisioning_instructions.documents) == 1
    retained_document = project_root / retained.provisioning_instructions.documents[0]
    assert retained_document.read_text() == "# Generic account procedure\n"
    (run_dir / "snapshot" / "resolved-target.json").write_text('{"tier": "test"}')
    managed = agent_input_projection_mod.project_environment(
        projection, WorkflowJob(job_id="environment", agent_contract="environment-preparation")
    ).context
    managed_paths = [project_root / path for path in managed.setup_fixture_instructions.documents]
    assert {path.name for path in managed_paths} == {
        "setup.md", "fixtures.md", "provision-fixture-account.md",
    }
    assert all(path.is_file() for path in managed_paths)
    assert all(path.is_relative_to(project_root / "bundles") for path in managed_paths)


def test_a_dependency_the_runbook_prepared_is_reported_met_and_an_unprepared_one_is_not(tmp_path):
    """A `depends_on` row is matched by its `target`, the name the spec writes and the runbook keys by."""
    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "dependency-identity"
    run_dir = runs_dir / run_id
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "artifacts").mkdir(parents=True)
    (run_dir / "work" / "launch.json").write_text(
        json.dumps({"target": "fixture-target", "prepared": {"tier": "test", "stand": "qa"}}),
        encoding="utf-8",
    )
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps(
            {"tier": "test", "depends_on": [{"target": "database"}, {"target": "mediaserver"}, {"target": "queue"}]}
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "runbook.json").write_text(
        json.dumps({"resources": [
            {"resource": "database", "kind": "dependency", "status": "ready"},
            {"resource": "queue", "kind": "dependency", "status": "unavailable", "detail": "the image did not start"},
        ]}), encoding="utf-8"
    )
    (project_root / "dast" / "targets" / "fixture-target").mkdir(parents=True)
    projection = agent_input_context_mod._Projection(
        runs_dir=str(runs_dir),
        run_id=run_id,
        project_root=str(project_root),
        reports_dir="",
        boundary=(),
        target_spec=TargetSpec.from_mapping(
            {
                "name": "fixture-target",
                "depends_on": [{"target": "database"}, {"target": "mediaserver"}, {"target": "queue"}],
            }
        ),
    )

    environment = agent_input_projection_mod.project_environment(
        projection, WorkflowJob(job_id="environment", agent_contract="environment-preparation")
    ).context

    assert [row.target for row in environment.unmet_dependencies] == ["mediaserver", "queue"]
    assert [row.resource for row in environment.prepared_resources.resources] == ["database", "queue"]

    # The agent reads the packet, not the model, and must answer under exactly this `target`, so the packet's
    # keys are asserted rather than the attributes.
    assert environment.model_dump(mode="json")["unmet_dependencies"] == [
        {"target": name, "why": "", "optional": False, "setup": ""} for name in ("mediaserver", "queue")
    ]


def test_every_contract_registry_projector_builds_its_typed_job_relative_context(tmp_path):
    from dastlib.domain.retest_models import RetestSubject
    from dastlib.run import retest_planning as retest_planning_mod
    from dastlib.workflow import (
        agent_contracts as contracts_mod,
    )

    project_root = tmp_path / "project"
    runs_dir = project_root / "runs"
    run_id = "all-contract-inputs"
    run_dir = runs_dir / run_id
    for relative in ("work", "snapshot", "artifacts", "plan", "evidence/auto", "artifacts/verify"):
        (run_dir / relative).mkdir(parents=True, exist_ok=True)
    commands = project_root / ".claude" / "commands"
    (commands / "checks").mkdir(parents=True)
    (commands / "monthly-dast-phases").mkdir(parents=True)
    (commands / "checks" / "authn.md").write_text("# Auth methodology\n", encoding="utf-8")
    (commands / "recon-orchestrator.md").write_text("# Exact recon methodology\n", encoding="utf-8")
    (commands / "monthly-dast-phases" / "phase-6.md").write_text("# Depth doctrine\n", encoding="utf-8")
    shared = project_root / "dast" / "runbooks"
    target_dir = project_root / "dast" / "targets" / "qa-target"
    shared.mkdir(parents=True)
    target_dir.mkdir(parents=True)
    (shared / "provision-test-account.md").write_text("# Provision\n", encoding="utf-8")
    (target_dir / "setup.md").write_text("# Setup\n", encoding="utf-8")
    (target_dir / "fixtures.md").write_text("# Fixtures\n", encoding="utf-8")
    (run_dir / "work" / "launch.json").write_text(
        json.dumps(
            {
                "target": "qa-target",
                "invocation": {"retest": [{"finding_id": "finding-1", "finding": {"title": "Login bypass"}}]},
                "prepared": {
                    "tier": "test",
                    "stand": "qa",
                    "target_host": "https://qa.example.test",
                    "auth": {"missing_account_refs": ["viewer@qa"], "methods": [{"id": "password"}]},
                },
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "snapshot" / "resolved-target.json").write_text(
        json.dumps(
            {
                "tier": "test",
                "target_host": "https://qa.example.test",
                "depends_on": [{"id": "database", "setup": "setup.md"}],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "recon-collection.json").write_text(
        json.dumps({"target": "qa-target", "observations": []}), encoding="utf-8"
    )
    (run_dir / "artifacts" / "runbook.json").write_text(
        json.dumps(
            {
                "resources": [{"resource": "database", "kind": "dependency", "status": "ready"}],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "change-intelligence.json").write_text(
        json.dumps({"source_pin": {"commit": "abc"}, "changes": ["auth"]}), encoding="utf-8"
    )
    retested = retest_planning_mod.row_id(RetestSubject(finding_id="finding-1"), "qa.example.test")
    (run_dir / "plan" / "check-plan.json").write_text(
        json.dumps(
            {
                "floor": [
                    {
                        "id": "AUTH-1",
                        "item": "login",
                        "target": "qa.example.test",
                        "skill": "authn",
                        "origin": "required",
                    }
                ],
                "retest": [{"id": retested, "item": "Login bypass", "target": "qa.example.test", "origin": "retest"}],
            }
        ),
        encoding="utf-8",
    )
    verdict = {
        "target": "qa.example.test",
        "item": "login",
        "status": "inconclusive",
        "hypothesis": "a stale token may survive logout",
        "reasoning": "the first probe needs an independent challenge",
        "evidence_seqs": "1",
        "evidence_files": "evidence/auto/0001.txt",
        "check_id": "AUTH-1",
    }
    unrelated = {**verdict, "item": "logout", "check_id": "AUTH-2", "evidence_files": "evidence/auto/0002.txt"}
    (run_dir / "check_results.json").write_text(json.dumps([verdict, unrelated]), encoding="utf-8")
    (run_dir / "decisions.json").write_text(
        json.dumps(
            {
                "qa.example.test|login": {"summary": "challenge pending"},
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "discovery.json").write_text("{}", encoding="utf-8")
    # The review's own job, handed out once, and the ruling that attempt answered: the reader accepts a
    # ruling only for an attempt the ledger accounts for.
    (run_dir / "work" / "jobs.json").write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": run_id,
                "jobs": [
                    {
                        "job_id": skill_updates_mod.audit_job_id(".claude/commands/checks/authn.md"),
                        "status": "completed",
                        "attempt": 1,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    audited = pathlib.Path(skill_updates_mod.ruling_file(str(runs_dir), run_id, ".claude/commands/checks/authn.md", 1))
    audited.parent.mkdir(parents=True, exist_ok=True)
    audited.write_text(
        json.dumps(
            {
                "path": ".claude/commands/checks/authn.md",
                "verdict": "reject",
                "reason": "a guessed route",
                "defects": [
                    {
                        "question": "Q3",
                        "detail": "guessed",
                        "quote": "/x",
                        "required_change": "derive the route list from endpoint-discovery",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "skill-growth.json").write_text(
        json.dumps(
            {
                "version": 1,
                "run_id": run_id,
                "proposals": [
                    {
                        "path": ".claude/commands/checks/authn.md",
                        "content": "# Auth methodology, grown\n",
                        "check_id": "AUTH-1",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "jira-known-issues.json").write_text(
        json.dumps({"status": "complete", "issues": []}), encoding="utf-8"
    )
    (run_dir / "artifacts" / "verify" / "verify-login.json").write_text(
        json.dumps(
            {
                "item": "login",
                "target": "qa.example.test",
                "verdict": "NEEDS-MORE",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "evidence" / "auto" / "0001.txt").write_text("login response\n", encoding="utf-8")
    (run_dir / "activity.jsonl").write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    spec = TargetSpec.from_mapping(
        {
            "name": "qa-target",
            "setup": "setup.md",
            "auth": {"accounts": [{"ref": "viewer", "role": "reader"}]},
            "depends_on": [{"id": "database", "setup": "setup.md"}],
        }
    )
    projection = agent_input_context_mod._Projection(
        runs_dir=str(runs_dir),
        run_id=run_id,
        project_root=str(project_root),
        reports_dir="",
        boundary=(),
        target_spec=spec,
    )
    jobs = {
        "recon": WorkflowJob(job_id="recon", agent_contract="recon"),
        "account-provision": WorkflowJob(job_id="account", agent_contract="account-provision"),
        "environment-preparation": WorkflowJob(job_id="environment", agent_contract="environment-preparation"),
        "change-analysis": WorkflowJob(job_id="change", agent_contract="change-analysis", scope=["qa.example.test"]),
        "check": WorkflowJob(
            job_id="check",
            agent_contract="check",
            plan_rows=["AUTH-1"],
            inputs=["AUTH-1"],
            scope=["qa.example.test"],
        ),
        "discovery": WorkflowJob(job_id="discovery", agent_contract="discovery"),
        "verify": WorkflowJob(job_id="verify", agent_contract="verify", queue_item="login", scope=["qa.example.test"]),
        "prodval": WorkflowJob(
            job_id="prodval",
            agent_contract="prodval",
            queue_item="login",
            inputs=["login"],
            scope=["qa.example.test"],
            validation_asset="https://prod.example.test",
        ),
        "retest": WorkflowJob(
            job_id="retest", agent_contract="retest", plan_rows=[retested], inputs=[retested],
            scope=["qa.example.test"],
        ),
        "report": WorkflowJob(job_id="report", agent_contract="report", queue_item="login", scope=["qa.example.test"]),
        "close": WorkflowJob(job_id="close", agent_contract="close"),
        "skill-audit": WorkflowJob(
            job_id="skill-audit",
            agent_contract="skill-audit",
            inputs=[".claude/commands/checks/authn.md"],
        ),
        "skill-revision": WorkflowJob(
            job_id="skill-revise-0",
            agent_contract="skill-revision",
            inputs=[".claude/commands/checks/authn.md"],
        ),
        "queue-review": WorkflowJob(job_id="queue-review", agent_contract="queue-review"),
        "repair": WorkflowJob(
            job_id="repair",
            agent_contract="repair",
            inputs=["missing decision"],
            repair_source="check_results.json and decisions.json",
            repair_destinations=["decisions.json"],
            repair_decision_keys=[
                {
                    "key": result_identity(verdict),
                    "target": "qa.example.test",
                    "item": "login",
                }
            ],
        ),
        "research": WorkflowJob(
            job_id="research",
            agent_contract="research",
            objective="Assess delegated access",
            scope=["qa.example.test"],
        ),
    }

    assert tuple(jobs) == tuple(contracts_mod.AGENT_CONTRACTS)
    for name, contract in contracts_mod.AGENT_CONTRACTS.items():
        projected = contract.projector(projection, jobs[name])
        assert isinstance(projected.context, contract.context_model)
        context = projected.context.model_dump(mode="json")
        assert all(key in context for key in contract.mandatory)
        if name == AgentContractName.REPAIR:
            # The verdict the missing trace must explain, with its evidence, and no other verdict of the run.
            (record,) = context["authoritative_source"]["records"]
            assert [row["item"] for row in record["source_verdicts"]] == ["login"]
            assert "evidence/auto/0001.txt" in json.dumps(context["existing_evidence"])
        if name == AgentContractName.REPORT:
            assert context["report_kind"] == "inconclusive"


@pytest.mark.parametrize("spec_file", sorted([
    *EXAMPLE_TARGETS.glob("*/target.yaml"),
    *(REPO_ROOT / "dast" / "targets").glob("*/target.yaml"),
]), ids=lambda path: path.parent.name)
def test_every_available_target_spec_can_be_projected_into_the_same_typed_check_packet(tmp_path, spec_file):
    from dastlib.domain.agent_execution_models import AgentExecutionInput
    from dastlib.registry import targets as targets_mod

    name = spec_file.parent.name
    spec = targets_mod.load_target_spec(str(spec_file.parent.parent), name)
    invocation, _secret = _prepared_check_invocation(tmp_path / name, target_spec=spec)
    packet = AgentExecutionInput.model_validate_json(invocation.agent_input)
    assert packet.target.target_id == name


def _claimed_grouped_result_job(tmp_path):
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path)
    _write_state(runs_dir, run_id, phase="6")
    _write_plan(
        runs_dir,
        run_id,
        {
            "floor": [
                {"id": "CHECK-A", "item": "first", "target": "qa.example.test", "skill": "authn"},
                {"id": "CHECK-B", "item": "second", "target": "qa.example.test", "skill": "authn"},
            ],
        },
    )
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="rows-floor-unit-group",
            agent_contract="check",
            agent_execution_version=1,
            purpose="check",
            objective="execute grouped checks",
            inputs=["CHECK-A", "CHECK-B"],
            scope=["qa.example.test"],
            required_outputs=["verdicts:inputs"],
            origin="floor",
            phase="6",
        ),
    )
    claim = store.claim(run_id, "runner", job_id="rows-floor-unit-group")
    evidence = pathlib.Path(runs_dir) / run_id / "evidence" / "auto"
    evidence.mkdir(parents=True)
    for seq in (1, 2):
        (evidence / f"{seq:04d}.txt").write_text(f"response {seq}\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(str(runs_dir), run_id)).write_text(
        "".join(json.dumps({"seq": seq, "evidence_file": f"evidence/auto/{seq:04d}.txt"}) + "\n" for seq in (1, 2)),
        encoding="utf-8",
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")
    bind_plan_values(layout, run_id)
    # The handout the engine would have built: publication is checked against the slots it reserves.
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="check",
        agent_input=check_handout(runs_dir, run_id, claim).model_dump_json(),
        work_order=WorkflowJob(),
    )
    return agent_result_mod, layout, store, claim, decision


def _repair_identity():
    """The identity of the verdict the decision-repair fixture leaves without a trace."""
    return result_identity({"target": "qa.example", "item": "missing trace", "check_id": "CHECK-REPAIR"})


def _claimed_contract_result_job(
    tmp_path, contract, *, job_fields=None, job_id=None, phase="6", prepared_context=None,
):
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path, run_id=f"run-{contract}")
    store = _store(runs_dir)
    job_id = job_id or f"job-{contract}"
    store.add_job(
        run_id,
        WorkflowJob(
            job_id=job_id,
            agent_contract=contract,
            agent_execution_version=1,
            objective=f"exercise {contract}",
            phase=phase,
            **{"purpose": contract, **(job_fields or {})},
        ),
    )
    claim = store.claim(run_id, "runner", job_id=job_id)
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")
    if PHASES.index(phase) > PHASES.index(RunPhase.PLAN):
        bind_plan_values(layout, run_id)
    packet = check_handout(runs_dir, run_id, claim, prepared_context=prepared_context)
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract=contract,
        agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(
            env_rules=claim.env_rules,
            required_outputs=tuple(claim.required_outputs),
        ),
    )
    return agent_result_mod, layout, store, claim, decision


def _written(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


def _stage_handout_packet(layout, decision, claim, *, caveats=()):
    """Put this attempt's prepared packet where the handout writes it, byte for byte.

    A settle is bound to the digest of what was handed out, so re-serialising the same object here
    would read back as a changed handout and refuse the publication it is meant to replay.
    """
    encoded = decision.agent_input
    if caveats:
        packet = json.loads(encoded)
        packet["authority"]["degradation_caveats"] = list(caveats)
        encoded = json.dumps(packet)
    snapshot = pathlib.Path(run_folder.agent_input_file(layout.runs_dir, decision.run_id, claim.job_id, claim.attempt))
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(encoded, encoding="utf-8")
    return snapshot


def _apply_args(run_id, claim, result_file):
    from types import SimpleNamespace

    return SimpleNamespace(run_id=run_id, job=claim.job_id, claim=claim.claim_token, result=result_file, json=False)


def _apply_runtime(layout):
    from types import SimpleNamespace

    return SimpleNamespace(layout=layout, load_spec=None)


@pytest.mark.parametrize(
    ("contract", "payload", "artifact"),
    (
        (
            "recon",
            {
                "recon": {
                    "target": "qa-target",
                    "observations": [{"item": "/admin", "detail": "401 challenge"}],
                }
            },
            "artifacts/recon.json",
        ),
        (
            "environment-preparation",
            {
                "runbook": {
                    "resources": [
                        {
                            "resource": "database",
                            "kind": "dependency",
                            "status": "ready",
                        }
                    ]
                }
            },
            "artifacts/runbook.json",
        ),
        (
            "change-analysis",
            {"analysis": {"summary": "authorization middleware changed"}},
            "change-analysis.json",
        ),
        (
            "discovery",
            {
                "discovery": {
                    "version_fingerprints": [
                        {
                            "component": "api",
                            "version": "1.2.3",
                            "how": "banner",
                            "evidence_seqs": [1],
                        }
                    ],
                    "new_checks": [],
                }
            },
            "artifacts/discovery.json",
        ),
    ),
)
def test_each_simple_contract_strategy_publishes_its_owner_artifact_then_settles(tmp_path, contract, payload, artifact):
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(tmp_path / contract, contract)
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": payload,
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    assert pathlib.Path(layout.runs_dir, decision.run_id, artifact).is_file()
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed"


def test_an_attended_session_settles_a_contract_no_set_command_owns(tmp_path):
    """The attended adapter has to settle every contract the driver hands it, not the subset a `set-*`
    command happens to own. `artifacts/discovery.json`, `artifacts/runbook.json` and
    `artifacts/verify/<job>.json` have no interactive writer at all, so before `workflow-apply` an
    attended run could not pass Phase 3, Phase 6 discovery or Phase 7 — `workflow-complete` records the
    result and checks required outputs, and never reaches the owner that writes them.

    Driven through the CLI handler rather than the applicator, because the applicator is already
    covered: what is new is that a session holding a claim can reach it.
    """
    from dastlib.cli import registry as registry_mod

    _agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(tmp_path, "discovery")
    _stage_handout_packet(layout, decision, claim)
    result_file = _written(
        tmp_path / "result.json",
        {
            "run_id": decision.run_id,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "outcome": "completed",
            "payload": {
                "discovery": {
                    "version_fingerprints": [
                        {
                            "component": "api",
                            "version": "1.2.3",
                            "how": "banner",
                            "evidence_seqs": [1],
                        }
                    ],
                    "new_checks": [],
                }
            },
        },
    )

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 0
    assert pathlib.Path(layout.runs_dir, decision.run_id, "artifacts/discovery.json").is_file(), (
        "the owner artifact the settle exists to produce was not written"
    )
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed"


def test_a_discovery_lead_whose_status_nothing_branches_on_is_refused_rather_than_kept(tmp_path):
    """A `pending` lead becomes a check and a lead the agent settled keeps its verdict. A lead carrying any
    other status — a mis-cased `Pending`, a word of the author's own — would be kept as if settled: no
    check, no backlog row, no rejection, and nothing telling the agent. It is refused instead, before
    anything is written.
    """
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(tmp_path, "discovery")
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "discovery": {
                "new_checks": [
                    {"item": "export of another tenant's row", "status": "Pending", "skill": "authz",
                     "scope": "qa-source"},
                ],
            }
        },
    }
    before = store.ledger(decision.run_id).jobs

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="new_checks status"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    assert not pathlib.Path(run_folder.discovery_file(layout.runs_dir, decision.run_id)).exists()
    assert store.ledger(decision.run_id).jobs == before


def test_a_failed_close_with_a_defective_artifact_is_refused_for_correction_and_keeps_its_claim(tmp_path):
    """A failed close is validated like a completed one, so its session is asked to correct the artifact."""
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(tmp_path, "close", phase="9")
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "failed",
        "detail": "a removal did not take",
        "payload": {
            "cleanup": {"resources": [{"resource": "never-declared", "outcome": "cleaned"}]},
            "skill_growth": {"version": 1, "run_id": decision.run_id, "proposals": []},
        },
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="a resource the run never declared"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    held = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert (held.status, held.failed_attempts) == ("running", 0)


def test_a_close_whose_draft_is_missing_goes_back_for_the_draft_and_keeps_its_cleanup(tmp_path):
    agent_result_mod, layout, _store, claim, decision = _claimed_contract_result_job(tmp_path, "close", phase="9")
    skill = pathlib.Path(layout.project_root) / ".claude/commands/checks/idor.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    skill.write_text("Compare two accounts\n", encoding="utf-8")
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "detail": "nothing to remove",
        "payload": {
            "cleanup": {"resources": []},
            "skill_growth": {"version": 1, "run_id": decision.run_id, "proposals": [
                {"path": ".claude/commands/checks/idor.md", "check_id": "AUTHZ"}]},
        },
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="no readable draft"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    kept = json.loads(pathlib.Path(run_folder.cleanup_file(layout.runs_dir, decision.run_id)).read_text())
    assert (kept["job_id"], kept["attempt"]) == (claim.job_id, claim.attempt)


def _sealed_launch(layout, run_id, *, mode="attended"):
    """Arm the run's Phase-0 authority, which is the baseline a settle's child jobs are measured against."""
    write_sealed_launch(layout.runs_dir, run_id, target="qa-target", mode=mode,
                        database_path=layout.database_path)
    return pathlib.Path(run_folder.workflow_launch_file(layout.runs_dir, run_id))


def _research_job_minting_a_check(tmp_path):
    """A claimed `research` job — one of the contracts whose result may extend the worklist — with the
    evidence its payload cites, and a result that publishes one child check."""
    _agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "research", job_fields={"required_outputs": ["operator-objective-result"]}
    )
    skill = pathlib.Path(layout.project_root) / ".claude/commands/checks/auth.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    skill.write_text((TEST_CHECKS / "auth.md").read_text())
    evidence = pathlib.Path(layout.runs_dir, decision.run_id, "evidence", "auto")
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("delegated access reaches a second tenant\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n", encoding="utf-8"
    )
    # The surface the run was armed to test, which is what a child job's scope is checked against.
    armed = pathlib.Path(run_folder.scoped_assets_file(layout.runs_dir, decision.run_id))
    armed.parent.mkdir(parents=True, exist_ok=True)
    armed.write_text(json.dumps({"version": 1, "all": ["qa.example.test"]}), encoding="utf-8")
    _stage_handout_packet(layout, decision, claim)
    result_file = _written(
        tmp_path / "result.json",
        {
            "run_id": decision.run_id,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "outcome": "completed",
            "new_jobs": [
                {
                    "purpose": "check",
                    "objective": "probe the delegated-access path",
                    "skill": "auth",
                    "scope": ["qa.example.test"],
                    "inputs": ["delegated-access"],
                }
            ],
            "payload": {
                "summary": "Delegated access reaches a second tenant.",
                "evidence_seqs": [1],
                "evidence_files": ["evidence/auto/0001.txt"],
            },
        },
    )
    return layout, store, claim, decision, result_file


def test_a_settle_mints_the_child_jobs_its_result_publishes(tmp_path):
    """A result may extend the run's worklist, and that is how research and verification reach the work
    they found. The settle now carries the run's sealed authority, so the child job has to still arrive."""
    from dastlib.cli import registry as registry_mod

    layout, store, claim, decision, result_file = _research_job_minting_a_check(tmp_path)
    _sealed_launch(layout, decision.run_id)

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 0
    minted = [row.proposal for row in store.ledger(decision.run_id).waiting_questions]
    assert [row.agent_contract for row in minted] == ["check"], (
        "the child check the result published did not reach the ledger"
    )
    assert minted[0].origin == "agent"


def _a_discovery_lead_up_for_review(tmp_path):
    """A Phase 6 run whose discovery published one lead through the real result boundary, with its review handed out."""
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path)
    skill = tmp_path / ".claude/commands/checks/idor.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    skill.write_text((TEST_CHECKS / "idor.md").read_text())
    _write_state(runs_dir, run_id, phase="6")
    _write_plan(runs_dir, run_id, {"floor": []})
    scoped = pathlib.Path(run_folder.scoped_assets_file(str(runs_dir), run_id))
    scoped.parent.mkdir(parents=True, exist_ok=True)
    scoped.write_text(json.dumps({"version": 1, "all": ["qa.example.test"]}), encoding="utf-8")
    store = _store(runs_dir)
    parent = store.add_job(
        run_id,
        WorkflowJob(
            job_id="discovery-result",
            purpose="discover",
            objective="Find follow-up checks",
            phase="6",
            agent_contract="discovery",
            agent_execution_version=1,
            required_outputs=["artifacts/discovery.json"],
        ),
    )
    claim = store.claim(run_id, "runner", job_id=parent.job_id)
    packet = check_handout(runs_dir, run_id, claim, scenario_contract="fixture")
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="discovery",
        agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(required_outputs=tuple(claim.required_outputs)),
    )
    layout = instance_layout(tmp_path, runs_dir=runs_dir)
    bind_plan_values(layout, run_id)
    raw_result = {
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "discovery": {
                "version_fingerprints": [],
                "new_checks": [
                    {
                        "item": "delegated object read",
                        "skill": "idor",
                        "scope": "qa.example.test",
                        "reason": "the discovery response exposed another tenant id",
                        "status": "pending",
                    }
                ],
            }
        },
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=raw_result) == "completed"
    (question,) = store.ledger(run_id).waiting_questions
    child = question.proposal
    # The phase's own discovery pass is still owed, and a review waits until the phase has no work left.
    own_pass = _advance(store, run_id, _Stages(runs_dir, run_id), mode="attended")
    assert own_pass.work_order.agent_contract == "discovery"
    store.complete(run_id, own_pass.job_id, own_pass.claim_token, {"outcome": "settled"})
    review = _advance(store, run_id, _Stages(runs_dir, run_id), mode="attended")
    assert review.work_order.agent_contract == "queue-review"
    return runs_dir, run_id, store, parent, child, review


def test_an_admitted_discovery_lead_becomes_the_next_runnable_check(tmp_path):
    """A discovery result is valuable only if its admitted lead crosses the real result/store/dispatcher
    boundary and reaches a check agent with the exact obligation needed to settle it."""
    runs_dir, run_id, store, parent, child, review = _a_discovery_lead_up_for_review(tmp_path)
    store.record_question_reviews(run_id, [QuestionRuling(
        question=child.job_id, title="Another tenant's id", decision="new", grounds="lead",
        reason="the response exposed another tenant id",
    )])
    store.complete(run_id, review.job_id, review.claim_token, {"outcome": "settled"})
    handed = _advance(store, run_id, _Stages(runs_dir, run_id), mode="attended")

    assert handed.kind == "RUN_AGENT"
    assert handed.job_id == child.job_id
    assert handed.work_order.parent_job_id == parent.job_id
    assert handed.work_order.scope == ["qa.example.test"]
    assert handed.work_order.inputs == ["delegated object read"]
    assert handed.work_order.agent_contract == "check"
    assert handed.work_order.agent_execution_version == 1
    assert handed.work_order.required_outputs == ["verdicts:inputs"]


def test_a_lead_whose_review_keeps_failing_is_checked_all_the_same(tmp_path):
    """One lost session costs the review a retry, not the review; when every retry is lost, the lead still runs."""
    runs_dir, run_id, store, _parent, child, review = _a_discovery_lead_up_for_review(tmp_path)

    handouts = 0
    handed = review
    while handed.job_id == review.job_id:
        handouts += 1
        assert handouts <= RetryPolicy().max_attempts, "the review was handed out past its bound"
        store.fail(run_id, handed.job_id, handed.claim_token, {"outcome": "failed", "detail": "the session was lost"})
        handed = _advance(store, run_id, _Stages(runs_dir, run_id), mode="attended")

    assert handouts == RetryPolicy().max_attempts
    assert (handed.kind, handed.job_id) == ("RUN_AGENT", child.job_id)


def test_a_settle_refuses_to_mint_work_against_a_launch_edited_after_admission(tmp_path):
    """A child job carries the run's copied authority into work a session will execute, so the
    engagement it was admitted with is what bounds it. An agent that widened `work/launch.json` after
    Phase 0 and then published work against it is what the seal catches, and the settle is where that
    widened authority would first be copied onto real work.
    """
    from dastlib.cli import registry as registry_mod

    layout, store, claim, decision, result_file = _research_job_minting_a_check(tmp_path)
    launch_file = _sealed_launch(layout, decision.run_id)
    launch_file.write_text(
        json.dumps(
            {
                "run_id": decision.run_id,
                "target": "qa-target",
                "mode": "attended",
                "phase_0_prepared": True,
                "scope": ["*.example.test"],
            }
        ),
        encoding="utf-8",
    )
    before = {row.job_id for row in store.ledger(decision.run_id).jobs}

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 3
    assert {row.job_id for row in store.ledger(decision.run_id).jobs} == before, (
        "no work may be minted against an authority that changed after admission"
    )


def test_an_attended_settle_cannot_waive_a_required_validation_the_ledger_assigned(tmp_path):
    """A required validation factor is a condition the operator put on the job's answer, so a result
    reporting it `failed` cannot settle the job `completed`. The `required` flag is read from the ledger
    row rather than from the settling party, and the ledger's own backstop checks only that an outcome
    is present — so this is the one place the condition is enforced.
    """
    from dastlib.cli import registry as registry_mod

    _agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path,
        "discovery",
        job_fields={
            "validation_requirements": [{"id": "PRODVAL-1", "objective": "reproduce on prod", "required": True}]
        },
    )
    _stage_handout_packet(layout, decision, claim)
    result_file = _written(
        tmp_path / "result.json",
        {
            "run_id": decision.run_id,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "outcome": "completed",
            "validation_requirements": [{"id": "PRODVAL-1", "outcome": "failed", "detail": "no access"}],
            "payload": {"discovery": {"version_fingerprints": [], "new_checks": []}},
        },
    )

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 4
    assert not pathlib.Path(layout.runs_dir, decision.run_id, "artifacts/discovery.json").exists()
    held = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert held.status == "running", "a refused settle must leave the claim with the session"


def test_an_attended_settle_cannot_waive_the_run_degradation_it_was_handed(tmp_path):
    """A caveat is what the run could not measure — "prod could not be reached" — and every verdict
    built on the job has to carry it, so a reader of the finding sees the gap. The settling session is
    the party the check binds, so the caveat is read from the handout's own packet: a result that drops
    it is refused and the job stays open, whatever the settle claims about its own obligations.
    """
    from dastlib.cli import registry as registry_mod

    _agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(tmp_path, "discovery")
    _stage_handout_packet(layout, decision, claim, caveats=["prod could not be reached; test stand only"])
    result_file = _written(
        tmp_path / "result.json",
        {
            "run_id": decision.run_id,
            "job_id": claim.job_id,
            "attempt": claim.attempt,
            "outcome": "completed",
            "payload": {
                "discovery": {
                    "version_fingerprints": [
                        {
                            "component": "api",
                            "version": "1.2.3",
                            "how": "banner",
                            "evidence_seqs": [1],
                        }
                    ],
                    "new_checks": [],
                }
            },
        },
    )

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 4
    assert not pathlib.Path(layout.runs_dir, decision.run_id, "artifacts/discovery.json").exists()
    held = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert held.status == "running", "a refused settle must leave the claim with the session"


def test_research_strategy_keeps_the_operator_answer_in_the_durable_job_result(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "research", job_fields={"required_outputs": ["operator-objective-result"]}
    )
    evidence = pathlib.Path(layout.runs_dir, decision.run_id, "evidence", "auto")
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("observed delegated access\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "summary": "Delegated access is restricted to the selected asset.",
            "evidence_seqs": [1],
            "evidence_files": ["evidence/auto/0001.txt"],
        },
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    job = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    stored = json.loads(pathlib.Path(layout.runs_dir, decision.run_id, job.result_ref).read_text(encoding="utf-8"))
    assert stored["operator_objective_result"] == result["payload"]


def test_report_strategy_redacts_model_text_before_json_and_html_publication(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from dastlib.workflow import agent_result_evidence as result_evidence_mod

    secret = "agent-visible-secret-value"
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path,
        "report",
        job_fields={"queue_item": source_item, "inputs": [source_item]},
        prepared_context={"report_kind": "curated"},
    )
    monkeypatch.setattr(
        agent_result_mod.secret_scrub_mod,
        "project_redactor",
        lambda *_args, **_kwargs: ProjectRedactor(((secret, "account.password"),), ()),
    )
    monkeypatch.setattr(
        result_evidence_mod.targets_mod,
        "load_target_spec",
        lambda *_args, **_kwargs: SimpleNamespace(product_family="qa-product"),
    )
    monkeypatch.setattr(
        result_evidence_mod.finding_reports_mod,
        "render_finding",
        lambda _connection, _run_id, finding, _output, **_kwargs: f"<html><body>{finding.summary}</body></html>",
    )
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "kind": "curated",
            "finding": {
                "target": "qa-target",
                "title": source_item,
                "asset": "https://qa.example.test",
                "summary": f"The response exposed {secret} to another tenant.",
                "source_item": source_item,
                "severity": {"label": "High", "score": 8.1},
                "impact": ["A tenant can read another tenant's object."],
                "steps": [{"action": "Request another tenant's object", "from_seqs": [1]}],
                "evidence": [{"label": "response", "snippet": f"token={secret}"}],
                "cwe": 639,
                "endpoints": [
                    {
                        "protocol": "https",
                        "host": "qa.example.test",
                        "path": "objects/{id}",
                    }
                ],
                "remediation": "Bind the object lookup to the authenticated tenant.",
            },
        },
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    published = list(pathlib.Path(layout.reports_dir).rglob("*.json")) + list(
        pathlib.Path(layout.reports_dir).rglob("*.html")
    )
    assert published
    bodies = [path.read_text(encoding="utf-8") for path in published]
    assert all(secret not in body for body in bodies)
    assert any("redacted:account.password" in body for body in bodies)


def _curated_report_result(decision, claim, source_item, *, endpoint=None, extra=None):
    finding = {
        "target": "qa-target",
        "title": source_item,
        "asset": "https://qa.example.test",
        "summary": "A tenant can read another tenant's object.",
        "source_item": source_item,
        "severity": {"label": "High", "score": 8.1},
        "impact": ["A tenant can read another tenant's object."],
        "steps": [{"action": "Request another tenant's object", "from_seqs": [1]}],
        "evidence": [{"label": "response", "snippet": "status=200"}],
        "cwe": 639,
        "endpoints": [
            endpoint
            or {
                "protocol": "https",
                "host": "qa.example.test",
                "path": "objects/{id}",
            }
        ],
        "remediation": "Bind the object lookup to the authenticated tenant.",
    }
    return {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {"kind": "curated", "finding": finding},
        **(extra or {}),
    }


def _published_finding(layout):
    sidecars = [
        path
        for path in pathlib.Path(layout.reports_dir).rglob("*.json")
        if "finding" in json.loads(path.read_text(encoding="utf-8"))
        or "endpoints" in json.loads(path.read_text(encoding="utf-8"))
    ]
    assert sidecars, "the report strategy published no finding sidecar"
    return json.loads(sidecars[0].read_text(encoding="utf-8"))


def _report_strategy_fixture(tmp_path, monkeypatch, source_item, kind="curated"):
    from types import SimpleNamespace

    from dastlib.workflow import agent_result_evidence as result_evidence_mod

    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "report", job_fields={"queue_item": source_item, "inputs": [source_item]},
        prepared_context={"report_kind": kind},
    )
    monkeypatch.setattr(
        result_evidence_mod.targets_mod,
        "load_target_spec",
        lambda *_args, **_kwargs: SimpleNamespace(product_family="qa-product"),
    )
    # Both renderers, because the applicator picks one by the prepared kind: patching only the curated
    # one leaves the inconclusive route reaching the real template root.
    for renderer in ("render_finding", "render_inconclusive_finding"):
        monkeypatch.setattr(
            result_evidence_mod.finding_reports_mod,
            renderer,
            lambda _connection, _run_id, finding, _output, **_kwargs: f"<html>{finding.summary}</html>",
        )
    return agent_result_mod, layout, store, claim, decision


@pytest.mark.parametrize("unstorable", [
    {"payload": "CONNECT\n\n\x00"},
    # Within its width as written, and past it once the credential in it is replaced by its marker.
    {"component_version": "s3cret-value" + "v" * 87},
])
def test_a_report_the_export_would_leave_out_is_refused_to_its_author(tmp_path, monkeypatch, unstorable):
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(tmp_path, monkeypatch, source_item)
    monkeypatch.setattr(agent_result_mod.secret_scrub_mod, "project_redactor",
                        lambda *_args, **_kwargs: ProjectRedactor((("s3cret-value", "account.password"),), ()))
    result = _curated_report_result(decision, claim, source_item)
    result["payload"]["finding"].update({"component_name": "broker", **unstorable})

    with pytest.raises(agent_result_mod.AgentResultInvalid):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    assert not list(pathlib.Path(layout.reports_dir).rglob("*.json"))


def _inconclusive_report_result(decision, claim, source_item):
    """A lead an agent could not settle, in the shape its contract accepts."""
    return {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "kind": "inconclusive",
            "finding": {
                "target": "qa-target",
                "title": source_item,
                "asset": "https://qa.example.test",
                "summary": "The handler looks up the object before the tenant check.",
                "source_item": source_item,
                "confidence": "medium",
                "severity_estimate": "High",
                "business_impact": ["Cross-tenant exposure if reachable."],
                "why_not_confirmed": "No second tenant was provisioned on this stand.",
                "citations": [{"file": "objects.py", "line": "42", "snippet": "get(id)", "why": "the lookup"}],
                "cwe": 639,
                "endpoints": [{"protocol": "https", "host": "qa.example.test", "path": "objects/{id}"}],
            },
        },
    }


def test_every_contracts_agent_schema_omits_exactly_what_that_contract_refuses():
    """A field the applicator does not keep is never advertised to the agent that must fill the schema in.

    Both sides read the contract's own declarations, so a contract cannot invite a result it will then
    drop or refuse — and the agent has no way to learn from the schema that the field was a trap. The
    envelope's permissions and the payload's withheld fields are checked together because they are one
    claim about one schema; checking only the envelope passed while the payload half went unbuilt.
    """
    from dastlib.domain.workflow_models import LaunchMode
    from dastlib.workflow import agent_contracts as agent_contracts_mod

    def declared_properties(node):
        """Every property name declared at every object in a schema, including its `$defs`."""
        if isinstance(node, dict):
            names = set(node.get("properties") or ()) if node.get("type") == "object" else set()
            return names.union(*(declared_properties(child) for child in node.values()), set())
        if isinstance(node, list):
            return set().union(*(declared_properties(child) for child in node), set())
        return set()

    judged_payload_withholding = set()
    judged_modes = set()
    for name, contract in agent_contracts_mod.AGENT_CONTRACTS.items():
        for mode in LaunchMode:
            # Expectation comes from the permissions the registry declares, never from the derivation
            # under test: reading both from one side would pass however the schema behaved.
            delegating = contract.allow_operation
            permitted = {
                "new_jobs": contract.allow_new_jobs,
                "scope_relations": contract.allow_scope_relations,
                "host_packages": contract.allow_host_packages,
                "operation": delegating,
            }
            # The contract's own accessor, which is what `agent_input` hands the session: composing
            # the arguments here instead would check the derivation while the call site drifted.
            schema = contract.result_schema(mode)
            offered = set(schema.get("properties", {}))
            outcomes = schema["properties"]["outcome"].get("enum")
            # A contract that may wait leaves the model's own outcomes in place; one that may not
            # narrows them, so `waiting` is unreachable from the schema as well as from the field.
            assert (outcomes is None or "waiting" in outcomes) is delegating, (
                f"{name} under {mode} offers outcomes {outcomes} while delegating is {delegating}"
            )
            judged_modes.add((name, str(mode)))
            for field, allowed in permitted.items():
                assert (field in offered) is allowed, (
                    f"{name} under {mode} offers {field}={field in offered} while permitting it is {allowed}"
                )
        schema = contract.result_schema()

        everywhere = declared_properties(schema)
        for field in contract.withheld_payload_fields:
            judged_payload_withholding.add(f"{name}.{field}")
            assert field not in everywhere, f"{name} offers payload field {field!r} that its applicator drops"
        if contract.withheld_payload_fields:
            # The sibling proves the walk reaches the payload model at all: without it, a schema that
            # declared no payload properties whatsoever would satisfy the assertion above.
            sibling = {"report": "finding", "close": "check_id", "skill-revision": "addressed",
                       "skill-audit": "defects", "check": "evidence_seqs",
                       "prodval": "evidence_seqs", "retest": "evidence_seqs"}.get(name, "new_checks")
            assert sibling in everywhere, (
                f"{name}'s payload model is absent from the schema, so withholding proves nothing"
            )

    assert judged_payload_withholding, (
        "no contract withholds a payload field; this half of the check would then prove nothing"
    )
    assert judged_modes == {
        (name, str(mode)) for name in agent_contracts_mod.AGENT_CONTRACTS for mode in LaunchMode
    }, "every contract is judged under every launch mode, so a mode cannot go unchecked"


def _assignment(**fields):
    from dastlib.domain import agent_execution_models as execution_models

    return execution_models.AgentAssignment(purpose="purpose", objective="objective", **fields)


def test_the_result_schema_demands_exactly_the_requirements_the_job_was_assigned():
    """The host refuses a result missing an assigned row, so the schema must not let the agent leave it out."""
    from dastlib.workflow.agent_contracts import contract_for

    contract = contract_for("environment-preparation")
    schema = contract.result_schema(assignment=_assignment(
        validation_requirements=[{"id": "preparation-postconditions", "objective": "verify"}]))
    rows = schema["properties"]["validation_requirements"]

    assert "validation_requirements" in schema["required"]
    assert (rows["minItems"], rows["maxItems"]) == (1, 1)
    assert rows["items"]["properties"]["id"]["enum"] == ["preparation-postconditions"]
    assert rows["items"]["additionalProperties"] is False
    unassigned = contract.result_schema(assignment=_assignment())
    assert "validation_requirements" not in unassigned["required"]
    assert unassigned["properties"]["validation_requirements"]["maxItems"] == 0


@pytest.mark.parametrize("contract", ["check", "prodval"])
def test_the_result_schema_demands_the_verdicts_the_job_was_assigned(contract):
    """The host refuses a verdict without these fields, so the schema must not offer them as optional."""
    from dastlib.workflow.agent_contracts import contract_for

    schema = contract_for(contract).result_schema(assignment=_assignment(result_slots=[
        {"check_id": name, "target": "https://qa.example.test", "expected_revision": 0} for name in ("AUTHZ", "CSRF")
    ]))
    verdict = schema["$defs"]["AuthoredCheckResult"]
    results = schema["$defs"]["CheckPayload"]["properties"]["results"]

    assert {"target", "item", "status", "check_id", "evidence_seqs"} == set(verdict["required"])
    assert verdict["properties"]["check_id"]["enum"] == ["AUTHZ", "CSRF"]
    assert set(verdict["properties"]["status"]["enum"]) == {"vuln", "safe", "inconclusive", "not-tested"}
    assert (results["minItems"], results["maxItems"]) == (2, 2)


@pytest.mark.parametrize("status", ["VULN", "vulnerable", ""])
def test_an_answer_whose_status_is_not_a_verdict_goes_back_before_anything_is_recorded(tmp_path, status):
    """Any other spelling would pass the evidence rule as no verdict and still be published as one."""
    application, layout, _store_, claim, decision = _claimed_contract_result_job(
        tmp_path, "prodval", job_fields={
            "queue_name": "prodval", "queue_item": "delegated object", "inputs": ["delegated object"],
            "scope": ["qa-source"], "validation_asset": "https://prod.example.test",
        },
    )
    _one_recorded_source_verdict(layout, decision.run_id)
    decision = decision.model_copy(update={"work_order": claim})
    recorded = pathlib.Path(layout.runs_dir, decision.run_id, "check_results.json")
    before = recorded.read_text(encoding="utf-8")

    with pytest.raises(application.AgentResultInvalid, match="status") as refused:
        application.apply_agent_result(layout=layout, decision=decision, raw_result={
            "run_id": decision.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"results": [{"verdict": {
                "target": "https://prod.example.test", "item": "delegated object", "status": status,
                "hypothesis": "", "reasoning": "seen", "evidence_seqs": "", "check_id": "PRODVAL-DISC-1",
            }}]},
        })

    assert not isinstance(refused.value, application.AgentResultRejected)
    assert recorded.read_text(encoding="utf-8") == before


def test_a_refused_requirement_answer_names_the_ids_the_job_was_assigned(tmp_path):
    application, layout, _store_, claim, decision = _claimed_contract_result_job(
        tmp_path, "environment-preparation", phase="3",
        job_fields={"validation_requirements": [ValidationRequirement(id="postconditions", objective="verify")]},
    )
    decision = decision.model_copy(update={"work_order": claim})

    with pytest.raises(application.AgentResultInvalid, match=r"assigned \['postconditions'\], returned \[\]"):
        application.apply_agent_result(layout=layout, decision=decision, raw_result={
            "run_id": decision.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"runbook": {"notes": ["nothing to prepare"]}},
        })


def test_a_result_carrying_a_refused_field_is_settled_and_the_drop_is_announced(tmp_path, monkeypatch):
    """A field the contract does not accept costs a reported note, not the whole attempt.

    Refusing here discards an agent's completed work and re-runs it from an empty context; the value is
    still the agent's own proposal, so the drop is announced rather than made silently.
    """
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(tmp_path, monkeypatch, source_item)
    # A report proposes follow-up work through `new_jobs`; relating a new asset to the engagement is
    # the check's own evidence-backed claim, so this contract refuses it.
    result = _curated_report_result(
        decision,
        claim,
        source_item,
        extra={"scope_relations": [{"asset": "other.example.test", "relation": "same-service"}]},
    )

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    assert _published_finding(layout)
    announced = [
        event.message for event in store.ledger(decision.run_id).events if event.operation == "agent-result-normalized"
    ]
    assert announced == ["dropped fields this contract does not accept: scope_relations"]


def test_an_endpoint_written_with_its_url_separator_is_stored_host_relative(tmp_path, monkeypatch):
    """`/a/b` and `a/b` name the same location, so which side of the separator it starts on is settled here.

    The alternative is refusing a complete, evidence-backed finding over punctuation, which costs one
    agent attempt per occurrence and teaches the agent nothing it can generalise.
    """
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(tmp_path, monkeypatch, source_item)
    result = _curated_report_result(
        decision,
        claim,
        source_item,
        endpoint={
            "protocol": "https",
            "host": "qa.example.test",
            "path": "/objects/{id}",
            "query": "?tenant=2",
            "fragment": "#body",
        },
    )

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    endpoint = _published_finding(layout)["endpoints"][0]
    assert (endpoint["path"], endpoint["query"], endpoint["fragment"]) == ("objects/{id}", "tenant=2", "body")


def test_the_operator_line_names_the_production_verdict_the_run_measured(tmp_path, monkeypatch):
    """The line an operator reads, and the tracker issue filed beside it, come from the bound finding.

    Both are assembled from the one object the applicator binds — the author left production blank and
    the run's own verdict on the production asset answered it, so a line built from the payload would
    tell the operator nothing about the thing they read a finding line for.
    """
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(tmp_path, monkeypatch, source_item)
    runs_dir = pathlib.Path(layout.runs_dir)
    _armed(runs_dir, decision.run_id, {
        "name": "qa-target",
        "assets": [{"id": "app"}],
        "environments": {
            "default_tier": "test",
            "test": {"rules": "full", "addresses": {"app": "https://stage.example.test"}},
            "prod": {"rules": "controlled-write", "addresses": {"app": "https://qa.example.test"}},
        },
    })
    (runs_dir / decision.run_id / "check_results.json").write_text(
        json.dumps([{
            "target": "https://qa.example.test", "item": source_item, "status": "vuln", "check_id": "BOLA",
        }]),
        encoding="utf-8",
    )

    assert agent_result_mod.apply_agent_result(
        layout=layout, decision=decision, raw_result=_curated_report_result(decision, claim, source_item),
    ) == "completed"

    assert _published_finding(layout)["prod_status"] == "prod-vulnerable", \
        "the published finding did not take the production verdict this run measured"
    lines = [event.message for event in store.ledger(decision.run_id).events
             if event.operation == "finding-stored"]
    assert lines, "storing a finding announced nothing to the operator"
    assert "prod-vulnerable" in lines[-1], \
        f"the operator's line omits the production verdict the published finding carries: {lines[-1]!r}"


def test_a_report_session_s_own_production_claim_is_not_published(tmp_path, monkeypatch):
    """A run whose target names no production address keeps the status a published report already states, and a
    session's claim is not that: nothing in the run measured it."""
    source_item = "Cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(tmp_path, monkeypatch, source_item)
    result = _curated_report_result(decision, claim, source_item)
    result["payload"]["finding"]["prod_status"] = "prod-safe"

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"

    assert _published_finding(layout).get("prod_status", "") == "", "a status nobody measured was published"
    assert any("prod_status" in event.message for event in store.ledger(decision.run_id).events), \
        "the operator was not told the session's claim was dropped"


def test_an_inconclusive_report_job_publishes_its_lead_and_announces_it(tmp_path, monkeypatch):
    """The other half of the report contract: a lead a human must pick up is published like a finding.

    Every other case here drives the curated kind, so the inconclusive route — a different store owner,
    a different renderer, a different sidecar suffix — reached phase 8 with nothing holding it. A break
    there costs a run every lead it raised, at the phase that hands them over.
    """
    source_item = "Possible cross-tenant object read"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(
        tmp_path, monkeypatch, source_item, kind="inconclusive")

    assert agent_result_mod.apply_agent_result(
        layout=layout, decision=decision,
        raw_result=_inconclusive_report_result(decision, claim, source_item),
    ) == "completed"

    published = _published_finding(layout)
    assert published["why_not_confirmed"] == "No second tenant was provisioned on this stand.", \
        "the published lead lost the gating artifact a human needs to settle it"
    lines = [event.message for event in store.ledger(decision.run_id).events
             if event.operation == "finding-stored"]
    assert lines and "inconclusive finding stored" in lines[-1], \
        f"the operator was not told a lead was raised: {lines!r}"


@pytest.mark.parametrize("raised_for_it", [True, False])
def test_a_written_report_replaces_the_ones_the_run_no_longer_stands_behind(tmp_path, monkeypatch, raised_for_it):
    """Its own of the other kind, from before a ruling, and that of a finding left to it. Every reader lists what the
    report tree holds. A report not yet written from the finding left to it replaces only its own."""
    from dastlib.domain.finding_models import CuratedFinding, InconclusiveFinding
    from dastlib.workflow import agent_result_evidence as result_evidence_mod

    item, left_item = "Possible cross-tenant object read", "Object read on the alias"
    agent_result_mod, layout, store, claim, decision = _report_strategy_fixture(
        tmp_path, monkeypatch, item, kind="inconclusive")
    keeper = {"target": "https://qa.example.test", "item": item, "check_id": "KEEP", "status": "inconclusive",
              "reasoning": "the lookup precedes the tenant check"}
    left = {**keeper, "item": left_item, "check_id": "LEFT", "left_to_report": "",
            "ceded": [{"subject": "the lookup", "owner_verdict_id": result_identity(keeper)}]}
    pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).write_text(json.dumps([keeper, left]))
    with store._ledger_lock(decision.run_id):
        ledger = store._load_ledger(decision.run_id)
        job = store._job(ledger, claim.job_id)
        job.queue_name, job.source_verdict_id = "report", result_identity(keeper)
        job.raised_for = {result_identity(left): ["inconclusive", "whole", "the lookup"]} if raised_for_it else {}
        store._write_ledger(decision.run_id, ledger)
    lead = _inconclusive_report_result(decision, claim, item)
    curated = _curated_report_result(decision, claim, item)["payload"]["finding"]
    for finding in (
        CuratedFinding.model_validate({**curated, "asset": keeper["target"]}),
        InconclusiveFinding.model_validate(
            {**lead["payload"]["finding"], "source_item": left_item, "title": left_item}),
    ):
        result_evidence_mod.artifact_store_mod.store_finding(
            finding, run_id=decision.run_id, redactor=ProjectRedactor((), ()),
            **result_evidence_mod._finding_publication(layout))

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=lead) == "completed"
    withdraw_replaced(store, decision.run_id, layout=layout)

    stored = finding_sidecar.for_run(layout.reports_dir, decision.run_id)
    assert [(row.source_item, row.inconclusive) for row in sorted(stored, key=lambda row: row.source_item)] == (
        [(item, True)] if raised_for_it else [(left_item, True), (item, True)])
    assert len(list(pathlib.Path(layout.reports_dir).rglob("*.html"))) == len(stored)

    pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps([{**keeper, "status": "safe"}, {**left, "status": "safe"}]))
    withdraw_replaced(store, decision.run_id, layout=layout)
    assert finding_sidecar.for_run(layout.reports_dir, decision.run_id) == [], "a cleared finding is still shown"


def test_report_strategy_refuses_a_schema_valid_kind_for_the_wrong_source_status(tmp_path):
    from dastlib.workflow import agent_result as agent_result_mod

    source_item = "Unconfirmed cross-tenant object read"
    _, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path,
        "report",
        job_fields={"queue_item": source_item, "inputs": [source_item]},
        prepared_context={"report_kind": "inconclusive"},
    )
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "kind": "curated",
            "finding": {"source_item": source_item},
        },
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="does not match prepared source kind"):
        agent_result_mod.apply_agent_result(
            layout=layout,
            decision=decision,
            raw_result=result,
        )
    assert not pathlib.Path(layout.reports_dir).exists()


def _one_recorded_source_verdict(layout, run_id):
    """One planned row, its evidence and its recorded inconclusive verdict; returns the results file."""
    _write_plan(
        pathlib.Path(layout.runs_dir),
        run_id,
        {"floor": [{"id": "DISC-1", "item": "delegated object", "target": "qa-source", "skill": "authz"}]},
    )
    evidence = pathlib.Path(layout.runs_dir, run_id, "evidence", "auto")
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("authorization response\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    check_results = pathlib.Path(run_folder.check_results_file(layout.runs_dir, run_id))
    check_results.write_text(
        json.dumps(
            [
                {
                    "target": "qa-source",
                    "item": "delegated object",
                    "status": "inconclusive",
                    "hypothesis": "another tenant object may be readable",
                    "reasoning": "the first response needs an independent challenge",
                    "evidence_seqs": "1",
                    "evidence_files": "evidence/auto/0001.txt",
                    "check_id": "DISC-1",
                }
            ]
        ),
        encoding="utf-8",
    )
    return check_results


def _assigned_the_recorded_source(decision, check_results):
    """The verify decision whose packet names the recorded verdict as its candidate."""
    from dastlib.domain.check_result_models import PublishedCheckResult
    from dastlib.workflow.agent_input_models import PacketVerdict

    packet = json.loads(decision.agent_input)
    packet["prepared_context"]["candidate"] = PacketVerdict.of(
        PublishedCheckResult.model_validate(json.loads(check_results.read_text())[0])
    ).model_dump(mode="json")
    return decision.model_copy(update={"agent_input": json.dumps(packet)})


def test_a_confirmed_ruling_with_a_trace_the_audit_rejects_is_refused_for_correction(tmp_path):
    """A CONFIRMED ruling replaces the verdict's trace, so its trace meets the audit's bar or is corrected."""
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "verify",
        job_fields={"queue_name": "verify", "queue_item": "delegated object", "scope": ["qa-source"]},
    )
    decision = _assigned_the_recorded_source(decision, _one_recorded_source_verdict(layout, decision.run_id))
    result = {
        "run_id": decision.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
        "payload": {
            "verification": {
                "item": "delegated object", "target": "qa-source", "verdict": "CONFIRMED",
                "decisive_evidence": "the independent request returned the other tenant's object",
            },
            "ruling": "CONFIRMED",
            "decision": {"verdict": "vuln", "flow": [{"seq": "1", "why": ""}], "conclusion": "vuln"},
        },
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="decision trace the audit rejects"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    held = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert held.status == "running"


@pytest.mark.parametrize(
    ("contract", "job_fields", "check_id", "verdict_target"),
    (
        (
            "verify",
            {"queue_name": "verify", "queue_item": "delegated object", "scope": ["qa-source"]},
            "DISC-1",
            "qa-source",
        ),
        (
            "prodval",
            {
                "queue_name": "prodval",
                "queue_item": "delegated object",
                "inputs": ["delegated object"],
                "scope": ["qa-source"],
                "validation_asset": "https://prod.example.test",
            },
            "PRODVAL-DISC-1",
            "https://prod.example.test",
        ),
    ),
)
def test_verify_and_prodval_strategies_publish_consumer_visible_verdicts(
    tmp_path, contract, job_fields, check_id, verdict_target
):
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path / contract, contract, job_fields=job_fields
    )
    check_results = _one_recorded_source_verdict(layout, decision.run_id)
    if contract == "verify":
        decision = _assigned_the_recorded_source(decision, check_results)
        payload = {
            "verification": {
                "item": "delegated object",
                "target": "qa-source",
                "verdict": "FALSE-POSITIVE",
                "decisive_evidence": "the independent request was denied",
            },
            "ruling": "FALSE-POSITIVE",
        }
    else:
        # The engine assigns a production-validation slot from the source verdict, which this fixture
        # writes after the claim; the handout is rebuilt here so it reserves what the result answers.
        from dastlib.workflow import result_identity as result_identity_mod

        packet = json.loads(decision.agent_input)
        packet["assignment"]["result_slots"] = [
            slot if isinstance(slot, dict) else slot.model_dump(mode="json")
            for slot in result_identity_mod.assigned_result_slots(layout.runs_dir, decision.run_id, claim)
        ]
        decision = decision.model_copy(update={"agent_input": json.dumps(packet)})
        payload = {
            "results": [
                {
                    "verdict": {
                        "target": verdict_target,
                        "item": "delegated object",
                        "status": "safe",
                        "hypothesis": "the source-tier issue may reproduce in production",
                        "reasoning": "the controlled production asset denied the same operation",
                        "evidence_seqs": "1",
                        "evidence_files": "evidence/auto/0001.txt",
                        "check_id": check_id,
                    }
                }
            ]
        }
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": payload,
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    rows = json.loads(check_results.read_text(encoding="utf-8"))
    assert any(row["check_id"] == check_id and row["status"] == "safe" for row in rows)
    if contract == "verify":
        assert pathlib.Path(run_folder.verify_dir(layout.runs_dir, decision.run_id), f"{claim.job_id}.json").is_file()


def test_a_ruling_on_an_older_revision_of_its_verdict_is_refused_and_the_newer_revision_stands(tmp_path):
    """A verify packet carries the revision of the verdict it was built from, and the verdict can be
    republished while the session works. Published anyway, the ruling would overwrite what was recorded
    after the agent read it, so its publication is held with the conflict named and the stored verdict is
    left as it is.
    """
    from dastlib.domain.check_result_models import PublishedCheckResult
    from dastlib.workflow.agent_input_models import PacketVerdict

    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path / "verify-stale",
        "verify",
        job_fields={"queue_name": "verify", "queue_item": "delegated object", "scope": ["qa-source"]},
    )
    runs_dir = pathlib.Path(layout.runs_dir)
    _write_plan(
        runs_dir,
        decision.run_id,
        {"floor": [{"id": "DISC-1", "item": "delegated object", "target": "qa-source", "skill": "authz"}]},
    )
    evidence = runs_dir / decision.run_id / "evidence" / "auto"
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("authorization response\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n", encoding="utf-8",
    )
    verdict = {
        "target": "qa-source",
        "item": "delegated object",
        "status": "inconclusive",
        "hypothesis": "another tenant object may be readable",
        "reasoning": "the first response needs an independent challenge",
        "evidence_seqs": "1",
        "evidence_files": "evidence/auto/0001.txt",
        "check_id": "DISC-1",
    }
    read_by_the_session = PublishedCheckResult.model_validate({**verdict, "publication": {"revision": 1}})
    stored = [{**verdict, "reasoning": "republished after the assignment", "publication": {"revision": 2}}]
    check_results = pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id))
    check_results.write_text(json.dumps(stored), encoding="utf-8")
    packet = json.loads(decision.agent_input)
    packet["prepared_context"]["candidate"] = PacketVerdict.of(read_by_the_session).model_dump(mode="json")
    decision = decision.model_copy(update={"agent_input": json.dumps(packet)})
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "verification": {
                "item": "delegated object",
                "target": "qa-source",
                "verdict": "FALSE-POSITIVE",
                "decisive_evidence": "the independent request was denied",
            },
            "ruling": "FALSE-POSITIVE",
        },
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == (
        JobStatus.PUBLICATION_PENDING
    )
    assert json.loads(check_results.read_text(encoding="utf-8")) == stored
    assert any(
        event.job_id == claim.job_id and "revision is 2" in event.message
        for event in store.ledger(decision.run_id).events
    )


def test_an_attended_answer_naming_an_unrecorded_owner_goes_back_to_its_session(tmp_path):
    """One wrong field the session can correct must not cost the attempt and every verdict it carries."""
    from dastlib.cli import registry as registry_mod

    _agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "prodval", job_fields={
            "queue_name": "prodval", "queue_item": "delegated object", "inputs": ["delegated object"],
            "scope": ["qa-source"], "validation_asset": "https://prod.example.test",
        },
    )
    _one_recorded_source_verdict(layout, decision.run_id)
    _stage_handout_packet(layout, decision, claim)
    result_file = _written(tmp_path / "result.json", {
        "run_id": decision.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
        "payload": {"results": [{"verdict": {
            "target": "https://prod.example.test", "item": "delegated object", "status": "safe",
            "hypothesis": "the issue may reproduce in production", "reasoning": "it did not", "evidence_seqs": "1",
            "evidence_files": "evidence/auto/0001.txt", "check_id": "PRODVAL-DISC-1",
            "ceded": [{"subject": "the export route", "owner_verdict_id": "nobody"}],
        }}]},
    })

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    [held] = [job for job in store.ledger(decision.run_id).jobs if job.job_id == claim.job_id]
    assert status and held.status == "running"


@pytest.mark.parametrize("reported_by", ["its own report", "the report it was left to"])
def test_a_re_test_job_that_settles_after_the_report_updates_the_published_finding(tmp_path, monkeypatch, reported_by):
    """A re-test that spent its attempts releases the report, and a person may hand it out again afterwards.
    Its answer has to reach the report the client reads, whichever verdict that is written from."""
    from types import SimpleNamespace

    from dastlib.domain.finding_models import CuratedFinding
    from dastlib.workflow import agent_result_evidence as result_evidence_mod, result_identity as result_identity_mod

    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path, "prodval", job_fields={
            "queue_name": "prodval", "queue_item": "delegated object", "inputs": ["delegated object"],
            "scope": ["qa-source"], "validation_asset": "https://prod.example.test",
        },
    )
    _one_recorded_source_verdict(layout, decision.run_id)
    monkeypatch.setattr(
        result_evidence_mod.targets_mod, "load_target_spec",
        lambda *_args, **_kwargs: SimpleNamespace(product_family="qa-product"),
    )
    monkeypatch.setattr(
        result_evidence_mod.finding_reports_mod, "render_finding",
        lambda _connection, _run_id, finding, _output, **_kwargs: f"<html>{finding.summary}</html>",
    )
    reported = "delegated object"
    path = pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id))
    (source,) = json.loads(path.read_text(encoding="utf-8"))
    rows = [{**source, "status": "vuln"}]
    if reported_by != "its own report":
        reported = "the same object elsewhere"
        keeper = {"target": "qa-source", "item": reported, "check_id": "KEEP", "status": "vuln", "reasoning": "seen"}
        rows = [{**rows[0], "left_to_report": "", "ceded": [
            {"subject": "the lookup", "owner_verdict_id": result_identity(keeper)}]}, keeper]
    path.write_text(json.dumps(rows), encoding="utf-8")
    finding = _curated_report_result(decision, claim, reported)["payload"]["finding"]
    result_evidence_mod.artifact_store_mod.store_finding(
        CuratedFinding.model_validate({**finding, "asset": "qa-source"}), run_id=decision.run_id,
        redactor=ProjectRedactor((), ()), **result_evidence_mod._finding_publication(layout),
    )
    assert _published_finding(layout).get("prod_status", "") == ""

    packet = json.loads(decision.agent_input)
    packet["assignment"]["result_slots"] = [
        slot if isinstance(slot, dict) else slot.model_dump(mode="json")
        for slot in result_identity_mod.assigned_result_slots(layout.runs_dir, decision.run_id, claim)
    ]
    assert agent_result_mod.apply_agent_result(
        layout=layout, decision=decision.model_copy(update={"agent_input": json.dumps(packet)}),
        raw_result={
            "run_id": decision.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
            "payload": {"results": [{"verdict": {
                "target": "https://prod.example.test", "item": "delegated object", "status": "vuln",
                "hypothesis": "the issue may reproduce in production", "reasoning": "it did", "evidence_seqs": "1",
                "evidence_files": "evidence/auto/0001.txt", "check_id": "PRODVAL-DISC-1",
            }, "decision": {
                "verdict": "vuln", "summary": "production returned the other tenant's object",
                "flow": [{"seq": "1", "why": "the response names the other tenant"}],
                "conclusion": "the lookup is not bound to the tenant on production either",
            }}]},
        },
    ) == "completed"

    assert _published_finding(layout)["prod_status"] == "prod-vulnerable"
    assert any(event.operation == "finding-stored" and "prod-vulnerable" in event.message
               for event in store.ledger(decision.run_id).events), "the operator was not told the report changed"


def test_a_prodval_verdict_that_relabels_its_item_is_refused_where_the_agent_hears_it(tmp_path):
    """The row this job owes is addressed by check id, item AND target; acceptance held only two.

    `production_answer_address` is what the required output, the audit's gate and `dast verdict` all
    resolve, so a verdict recorded under another item answers none of them. Accepted, the job then
    cannot complete for an output nothing in the run satisfies, and nothing says which field was wrong
    — the agent is handed the work back with no way to tell what to change.
    """
    agent_result_mod, layout, _store, claim, decision = _claimed_contract_result_job(
        tmp_path / "prodval-item",
        "prodval",
        job_fields={
            "queue_name": "prodval",
            "queue_item": "delegated object",
            "inputs": ["delegated object"],
            "scope": ["qa-source"],
            "validation_asset": "https://prod.example.test",
        },
    )
    runs_dir = pathlib.Path(layout.runs_dir)
    _write_plan(
        runs_dir,
        decision.run_id,
        {"floor": [{"id": "DISC-1", "item": "delegated object", "target": "qa-source", "skill": "authz"}]},
    )
    evidence = runs_dir / decision.run_id / "evidence" / "auto"
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("authorization response\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n", encoding="utf-8",
    )
    pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps([{
            "target": "qa-source",
            "item": "delegated object",
            "status": "vuln",
            "hypothesis": "another tenant object may be readable",
            "reasoning": "the export returned another tenant's row",
            "evidence_seqs": "1",
            "evidence_files": "evidence/auto/0001.txt",
            "check_id": "DISC-1",
        }]),
        encoding="utf-8",
    )
    # The production slot is assigned from that source verdict, which this fixture writes after the
    # claim; the handout is rebuilt so it reserves the slot the result answers.
    from dastlib.workflow import result_identity as result_identity_mod

    packet = json.loads(decision.agent_input)
    packet["assignment"]["result_slots"] = [
        slot if isinstance(slot, dict) else slot.model_dump(mode="json")
        for slot in result_identity_mod.assigned_result_slots(layout.runs_dir, decision.run_id, claim)
    ]
    decision = decision.model_copy(update={"agent_input": json.dumps(packet)})
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "results": [
                {
                    "verdict": {
                        "target": "https://prod.example.test",
                        # The asset is exact; only the label moved.
                        "item": "delegated object (production re-test)",
                        "status": "safe",
                        "hypothesis": "the source-tier issue may reproduce in production",
                        "reasoning": "the controlled production asset denied the same operation",
                        "evidence_seqs": "1",
                        "evidence_files": "evidence/auto/0001.txt",
                        "check_id": "PRODVAL-DISC-1",
                    }
                }
            ]
        },
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="exact item it was assigned"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)


def _grouped_result(claim, *, second_target="qa.example.test", attempt=None):
    def verdict(check_id, item, seq, target="qa.example.test"):
        return {
            "target": target,
            "item": item,
            "status": "safe",
            "hypothesis": f"hypothesis {item}",
            "reasoning": f"observed {item}",
            "evidence_seqs": str(seq),
            "evidence_files": f"evidence/auto/{seq:04d}.txt",
            "check_id": check_id,
        }

    return {
        "schema_version": 1,
        "run_id": "",
        "job_id": claim.job_id,
        "attempt": attempt or claim.attempt,
        "outcome": "completed",
        "detail": "both assignments investigated",
        "validation_requirements": [],
        "host_packages": [],
        "new_jobs": [],
        "scope_relations": [],
        "payload": {
            "results": [
                {"verdict": verdict("CHECK-A", "first", 1)},
                {"verdict": verdict("CHECK-B", "second", 2, second_target)},
            ]
        },
    }


def test_accepted_result_recovers_projection_and_settlement_without_a_new_attempt(tmp_path, monkeypatch):
    from dastlib.findings import check_publication
    from dastlib.run import lifecycle

    application, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _stage_handout_packet(layout, decision, claim)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    write = lifecycle.atomic_store

    def interrupted(path, payload):
        if pathlib.Path(path).name == "decisions.json":
            raise OSError("projection volume unavailable")
        return write(path, payload)

    with monkeypatch.context() as fault:
        fault.setattr(lifecycle, "atomic_store", interrupted)
        assert (
            application.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "publication_pending"
        )
    held = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert held.claim_token == claim.claim_token
    assert held.attempt == claim.attempt
    assert held.not_before and held.publication_failures == 1
    assert len(json.loads(pathlib.Path(layout.runs_dir, decision.run_id, "check_results.json").read_text())) == 2
    assert store.accepted_agent_result(decision.run_id, claim.job_id)["result"]["outcome"] == "completed"
    assert application.replay_agent_result(layout=layout, run_id=decision.run_id, job_id=claim.job_id) == "completed"
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed" and settled.attempt == 1
    assert check_publication.load_decisions(layout.runs_dir, decision.run_id) == {}
    assert all(row["publication"]["revision"] == 1 for row in json.loads(
        pathlib.Path(layout.runs_dir, decision.run_id, "check_results.json").read_text()
    ))


def test_agent_result_applies_typed_grouped_verdicts_then_settles_the_exact_claim(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"

    rows = json.loads(
        pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).read_text(encoding="utf-8")
    )
    assert [(row["check_id"], row["status"]) for row in rows] == [
        ("CHECK-A", "safe"),
        ("CHECK-B", "safe"),
    ]
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "completed" and settled.attempt == 1


def test_requeued_attempt_cannot_publish_after_result_preparation(tmp_path, monkeypatch):
    from dastlib.workflow.errors import JobConflict

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    prepare = agent_result_mod._prepare_tool_growth

    def release_during_preparation(*args, **kwargs):
        prepared = prepare(*args, **kwargs)
        store.requeue(decision.run_id, claim.job_id, claim_token=claim.claim_token)
        return prepared

    monkeypatch.setattr(agent_result_mod, "_prepare_tool_growth", release_during_preparation)
    with pytest.raises(JobConflict, match="not held by this claim"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "pending"
    assert not settled.result_ref


def test_malformed_child_schema_is_retained_without_repeating_valid_parent(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    malformed = {"objective": "Keep this research lead", "skill": "auth", "scope": "not-an-array", "inputs": []}
    result["new_jobs"] = [malformed]
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    ledger = store.ledger(decision.run_id)
    assert next(job for job in ledger.jobs if job.job_id == claim.job_id).status == "completed"
    assert not [job for job in ledger.jobs if job.parent_job_id == claim.job_id]
    assert len(ledger.rejected_proposals) == 1
    assert ledger.rejected_proposals[0].raw_proposal == malformed
    assert "schema rejected" in ledger.rejected_proposals[0].reason
    with pytest.raises(agent_result_mod.AgentResultInvalid, match="claim changed"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    assert len(store.ledger(decision.run_id).rejected_proposals) == 1


@pytest.mark.parametrize("skill", ["info-disclosure", "rate-limiting"])
def test_incident_unknown_skill_keeps_parent_and_recoverable_child(tmp_path, skill):
    """An unknown skill must preserve its parent and produce a recoverable child refusal."""
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    pathlib.Path(run_folder.scoped_assets_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"all": ["qa.example.test"]}), encoding="utf-8",
    )
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    result["new_jobs"] = [{"objective": "Retain the original unexecutable research lead", "skill": skill,
                           "scope": ["qa.example.test"], "inputs": ["account-reference"]}]
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    ledger = store.ledger(decision.run_id)
    assert next(job for job in ledger.jobs if job.job_id == claim.job_id).status == "completed"
    assert len(ledger.rejected_proposals) == 1
    assert ledger.rejected_proposals[0].proposal.skill == skill
    assert ledger.rejected_proposals[0].reason
    assert not [job for job in ledger.jobs if job.parent_job_id == claim.job_id]


def test_proposals_each_naming_several_inputs_do_not_reject_the_parent_result(tmp_path):
    """A child job may name more than one input — several source files, or two accounts — and the parent's
    result is applied with every proposal spawned whole, not refused for the cardinality."""
    source_files = (
        "artifacts/recon-collection.json",
        "source-target/toy-labels@sample-release:labels/sessions.py",
        "source-target/toy-labels@sample-release:labels/cookies.py",
        "source-target/toy-labels@sample-release:labels/profile.py",
    )
    two_accounts = ("reader-blue@fixture", "reader-green@fixture")
    proposals = {"session-management": source_files, "oauth-advanced": two_accounts}
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    skills = pathlib.Path(layout.project_root) / ".claude/commands/checks"
    skills.mkdir(parents=True)
    for skill in proposals:
        shutil.copy2(TEST_CHECKS / f"{skill}.md", skills)
    pathlib.Path(run_folder.scoped_assets_file(layout.runs_dir, decision.run_id)).write_text(
        json.dumps({"all": ["qa.example.test"]}), encoding="utf-8",
    )
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    result["new_jobs"] = [
        {"purpose": "check", "objective": f"Investigate the {skill} hypothesis",
         "scope": ["qa.example.test"], "skill": skill, "inputs": list(inputs)}
        for skill, inputs in proposals.items()
    ]

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"

    jobs = store.ledger(decision.run_id).jobs
    assert next(job for job in jobs if job.job_id == claim.job_id).status == "completed"
    children = [row.proposal for row in store.ledger(decision.run_id).waiting_questions]
    assert len(children) == 2
    assert {job.parent_job_id for job in children} == {claim.job_id}
    assert {tuple(job.inputs) for job in children} == {source_files, two_accounts}
    assert all(job.status == "pending" for job in children)


def _job_reached_for_the_channel(layout, run_id, job_id, *, reached):
    """Put the run in the state a job that went to its channel leaves behind — or did not.

    Going to the channel means running the `oob` command, and that command records the visit itself; a
    job doing ordinary work never runs it. So a case about that separation states it through the same
    writer, rather than describing a command whose spelling would then decide the answer.
    """
    if reached:
        from dastlib import oob as oob_mod

        oob_mod.record_reach(oob_mod.ChannelAddress(layout.runs_dir, run_id, job_id), "poll")


def test_a_blind_check_may_not_settle_safe_when_its_channel_was_never_usable(tmp_path):
    """The absence of a callback is evidence about the target only if a callback could have arrived.

    Without this the run records `safe` for a vector it never exercised — the failure the whole callback
    channel exists to remove, and one that skill prose alone had no way to prevent.
    """
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _job_reached_for_the_channel(layout, decision.run_id, claim.job_id, reached=True)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="absent callback"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()


def test_a_vuln_settles_only_with_the_trace_its_readers_will_accept(tmp_path):
    """The bar a decision trace is held to belongs at the settle, not a wave later.

    `is_adequate_for_finding` is what the Phase-6 wave barrier and the audit apply to a confirmed vuln.
    Asking here only whether a trace EXISTS admits one they reject, and the author learns of it after
    their own job closed — the remedy then being a repair job an attended session cannot settle. The
    refusal names which of the predicate's conditions is unmet, so the same result can be resubmitted.
    """
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    entry = result["payload"]["results"][0]
    entry["verdict"]["status"] = "vuln"
    # The shape the result schema accepts and the audit rejects: every step carries `seq` and
    # `observed`, and none carries the reasoning that ties them to the verdict.
    entry["decision"] = {
        "verdict": "vuln",
        "summary": "the integration validator fetched an address it was handed",
        "conclusion": "a tenant administrator reaches the provider's internal network",
        "flow": [{"seq": 1, "observed": "169.254.169.254 answered"}],
    }

    with pytest.raises(agent_result_mod.AgentResultInvalid, match=r"no `flow` step carries `why`"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()

    # Each condition the predicate holds a vuln to, not one representative: a trace failing a different
    # one has to be refused by that one's name, or the author is told to fix the wrong thing.
    adequate = {
        "verdict": "vuln",
        "summary": "the integration validator fetched an address it was handed",
        "conclusion": "a tenant administrator reaches the provider's internal network",
        "flow": [{"seq": 1, "observed": "169.254.169.254 answered", "why": "link-local answered HTTP"}],
    }
    for broken, expected in (
        (None, r"no decision trace"),
        ({**adequate, "origin": "synthesized"}, r"`origin` is `synthesized`"),
        ({**adequate, "conclusion": "vuln"}, r"`conclusion` carries no more than the status word"),
    ):
        entry["decision"] = broken
        with pytest.raises(agent_result_mod.AgentResultInvalid, match=expected):
            agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    entry["decision"] = {
        "verdict": "vuln",
        "summary": "the integration validator fetched an address it was handed",
        "conclusion": "a tenant administrator reaches the provider's internal network",
        "flow": [{"seq": 1, "observed": "169.254.169.254 answered"}],
    }

    entry["decision"]["flow"][0]["why"] = (
        "an HTTP answer from a link-local address means the fetch carries no egress restriction"
    )
    agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    rows = json.loads(
        pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).read_text(encoding="utf-8")
    )
    assert ("CHECK-A", "vuln") in [(row["check_id"], row["status"]) for row in rows]
    # The outcome this change exists for, asserted against the gate that used to raise it a wave later:
    # what settle accepts, the Phase-6 wave barrier now finds nothing to repair in. Without this the test
    # would only prove that one refusal message appears, not that the two ends agree.
    assert list(engine_mod._finding_missing_decisions(store, decision.run_id)) == []


def test_the_same_verdict_stands_once_the_job_had_a_working_channel(tmp_path):
    """The rule is about an untestable claim, not about blind checks in general: a job whose channel was
    up may record `safe` on a callback that did not arrive, which is exactly what that means."""
    from dastlib import oob as oob_mod

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _job_reached_for_the_channel(layout, decision.run_id, claim.job_id, reached=True)
    channel = pathlib.Path(oob_mod.channel_file(oob_mod.ChannelAddress(layout.runs_dir, decision.run_id, claim.job_id)))
    channel.parent.mkdir(parents=True, exist_ok=True)
    channel.write_text(
        json.dumps(
            {
                "domain": "abc123def456ghi789jkl.oast.example",
                "correlation_id": "abc123def456ghi789jk",
                "bound_at": "2026-09-10T09:00:00",
                "status": "bound",
                "detail": "registered",
            }
        ),
        encoding="utf-8",
    )
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"


def test_a_safe_is_refused_when_the_poll_told_the_job_nothing_was_tested(tmp_path):
    """A channel that bound at packet build and then could not be polled still reads `bound`.

    So reading the channel record alone would accept the very `safe` the poll had just refused to
    support — the check-runner contract says exit 4 means nothing was tested, and this is what gives
    that sentence teeth.
    """
    from dastlib import oob as oob_mod

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    channel = pathlib.Path(oob_mod.channel_file(oob_mod.ChannelAddress(layout.runs_dir, decision.run_id, claim.job_id)))
    channel.parent.mkdir(parents=True, exist_ok=True)
    channel.write_text(
        json.dumps(
            {
                "domain": "abc123def456ghi789jkl.oast.example",
                "correlation_id": "abc123def456ghi789jk",
                "bound_at": "2026-09-10T09:00:00",
                "status": "bound",
                "detail": "registered",
            }
        ),
        encoding="utf-8",
    )
    oob_mod.record_reach(oob_mod.ChannelAddress(layout.runs_dir, decision.run_id, claim.job_id), "poll", refused=True)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    with pytest.raises(agent_result_mod.AgentResultInvalid, match="refused its poll"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()


def test_the_verdict_the_rule_steers_a_blind_check_toward_is_the_one_it_accepts(tmp_path):
    """The rule exists to turn an untestable `safe` into an `inconclusive`, so it must take that answer.

    Same job, same unusable channel, same visit to it — only the verdict differs. If the rule read the
    channel before it read the status, a blind check would have no verdict left to record.
    """
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _job_reached_for_the_channel(layout, decision.run_id, claim.job_id, reached=True)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    for entry in result["payload"]["results"]:
        entry["verdict"]["status"] = "inconclusive"

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"

    rows = json.loads(
        pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).read_text(encoding="utf-8")
    )
    assert {row["status"] for row in rows} == {"inconclusive"}


def test_a_check_that_never_reached_for_a_callback_is_unaffected_by_having_no_channel(tmp_path):
    """Most checks read the response in front of them. Refusing their `safe` because the run had no
    channel would reject work that never needed one."""
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _job_reached_for_the_channel(layout, decision.run_id, claim.job_id, reached=False)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"


def test_an_applied_verdict_reaches_the_operator_log_through_the_durable_journal(tmp_path):
    """The session no longer publishes its own verdict, so the applicator does — after the store took it.

    `gateway.stream_log.workflow_lines` mirrors ledger events into the integration log, so a line here is
    a line an operator reads. Without it a run announces only that a job finished, never what it decided.
    """
    from dastlib.gateway import stream_log as stream_log_mod

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id

    agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    announced = [event for event in store.ledger(decision.run_id).events if event.operation == "verdict-recorded"]
    assert [event.message for event in announced] == [
        "verdict recorded: safe — qa.example.test — first (check CHECK-A, job rows-floor-unit-group)",
        "verdict recorded: safe — qa.example.test — second (check CHECK-B, job rows-floor-unit-group)",
    ]
    published = stream_log_mod.workflow_lines(layout.runs_dir, decision.run_id, stream_log_mod.StreamCounters())
    assert any("verdict recorded: safe — qa.example.test — first" in line for line in published)


def test_agent_result_announces_its_own_superseded_verdict(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    path = pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id))
    previous = {**result["payload"]["results"][0]["verdict"], "status": "inconclusive"}
    path.write_text(json.dumps([previous]), encoding="utf-8")

    agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)

    updates = [event for event in store.ledger(decision.run_id).events if event.operation == "verdict-updated"]
    assert len(updates) == 1
    assert "check CHECK-A" in updates[0].message
    assert "superseded statuses: inconclusive" in updates[0].message
    assert "verdict updated: safe" in updates[0].message


def test_agent_result_keeps_foreign_verdict_with_the_same_label(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim)
    result["run_id"] = decision.run_id
    path = pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id))
    previous = {**result["payload"]["results"][1]["verdict"], "check_id": "another-owner", "status": "vuln"}
    path.write_text(json.dumps([previous]), encoding="utf-8")
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    rows = json.loads(path.read_text())
    assert rows[0] == previous
    assert {row["check_id"] for row in rows} == {"another-owner", "CHECK-A", "CHECK-B"}
    ledger = store.ledger(decision.run_id)
    assert next(job for job in ledger.jobs if job.job_id == claim.job_id).status == "completed"


def test_agent_result_rejects_all_publications_before_write_on_identity_or_payload_failure(tmp_path):
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    wrong_target = _grouped_result(claim, second_target="other.example.test")
    wrong_target["run_id"] = decision.run_id

    with pytest.raises(ValueError, match="target does not match"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=wrong_target)

    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()

    nested_extra = _grouped_result(claim)
    nested_extra["run_id"] = decision.run_id
    nested_extra["payload"]["results"][0]["verdict"]["invented_transport_field"] = "ignored?"
    with pytest.raises(ValueError, match="invented_transport_field"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=nested_extra)
    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()


def test_agent_result_must_preserve_every_assigned_degradation_caveat(tmp_path):
    from dastlib.domain import agent_execution_models as execution_models

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    caveat = 'source-pin: "git ls-remote" could not verify the source revision'
    # The handout this job was given, with one caveat added: the slots stay as the engine assigned
    # them, so this exercises the caveat rule rather than falling over on an unreserved publication.
    packet = execution_models.AgentExecutionInput.model_validate_json(decision.agent_input)
    packet = packet.model_copy(
        update={"authority": execution_models.AgentAuthority(degradation_caveats=[caveat])}
    )
    decision = decision.model_copy(update={"agent_input": packet.model_dump_json()})
    missing = _grouped_result(claim)
    missing["run_id"] = decision.run_id

    with pytest.raises(ValueError, match="did not preserve assigned degradation caveats"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=missing)
    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()

    for row in missing["payload"]["results"]:
        row["verdict"]["reasoning"] += f"; {caveat}"
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=missing) == "completed"


def test_account_result_publishes_the_merged_runbook_for_downstream_cleanup(tmp_path):
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="account-secondary",
            agent_contract="account-provision",
            agent_execution_version=1,
            purpose="provision-account",
            phase="1",
        ),
    )
    claim = store.claim(run_id, "runner", job_id="account-secondary")
    evidence = pathlib.Path(runs_dir) / run_id / "evidence" / "auto"
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("account authenticated\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(str(runs_dir), run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    packet = check_handout(
        runs_dir, run_id, claim, objective="provision secondary",
        prepared_context={"missing_account_refs": ["qa-secondary"]},
    )
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="account-provision",
        agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(),
    )
    result = {
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "payload": {
            "runbook": {
                "unexpectedVendorField": "target-specific-value-in-the-wrong-place",
                "resources": [
                    {
                        "resource": "qa-secondary",
                        "resource_id": "account-42",
                        "kind": "account",
                        "status": "ready",
                        "details": {"role": "viewer"},
                        "evidence_seqs": [1],
                        "created_this_run": True,
                        "ownership_marker": run_id,
                        "cleanup_runbook": "dast/targets/qa-target/cleanup.md",
                    }
                ],
            },
        },
    }
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")
    cleanup = tmp_path / "dast" / "targets" / "qa-target" / "cleanup.md"
    cleanup.parent.mkdir(parents=True)
    cleanup.write_text("# Reviewed cleanup\n", encoding="utf-8")
    canonical_runbook = pathlib.Path(run_folder.runbook_file(str(runs_dir), run_id))
    canonical_runbook.parent.mkdir(parents=True)
    canonical_runbook.write_text(
        json.dumps(
            {
                "cloudSystemId": "old-target-specific-top-level-value",
                "created_resources": [
                    {
                        "resource": "fixture:existing",
                        "resource_id": "fixture-7",
                        "kind": "fixture",
                        "created_this_run": True,
                        "ownership_marker": run_id,
                        "cleanup_runbook": "dast/targets/qa-target/cleanup.md",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "completed"
    stored = json.loads(pathlib.Path(run_folder.runbook_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    # The earlier engine's row and this job's are one list, both still owned by the run.
    assert {row["resource"]: (row["resource_id"], row["created_this_run"]) for row in stored["resources"]} == {
        "fixture:existing": ("fixture-7", True),
        "qa-secondary": ("account-42", True),
    }
    assert "unexpectedVendorField" not in stored
    assert "cloudSystemId" not in stored
    normalized = [event for event in store.ledger(run_id).events if event.operation == "agent-result-normalized"]
    assert len(normalized) == 1
    assert "unexpectedVendorField" in normalized[0].message


@pytest.mark.parametrize("outcome", ["failed", "completed"])
def test_environment_result_preserves_partial_or_reused_ownership_runbook(tmp_path, outcome):
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path, armed=False)
    write_sealed_launch(runs_dir, run_id, target="qa-target", prepared={"env_rules": "full"})
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="phase-3-environment-preparation",
            agent_contract="environment-preparation",
            agent_execution_version=1,
            purpose="prepare",
            phase="3",
            env_rules="full",
            required_outputs=["artifacts/runbook.json"],
        ),
    )
    claim = store.claim(run_id, "runner", job_id="phase-3-environment-preparation")
    cleanup = tmp_path / "dast" / "targets" / "qa-target" / "cleanup.md"
    cleanup.parent.mkdir(parents=True)
    cleanup.write_text("# Reviewed cleanup\n", encoding="utf-8")
    packet = check_handout(runs_dir, run_id, claim, objective="prepare fixtures")
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="environment-preparation",
        agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(required_outputs=tuple(claim.required_outputs)),
    )
    result = {
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": outcome,
        "detail": "database fixture creation failed after the service was started" if outcome == "failed"
        else "existing database is reachable; reused without claiming cleanup ownership",
        "payload": {
            "runbook": {
                "resources": [
                    {
                        "resource": "database",
                        "resource_id": "db-42",
                        "kind": "dependency",
                        "status": "ready" if outcome == "completed" else "degraded",
                        "created_this_run": outcome == "failed",
                        "ownership_marker": run_id if outcome == "failed" else "",
                        "cleanup_runbook": "dast/targets/qa-target/cleanup.md" if outcome == "failed" else "",
                    }
                ],
            }
        },
    }
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")
    canonical_runbook = pathlib.Path(run_folder.runbook_file(str(runs_dir), run_id))
    canonical_runbook.parent.mkdir(parents=True)
    canonical_runbook.write_text(json.dumps({"fixture_ids": {"existing": "fixture-1"}}), encoding="utf-8")

    if outcome == "completed":
        resource = result["payload"]["runbook"]["resources"][0]
        original = dict(resource)
        resource.update(created_this_run=True, ownership_marker=run_id,
                        cleanup_runbook="cleanup.md: delete the resource")
        with pytest.raises(agent_result_mod.AgentResultInvalid, match="'database': cleanup_runbook"):
            agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
        assert json.loads(canonical_runbook.read_text())["fixture_ids"] == {"existing": "fixture-1"}
        resource.update(original)
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == outcome
    stored = json.loads(pathlib.Path(run_folder.runbook_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    assert stored["values"] == {"existing": "fixture-1"}
    assert stored["resources"][0]["resource_id"] == "db-42"
    assert stored["resources"][0]["created_this_run"] == (outcome == "failed")
    job = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    assert job.status == outcome
    if outcome == "failed":
        failure = json.loads(pathlib.Path(runs_dir, run_id, job.error_ref).read_text(encoding="utf-8"))
        assert failure["partial_domain_published"] is True


def test_failed_agent_package_request_persists_typed_tool_growth_and_cannot_repeat(tmp_path):
    from dastlib.domain import agent_execution_models as execution_models

    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    packet = check_handout(layout.runs_dir, decision.run_id, claim, objective="grouped")
    decision = decision.model_copy(update={"agent_input": packet.model_dump_json()})
    result = {
        "run_id": decision.run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "failed",
        "detail": "jq is absent",
        "host_packages": ["jq"],
        "tool_growth": {
            "version": 1,
            "run_id": decision.run_id,
            "job_id": claim.job_id,
            "tools": [
                {
                    "binary": "jq",
                    "package": "jq",
                    "package_version": "",
                    "installer": "apt",
                    "outcome": "named-not-supplied",
                    "needed_for": "parse the assigned response",
                    "evidence_seqs": [1],
                }
            ],
        },
        "payload": {},
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "failed"
    growth_path = pathlib.Path(run_folder.tool_growth_dir(layout.runs_dir, decision.run_id)) / f"{claim.job_id}.json"
    assert json.loads(growth_path.read_text(encoding="utf-8"))["tools"][0]["binary"] == "jq"

    prior = execution_models.AgentToolGrowthArtifact.model_validate(result["tool_growth"])
    store.requeue(decision.run_id, claim.job_id)
    retry = store.claim(decision.run_id, "runner", job_id=claim.job_id)
    repeated_packet = packet.model_copy(
        update={
            "identity": packet.identity.model_copy(update={"attempt": retry.attempt}),
            "tool_growth_history": [prior],
        }
    )
    repeated_decision = decision.model_copy(
        update={
            "attempt": retry.attempt,
            "claim_token": retry.claim_token,
            "agent_input": repeated_packet.model_dump_json(),
        }
    )
    repeated = {**result, "attempt": retry.attempt}
    with pytest.raises(ValueError, match="cannot be requested again"):
        agent_result_mod.apply_agent_result(layout=layout, decision=repeated_decision, raw_result=repeated)

    second_gap = {
        **result,
        "attempt": retry.attempt,
        "detail": "yq is also absent",
        "host_packages": ["yq"],
        "tool_growth": {
            **result["tool_growth"],
            "tools": [
                {
                    "binary": "yq",
                    "package": "yq",
                    "package_version": "",
                    "installer": "apt",
                    "outcome": "named-not-supplied",
                    "needed_for": "parse the assigned YAML response",
                    "evidence_seqs": [2],
                }
            ],
        },
    }
    assert (
        agent_result_mod.apply_agent_result(layout=layout, decision=repeated_decision, raw_result=second_gap)
        == "failed"
    )
    accumulated = json.loads(growth_path.read_text(encoding="utf-8"))
    assert [row["binary"] for row in accumulated["tools"]] == ["jq", "yq"]

    store.requeue(decision.run_id, claim.job_id)
    terminal_retry = store.claim(decision.run_id, "runner", job_id=claim.job_id)
    terminal_packet = packet.model_copy(
        update={
            "identity": packet.identity.model_copy(update={"attempt": terminal_retry.attempt}),
            "tool_growth_history": [execution_models.AgentToolGrowthArtifact.model_validate(accumulated)],
        }
    )
    terminal_decision = decision.model_copy(
        update={
            "attempt": terminal_retry.attempt,
            "claim_token": terminal_retry.claim_token,
            "agent_input": terminal_packet.model_dump_json(),
        }
    )
    terminal_gap = {
        **result,
        "attempt": terminal_retry.attempt,
        "detail": "jq remains absent after the host install attempt",
        "host_packages": [],
    }
    assert (
        agent_result_mod.apply_agent_result(
            layout=layout,
            decision=terminal_decision,
            raw_result=terminal_gap,
        )
        == "failed"
    )
    terminal_job = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert terminal_job.retry.on_restart == "fail"
    terminal_error = json.loads(
        pathlib.Path(layout.runs_dir, decision.run_id, terminal_job.error_ref).read_text(encoding="utf-8")
    )
    assert terminal_error["execution_failure"] is True
    # A failure that asks the host for nothing is not a malformed package request.
    assert host_toolchain_mod.requested_packages(terminal_error) == ()

    wrong_attempt = _grouped_result(claim, attempt=claim.attempt + 1)
    wrong_attempt["run_id"] = decision.run_id
    with pytest.raises(ValueError, match="does not match held claim"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=wrong_attempt)
    assert not pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id)).exists()


def test_repair_records_a_missing_host_tool_without_requesting_or_misclassifying_it(tmp_path):
    from dastlib.domain import agent_execution_models as execution_models
    from dastlib.workflow import agent_result as agent_result_mod

    runs_dir, run_id = _runs(tmp_path)
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-host-tool",
            agent_contract="repair",
            agent_execution_version=1,
            purpose="troubleshoot",
            phase="8",
            repair_scope=REPAIR_SCOPE,
            repair_destinations=["decisions.json"],
        ),
    )
    claim = store.claim(run_id, "runner", job_id="repair-host-tool")
    evidence = pathlib.Path(runs_dir) / run_id / "evidence" / "auto"
    evidence.mkdir(parents=True)
    (evidence / "0001.txt").write_text("yq: command not found\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(str(runs_dir), run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n",
        encoding="utf-8",
    )
    packet = check_handout(
        runs_dir, run_id, claim, objective="repair one derived artifact",
        authority=execution_models.AgentAuthority(env_rules="read-only"),
    )
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="repair",
        agent_input=packet.model_dump_json(),
        work_order=WorkflowJob(env_rules="read-only"),
    )
    result = {
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "failed",
        "detail": "the confined repair cannot use missing yq",
        "host_packages": [],
        "tool_growth": {
            "run_id": run_id,
            "job_id": claim.job_id,
            "tools": [
                {
                    "binary": "yq",
                    "package": "yq",
                    "installer": "apt",
                    "outcome": "not-attempted-on-tier",
                    "needed_for": "repair the assigned YAML-derived artifact",
                    "evidence_seqs": [1],
                }
            ],
        },
        "payload": {"repair_result": {}},
    }
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "failed"
    failed = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    assert failed.retry.on_restart == "fail"
    assert "repair_terminal_issue" not in json.loads(
        pathlib.Path(runs_dir, run_id, failed.error_ref).read_text(encoding="utf-8")
    )
    growth = pathlib.Path(run_folder.tool_growth_dir(str(runs_dir), run_id), f"{claim.job_id}.json")
    assert json.loads(growth.read_text(encoding="utf-8"))["tools"][0]["outcome"] == "not-attempted-on-tier"


def test_a_result_field_its_contract_withholds_is_dropped_wherever_it_stands_and_named():
    """A session is not offered such a field, so stating one costs the result that field and nothing else: kept, a
    check could cancel its own report in the queue review's name; refused, the research beside it would be lost."""
    from dastlib.workflow.agent_result_validation import without_withheld_fields

    discovery = {"payload": {"versions": [{"component": "edge"}], "candidate_findings": [{"item": "bypass"}]}}
    check = {"payload": {"verdicts": [{"status": "vuln", "left_to_report": "", "ceded": [
        {"subject": "console", "owner_verdict_id": "V", "refuted": True}]}]}}

    assert without_withheld_fields(discovery, "discovery") == (
        {"payload": {"versions": [{"component": "edge"}]}}, ("candidate_findings",))
    assert without_withheld_fields(check, "check") == (
        {"payload": {"verdicts": [{"status": "vuln", "ceded": [{"subject": "console", "owner_verdict_id": "V"}]}]}},
        ("refuted",))
    # An accepted answer published again holds what the host wrote into those fields itself.
    drafted = {"payload": {"path": "skill.md", "content": "the drafted body"}}
    assert without_withheld_fields(drafted, "skill-revision", accepted=True) == (drafted, ())


_FAILED_REMOVAL = {
    "resource": "dependency:server", "outcome": "failed",
    "detail": "the delete answered 500 and the server is still listed",
}


@pytest.mark.parametrize(
    "outcome, resources, detail",
    [
        ("failed", [_FAILED_REMOVAL], "resource ownership could not be re-established"),
        # A close fails for a reason its cleanup does not show — a scanner it must ask the host for — and
        # still lands what it found; refused instead, the closer's proposals are lost with the attempt.
        ("failed", [], "the cleanup scanner is not installed on this host"),
        ("completed", [], "every run-owned resource was released"),
    ],
)
def test_a_close_result_lands_both_phase_nine_artifacts_whichever_way_it_settles(
    tmp_path, outcome, resources, detail,
):
    """Phase 9's two result paths store the same two artifacts through different branches.

    Driven on the job id the dispatcher mints, so the case covers the phase it names. With only one of
    the two paths, a break in the other costs every run its cleanup ledger and its skill-growth
    proposals at the last phase, and the suite stays green.
    """
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        tmp_path / outcome,
        "close",
        job_id=engine_jobs_mod.SKILL_GROWTH_JOB,
        phase="9",
        prepared_context={"discovery_tool_growth": {"discovery": {}, "tool_growth": []}},
        job_fields={"required_outputs": ["artifacts/cleanup.json", "artifacts/skill-growth.json"]},
    )
    run_id, runs_dir = decision.run_id, layout.runs_dir
    result = {
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": outcome,
        "detail": detail,
        "payload": {
            "cleanup": {"resources": resources},
            "skill_growth": {"version": 1, "run_id": run_id, "proposals": []},
        },
    }

    if outcome == "completed":
        runbook_path = pathlib.Path(run_folder.runbook_file(runs_dir, run_id))
        runbook_path.parent.mkdir(parents=True, exist_ok=True)
        _written(runbook_path, {
            "resources": [{"resource": "existing-account", "resource_id": "user-42", "kind": "account",
                           "status": "ready"}],
        })
        result["payload"]["cleanup"]["resources"] = [{"resource": "existing-account", "outcome": "cleaned"}]
        with pytest.raises(agent_result_mod.AgentResultInvalid, match="existing-account"):
            agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
        assert not pathlib.Path(run_folder.cleanup_file(runs_dir, run_id)).exists()
        assert next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id).status == JobStatus.RUNNING
        # The host records a resource the run did not create; the closer is not asked about it.
        result["payload"]["cleanup"]["resources"] = []
    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == outcome
    assert pathlib.Path(run_folder.cleanup_file(runs_dir, run_id)).is_file(), \
        "phase 9 settled without landing the cleanup ledger the audit reads"
    assert pathlib.Path(run_folder.artifact_file(runs_dir, run_id, "skill-growth.json")).is_file(), \
        "phase 9 settled without landing the skill-growth proposals"
    settled = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    if outcome == "completed":
        landed = json.loads(pathlib.Path(run_folder.cleanup_file(runs_dir, run_id)).read_text(encoding="utf-8"))
        assert (landed["run_id"], landed["job_id"], landed["attempt"]) == (run_id, claim.job_id, claim.attempt)
        (row,) = landed["resources"]
        assert (row["resource"], row["outcome"]) == ("existing-account", "not-created")
    if outcome == "failed":
        assert settled.retry.on_restart == "requeue"
    else:
        assert settled.status == JobStatus.COMPLETED, "the closer's job did not settle, so the run cannot end"


@pytest.mark.parametrize("outcome", ["failed", "completed"])
def test_a_close_settles_with_the_estate_proposals_for_the_tools_the_run_lacked(tmp_path, outcome):
    """The closer's settlement carries the host's estate verdict on every tool a check reported.

    Both settlement paths write it, and a run whose checks reported no tool never reaches either: the
    one run that has something to propose is the one that would lose its settlement.
    """
    root = tmp_path / outcome
    estate = root / "deployment" / "roles" / "apt_tools" / "vars" / "main.yml"
    estate.parent.mkdir(parents=True)
    estate.write_text('apt_tools_apt_security_tools:\n  - "nmap=7.95"\n', encoding="utf-8")
    # Shaped as the run stores it: `prepare_tool_growth` persists an `AgentToolGrowthArtifact`.
    reported = {"run_id": "run-that-reported-it", "job_id": "phase-6-check-1", "tools": [
        {"binary": "nuclei", "package": "nuclei", "needed_for": "template scan", "installer": "apt",
         "outcome": "named-not-supplied", "package_version": "", "evidence_seqs": [1]},
        {"binary": "nmap", "package": "nmap", "needed_for": "port scan", "installer": "apt",
         "outcome": "installed", "package_version": "7.95", "evidence_seqs": [2]},
    ]}
    agent_result_mod, layout, store, claim, decision = _claimed_contract_result_job(
        root,
        "close",
        job_id=engine_jobs_mod.SKILL_GROWTH_JOB,
        phase="9",
        prepared_context={"discovery_tool_growth": {"discovery": {}, "tool_growth": [reported]}},
        job_fields={"required_outputs": ["artifacts/cleanup.json", "artifacts/skill-growth.json"]},
    )
    run_id = decision.run_id
    result = {
        "run_id": run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": outcome,
        "detail": "the scan finished without the template scanner",
        "payload": {
            "cleanup": {"resources": []},
            "skill_growth": {"version": 1, "run_id": run_id, "proposals": []},
        },
    }

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == outcome

    settled = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    reference = settled.error_ref if outcome == "failed" else settled.result_ref
    stored = json.loads(pathlib.Path(layout.runs_dir, run_id, reference).read_text(encoding="utf-8"))
    assert stored["tool_growth"] == [
        {"job_id": "phase-6-check-1", "binary": "nuclei", "package": "nuclei", "needed_for": "template scan",
         "proposal": "nuclei", "disposition": "propose", "reason": "host did not supply the named package"},
        {"job_id": "phase-6-check-1", "binary": "nmap", "package": "nmap", "needed_for": "port scan",
         "proposal": "nmap=7.95", "disposition": "already-pinned",
         "reason": "estate already carries the measured version"},
    ]


_FIX_SHOWN = {
    "flow": [{"seq": 1, "why": "Reads another tenant's order; the same account still reads its own.",
              "observed": "403"}],
    "conclusion": "The tenant check now refuses the read.",
}


def _retest_answer(tmp_path, *, decision=None, **verdict):
    """A re-test session's answer to its one finding, ready to be applied."""
    row = "RETEST-1"
    agent_result_mod, layout, _store_, claim, held = _claimed_contract_result_job(
        tmp_path, "retest", job_id=f"row-{row}",
        job_fields={"purpose": "check", "plan_rows": [row], "inputs": [row], "scope": ["qa-source"]})
    run = pathlib.Path(layout.runs_dir, held.run_id)
    _write_plan(pathlib.Path(layout.runs_dir), held.run_id, {
        "retest": [{"id": row, "item": "Order read", "target": "qa-source"}]})
    held = held.model_copy(update={
        "agent_input": check_handout(layout.runs_dir, held.run_id, claim).model_dump_json()})
    (run / "evidence" / "auto").mkdir(parents=True)
    (run / "evidence" / "auto" / "0001.txt").write_text("403\n", encoding="utf-8")
    pathlib.Path(run_folder.activity_log_file(layout.runs_dir, held.run_id)).write_text(
        json.dumps({"seq": 1, "evidence_file": "evidence/auto/0001.txt"}) + "\n", encoding="utf-8")
    result = {
        "run_id": held.run_id, "job_id": claim.job_id, "attempt": claim.attempt, "outcome": "completed",
        "payload": {"results": [{
            "verdict": {
                "check_id": row, "item": "Order read", "target": "qa-source", "hypothesis": "still readable",
                "reasoning": "1. Open the order.", "evidence_seqs": "1", "evidence_files": "evidence/auto/0001.txt",
                **verdict},
            **({"decision": decision} if decision else {}),
        }]},
    }
    stored = pathlib.Path(run_folder.check_results_file(layout.runs_dir, held.run_id))
    return lambda: agent_result_mod.apply_agent_result(layout=layout, decision=held, raw_result=result), stored


@pytest.mark.parametrize(("answer", "problem"), [
    ({"status": "safe"}, "no decision trace"),
    ({"status": "safe", "fixed_part": "The list route.", "decision": _FIX_SHOWN}, "states `fixed_part`"),
    ({"status": "inconclusive", "fixed_part": "The list route."}, "states `fixed_part`"),
])
def test_a_re_test_answer_that_proves_less_than_it_states_goes_back_to_its_session(tmp_path, answer, problem):
    from dastlib.workflow.agent_result_models import AgentResultInvalid

    apply, stored = _retest_answer(tmp_path, **answer)

    with pytest.raises(AgentResultInvalid, match=problem):
        apply()
    assert not stored.exists()


@pytest.mark.parametrize("answer", [
    {"status": "safe", "decision": _FIX_SHOWN},
    {"status": "vuln", "fixed_part": "The list route.", "decision": _FIX_SHOWN},
    {"status": "inconclusive"},
])
def test_a_re_test_answer_that_shows_its_proof_is_recorded(tmp_path, answer):
    apply, stored = _retest_answer(tmp_path, **answer)

    assert apply() == "completed"
    (verdict,) = json.loads(stored.read_text(encoding="utf-8"))
    assert (verdict["status"], verdict.get("fixed_part", "")) == (answer["status"], answer.get("fixed_part", ""))


def test_repair_applicator_stages_the_typed_manifest_then_the_host_owner_publishes_it(tmp_path, monkeypatch):
    from dastlib.workflow import agent_result as agent_result_mod

    monkeypatch.setattr(agent_result_mod.secret_scrub_mod, "project_redactor",
                        lambda *_args, **_kwargs: ProjectRedactor((("s3cret-value", "account.password"),), ()))
    runs_dir, run_id = _runs(tmp_path)
    _written(pathlib.Path(run_folder.check_results_file(str(runs_dir), run_id)), [{
        "target": "qa.example", "item": "missing trace", "check_id": "CHECK-REPAIR", "status": "vuln",
    }])
    store = _store(runs_dir)
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="repair-decisions-1",
            agent_contract="repair",
            agent_execution_version=1,
            purpose="troubleshoot",
            phase="6",
            inputs=[_repair_identity()],
            repair_scope=REPAIR_SCOPE,
            repair_source="check_results.json and decisions.json",
            repair_destinations=["decisions.json"],
            repair_decision_keys=[
                {
                    "key": _repair_identity(),
                    "target": "qa.example",
                    "item": "missing trace",
                }
            ],
        ),
    )
    claim = store.claim(run_id, "runner", job_id="repair-decisions-1")
    stage = pathlib.Path(repair_staging_mod.staging_dir(str(runs_dir), run_id, claim.job_id, claim.attempt))
    stage.parent.mkdir(mode=0o700)
    stage.mkdir(mode=0o700)
    (stage / "decisions.json").write_text(
        json.dumps(
            {
                _repair_identity(): {
                    "verdict": "vuln",
                    "conclusion": "The observed protected action succeeded without authorization.",
                    "flow": [{"why": "The response and state evidence establish the bypass."}],
                },
            }
        ),
        encoding="utf-8",
    )
    decision = agent_result_mod.HeldAgentDecision(
        run_id=run_id,
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="repair",
        agent_input="{}",
        work_order=WorkflowJob(
            env_rules=claim.env_rules,
            required_outputs=tuple(claim.required_outputs),
        ),
    )
    result = {
        "schema_version": 1,
        "run_id": run_id,
        "job_id": claim.job_id,
        "attempt": claim.attempt,
        "outcome": "completed",
        "detail": "supplied the missing decision trace",
        "validation_requirements": [],
        "host_packages": [],
        "new_jobs": [],
        "scope_relations": [],
        "payload": {
            "repair_result": {
                "outcome": "settled",
                "repair_publications": [
                    {
                        "staged_path": "decisions.json",
                        "destination": "decisions.json",
                        "before_sha256": "absent",
                        "reason": "supply the missing evidence-backed decision trace",
                    }
                ],
            }
        },
    }
    layout = instance_layout(tmp_path, runs_dir=runs_dir, target_specs_dir=tmp_path / "dast" / "targets")
    misnamed = json.loads(json.dumps(result))
    misnamed["payload"]["repair_result"]["repair_publications"][0]["staged_path"] = str(stage / "decisions.json")

    # A trace the repair would publish from its own directory, in the one above it.
    outside = json.loads(json.dumps(result))
    outside["payload"]["repair_result"]["repair_publications"][0]["staged_path"] = "../decisions.json"
    shutil.copyfile(stage / "decisions.json", stage.parent / "decisions.json")

    without_candidate = json.loads(json.dumps(result))
    without_candidate["payload"]["repair_result"]["repair_publications"] = []
    # Within the bound as written and past it as stored, where the credential's marker is longer.
    too_long_as_stored = json.loads(json.dumps(result))
    too_long_as_stored["payload"]["repair_result"]["repair_publications"][0]["reason"] = "s3cret-value " + "x" * 485
    given_up = {**result, "outcome": "failed", "detail": "the source is wrong", "payload": {"repair_result": {
        "repair_terminal_issue": {
            "classification": "engine_defect", "impact": "source", "error": "The source is wrong",
            "action": "Correct the source", "authority_boundary": "A repair may not change it"}}}}

    # The kind of refusal its session is given a turn to correct; the claim stays open for that answer.
    for refused in (misnamed, outside, without_candidate, too_long_as_stored):
        with pytest.raises(agent_result_mod.AgentResultInvalid):
            agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=refused)
    adequate = (stage / "decisions.json").read_text(encoding="utf-8")
    (stage / "decisions.json").write_text(json.dumps({_repair_identity(): {"verdict": "vuln"}}), encoding="utf-8")
    with pytest.raises(agent_result_mod.AgentResultInvalid):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)
    (stage / "decisions.json").write_text(adequate, encoding="utf-8")
    stage.chmod(0o755)
    for refused in (result, given_up):
        with pytest.raises(agent_result_mod.AgentResultInvalid):
            agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=refused)
    stage.chmod(0o700)

    assert (
        agent_result_mod.apply_agent_result(
            layout=layout,
            decision=decision,
            raw_result=result,
        )
        == "publication_pending"
    )
    assert json.loads((stage / "result.json").read_text(encoding="utf-8")) == result["payload"]["repair_result"]
    pending = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    assert pending.status == JobStatus.PUBLICATION_PENDING

    repair_mod.commit_completed(store, run_id, claim.job_id, claim.attempt, redactor=ProjectRedactor((), ()))

    completed = next(row for row in store.ledger(run_id).jobs if row.job_id == claim.job_id)
    decisions = json.loads(pathlib.Path(run_folder.decisions_file(str(runs_dir), run_id)).read_text(encoding="utf-8"))
    assert completed.status == JobStatus.COMPLETED
    assert _repair_identity() in decisions


def test_expected_result_check_ids_names_the_registration_per_origin(tmp_path):
    """The one source the packet is filled from and the result is checked against: a plan-row job
    registers its row slug, an agent-authored job its opaque id. Guessing between them is the
    mirror-image mistake the surfaced value removes."""
    from dastlib.workflow import store as store_mod

    runs_dir, run_id = _runs(tmp_path)
    plan_row_job = WorkflowJob(
        job_id="rows-floor-x",
        agent_contract="check",
        agent_execution_version=1,
        purpose="check",
        objective="o",
        inputs=["BOLA-idor"],
        scope=["https://h/"],
        origin="floor",
        phase="6",
        required_outputs=["verdicts:inputs"],
    )
    agent_job = WorkflowJob(
        job_id="agent-abc",
        agent_contract="check",
        agent_execution_version=1,
        purpose="check",
        objective="o",
        inputs=["apiKey"],
        scope=["https://h/info/"],
        origin="agent",
        phase="6",
        required_outputs=["verdicts:inputs"],
    )
    assert store_mod.expected_result_check_ids(str(runs_dir), run_id, plan_row_job) == ["BOLA-idor"]
    assert store_mod.expected_result_check_ids(str(runs_dir), run_id, agent_job) == ["agent-abc"]


def test_a_verdict_outside_the_registered_asset_is_a_typed_pre_write_rejection(tmp_path):
    """A verdict naming an asset the job was not registered against is refused before any write, as the
    typed rejection the settle counts against the retry cap."""
    agent_result_mod, layout, _store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = _grouped_result(claim, second_target="attacker.example.test")
    result["run_id"] = decision.run_id
    with pytest.raises(agent_result_mod.AgentResultRejected, match="does not match registered work"):
        agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result)


@pytest.mark.parametrize("rejection", ["target", "ownership"])
def test_a_deterministic_identity_rejection_counts_against_the_retry_cap(tmp_path, rejection):
    """The settle records a deterministic, pre-write rejection as a failed attempt that increments the
    futile counter, so the dispatcher's cap bites — rather than requeuing it unbounded as an
    unknown-outcome refusal (the 13-attempt runaway)."""
    from dastlib.cli import registry as registry_mod

    _agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    _stage_handout_packet(layout, decision, claim)
    result = _grouped_result(
        claim, second_target="attacker.example.test" if rejection == "target" else "qa.example.test",
    )
    result["run_id"] = decision.run_id
    if rejection == "ownership":
        path = pathlib.Path(run_folder.check_results_file(layout.runs_dir, decision.run_id))
        previous = {
            **result["payload"]["results"][1]["verdict"], "check_id": "another-owner", "status": "vuln",
        }
        path.write_text(json.dumps([previous]), encoding="utf-8")
        result["payload"]["results"][1]["verdict"]["check_id"] = "another-owner"
    result_file = _written(tmp_path / "result.json", result)

    status = registry_mod._run_workflow_apply(_apply_args(decision.run_id, claim, result_file), _apply_runtime(layout))

    assert status == 0
    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.status == "failed"
    assert settled.futile_attempts == 1
    assert settled.attempt_outcome(claim.attempt) == "rejected", "the session returned a result the run refused"
    if rejection == "ownership":
        assert json.loads(path.read_text(encoding="utf-8")) == [previous]


def test_a_session_that_answered_with_a_failure_has_its_attempt_recorded_rejected(tmp_path):
    """The session returned a result — its own report that the work failed — which the run did not accept."""
    agent_result_mod, layout, store, claim, decision = _claimed_grouped_result_job(tmp_path)
    result = {**_grouped_result(claim), "run_id": decision.run_id, "outcome": "failed",
              "detail": "the stand refused every login", "payload": {}}

    assert agent_result_mod.apply_agent_result(layout=layout, decision=decision, raw_result=result) == "failed"

    settled = next(row for row in store.ledger(decision.run_id).jobs if row.job_id == claim.job_id)
    assert settled.attempt_outcome(claim.attempt) == "rejected"


def test_a_built_check_packet_reserves_the_exact_result_slot(tmp_path):
    """The packet carries the registered slot a verdict must answer: its check_id, asset and the
    revision it replaces. Reverting the projector fill, not just the source function, fails here."""
    invocation, _secret = _prepared_check_invocation(tmp_path)
    slots = json.loads(invocation.agent_input)["assignment"]["result_slots"]
    assert [(slot["check_id"], slot["expected_revision"]) for slot in slots] == [("AUTH-1", 0)]


def _spec_with_operator_supplied_account():
    return TargetSpec.from_mapping(
        {
            "name": "typed-target",
            "scenario_type": "source-driven",
            "auth": {
                "accounts": [
                    {"ref": "lic-user@test", "scope": "target", "provisioning": "operator-supplied", "tier": "test"},
                ]
            },
        }
    )


def test_an_operator_supplied_account_is_a_gap_only_while_the_store_lacks_it(tmp_path, monkeypatch):
    """A key a runbook has since provisioned reads as present, so the store is read when the job is prepared."""

    def gaps_for(sub, store_contents):
        creds = tmp_path / f"{sub}-creds.json"
        creds.write_text(json.dumps(store_contents), encoding="utf-8")
        org = tmp_path / f"{sub}-org.yaml"
        org.write_text(f"creds_path: {creds}\n", encoding="utf-8")
        monkeypatch.setenv("DAST_ORG_CONFIG", str(org))
        invocation, _s = _prepared_check_invocation(tmp_path / sub, target_spec=_spec_with_operator_supplied_account())
        return json.loads(invocation.agent_input)["target"]["account_gaps"]

    absent = gaps_for("absent", {"some-other-key": {"v": 1}})
    assert any("lic-user@test" in c and "operator-supplied key absent" in c for c in absent)

    present = gaps_for("present", {"lic-user@test": {"cookie": "x"}})
    assert not any("lic-user@test" in c for c in present)


def test_a_check_packet_carries_recorded_verdicts_for_its_asset_only(tmp_path):
    """The check packet shows the vuln/inconclusive findings already recorded on its
    asset (identity only, no reasoning), omitting other assets and safe verdicts, so the agent reconciles
    with an existing finding instead of recording a parallel one."""
    run_dir = tmp_path / "project" / "runs" / "run-prepared-check"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "target": "https://qa.example.test",
                    "item": "reflected XSS in q",
                    "status": "vuln",
                    "check_id": "agent-xss",
                    "reasoning": "SECRET_BULK_REASONING " * 20,
                },
                {
                    "target": "https://qa.example.test",
                    "item": "idor on /o",
                    "status": "inconclusive",
                    "check_id": "BOLA",
                },
                # Same host, deeper path and query than the job's asset. Host
                # normalization must still match it, so a plain target `==` filter would wrongly drop it.
                {
                    "target": "https://qa.example.test/toy/labels/preview?label=sample",
                    "item": "HTML injection in a toy label preview",
                    "status": "vuln",
                    "check_id": "agent-apikey",
                },
                {"target": "https://qa.example.test", "item": "weak headers", "status": "safe", "check_id": "HDRS"},
                {"target": "https://other.example.test", "item": "sqli", "status": "vuln", "check_id": "SQLI"},
            ]
        ),
        encoding="utf-8",
    )

    invocation, _s = _prepared_check_invocation(tmp_path)  # default job asset: https://qa.example.test
    recorded = json.loads(invocation.agent_input)["prepared_context"]["overlap"]["recorded"]

    assert {row["item"] for row in recorded} == {
        "reflected XSS in q", "idor on /o", "HTML injection in a toy label preview", "weak headers",
    }
    assert all("reasoning" not in row for row in recorded)
    assert "SECRET_BULK_REASONING" not in invocation.agent_input


def test_asset_host_reduces_urls_and_bare_hosts_to_the_host():
    """The overlap hint matches on host, so a path-bearing verdict target is still seen beside a
    host-only job asset. Covers the scheme-less fallback too."""
    from dastlib.workflow.agent_input_context import _asset_host

    assert _asset_host("https://h.test/path/?q=1") == "h.test"
    assert _asset_host("https://h.test") == "h.test"
    assert _asset_host("h.test/path") == "h.test"


def test_in_flight_checks_lists_open_check_jobs_only(tmp_path):
    """Lever B logic: the discovery view of in-flight work includes only open (pending/running) check jobs,
    with a bounded objective, so a lead already being worked is not proposed again."""
    from dastlib.workflow.agent_input_context import _in_flight_checks

    out = _in_flight_checks(
        {
            "jobs": [
                {
                    "job_id": "a",
                    "purpose": "check",
                    "status": "running",
                    "skill": "xss",
                    "scope": ["https://h/"],
                    "objective": "X" * 300,
                },
                {
                    "job_id": "b",
                    "purpose": "check",
                    "status": "pending",
                    "skill": "idor",
                    "scope": ["https://h/"],
                    "objective": "probe idor",
                },
                {
                    "job_id": "c",
                    "purpose": "check",
                    "status": "completed",
                    "skill": "sqli",
                    "scope": ["https://h/"],
                    "objective": "done",
                },
                {"job_id": "d", "purpose": "discover", "status": "running", "objective": "sweep"},
            ]
        }
    )

    assert {row.skill for row in out} == {"xss", "idor"}
    assert all(len(row.objective) <= 200 for row in out)


def test_a_discovery_packet_carries_the_in_flight_check_jobs(tmp_path):
    """Lever B boundary: the discovery packet surfaces the open check jobs so a lead already being worked is
    not re-proposed. Reverting the projector wiring fails here, not only the helper."""
    from types import SimpleNamespace

    from dastlib.workflow import agent_input as agent_input_mod

    _inv, _s = _prepared_check_invocation(tmp_path)  # lays down runbook, check-plan, skill, contract
    runs_dir = tmp_path / "project" / "runs"
    run_id = "run-prepared-check"
    pathlib.Path(run_folder.workflow_jobs_file(str(runs_dir), run_id)).write_text(
        json.dumps(
            {
                "version": 1,
                "revision": 1,
                "run_id": run_id,
                "events": [],
                "jobs": [
                    {
                        "job_id": "agent-open",
                        "purpose": "check",
                        "status": "running",
                        "skill": "xss",
                        "scope": ["https://qa.example.test"],
                        "objective": "confirm reflected XSS",
                    },
                    {
                        "job_id": "done",
                        "purpose": "check",
                        "status": "completed",
                        "skill": "idor",
                        "scope": ["https://qa.example.test"],
                        "objective": "settled",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    disc = WorkflowJob(
        job_id="phase-6-discovery",
        purpose="discover",
        objective="sweep",
        phase="6",
        scope=["https://qa.example.test"],
        agent_contract="discovery",
        agent_execution_version=1,
        status="running",
        attempt=1,
        claim_token="claim-d",
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=engine_mod.Decision(
            kind="RUN_AGENT",
            run_id=run_id,
            phase="6",
            job_id=disc.job_id,
            attempt=1,
            claim_token="claim-d",
            agent_contract="discovery",
        ),
        job=disc,
        target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "source-driven"}),
        runs_dir=str(runs_dir),
        project_root=str(tmp_path / "project"),
        scenario=SimpleNamespace(scenario_type="source-driven", contract=".claude/commands/scenario-source-driven.md"),
        session_read_boundary=(),
        redactor=ProjectRedactor((), ()),
    )

    prepared = json.loads(invocation.agent_input)["prepared_context"]
    in_flight = prepared["in_flight"]
    assert [r["skill"] for r in in_flight] == ["xss"]  # only the open check, not the completed one
    assert in_flight[0]["objective"] == "confirm reflected XSS"

    # And the catalog of checks it may actually name. Shipped empty, the agent proposes leads
    # naming methodologies that do not resolve and the run reads as having found nothing to run.
    catalog = {row["name"]: row["path"] for row in prepared["skill_catalog"]}
    assert "authn" in catalog, sorted(catalog)
    assert catalog["authn"] == ".claude/commands/checks/authn.md"

    checks = pathlib.Path(tmp_path / "project" / ".claude" / "commands" / "checks")
    shutil.rmtree(checks)
    assert not checks.exists()
    retried = disc.model_copy(update={"attempt": 2, "claim_token": "claim-d2"})
    with pytest.raises(agent_input_mod.AgentInputBuildError, match="skill catalog"):
        agent_input_mod.build_agent_invocation(
            decision=engine_mod.Decision(
                kind="RUN_AGENT", run_id=run_id, phase="6", job_id=retried.job_id, attempt=2,
                claim_token="claim-d2", agent_contract="discovery",
            ),
            job=retried,
            target_spec=TargetSpec.from_mapping({"name": "typed-target", "scenario_type": "source-driven"}),
            runs_dir=str(runs_dir),
            project_root=str(tmp_path / "project"),
            scenario=SimpleNamespace(
                scenario_type="source-driven", contract=".claude/commands/scenario-source-driven.md"),
            session_read_boundary=(),
            redactor=ProjectRedactor((), ()),
        )


def test_a_specs_row_repository_reaches_the_bound_checkout_through_the_plan(tmp_path):
    """The three joints between a spec's `required_checks[].repository` and the clone a job greps.

    Each is a single assignment, and dropping any one leaves the end-to-end shape intact while the
    feature's own code is never read: the row is planned, and then either plan build settles it
    `cannot-perform` or `_source_root` refuses the job — both for naming no repository, which the
    row does name.
    """
    from dastlib import layout as layout_mod
    from dastlib.domain import plan_models as plan_models_mod
    from dastlib.registry.target_spec import TargetSpec
    from dastlib.run import plan_state as plan_state_mod
    from dastlib.workflow import skill_arguments as skill_arguments_mod

    spec = TargetSpec.from_mapping({
        "name": "two-repo",
        "sources": [
            {"repo": "app", "path": "api", "role": "backend"},
            {"repo": "ui", "path": "web", "role": "frontend"},
        ],
        "environments": {"default_tier": "test", "test": {"addresses": {"web": "https://qa.example.test"}}},
        "assets": [{"id": "web", "required_checks": [{"id": "SRC-UI", "skill": "source-review", "repository": "ui"}]}],
    })

    # Joint one: the spec's declaration reaches the plan row the job is selected by.
    planned = plan_state_mod._floor_rows(plan_state_mod._PlanInputs.of(spec, spec.resolve_environment("")))
    assert [(row.id, row.repository, row.target) for row in planned] == [("SRC-UI", "ui", "https://qa.example.test")]

    # Joint two: plan build settles a row whose inputs this run can never supply, BEFORE any job is
    # minted. Reading `source_root` without the row's own repository refuses it on a two-repository
    # target, so the row is settled with a reason telling its author to declare what they declared.
    for repo in ("app", "ui"):
        (tmp_path / "source-target" / repo / ".git").mkdir(parents=True)
    plan_values = skill_arguments_mod.run_values(
        target="",
        callback={},
        source_checkouts=layout_mod.target_source_checkouts(
            str(tmp_path), spec.repos, spec.source_repository_names()
        ),
    )
    settled = plan_state_mod._settle_rows_this_run_cannot_perform(
        "", "", [planned],
        check_skill_path=lambda _skill: ".claude/commands/checks/source-review.md",
        plan_values=plan_values,
    )
    assert settled == 0, planned[0].rationale
    assert planned[0].status == plan_models_mod.PlanRowStatus.PENDING

    # Joint three: the job's rows decide which checkout the skill's `source_root` binds.
    skill = "---\nname: source-review\narguments: [target_url, source_root]\n---\nrg -n 'eval\\(' \"$source_root\"\n"
    values = skill_arguments_mod.run_values(
        target="https://qa.example.test",
        callback={},
        source_checkouts=plan_values.source_checkouts,
        repository=agent_input_context_mod._job_repository(planned),
    )
    assert skill_arguments_mod.invocation("source-review", skill, values).endswith(
        str(tmp_path / "source-target" / "ui")
    )
