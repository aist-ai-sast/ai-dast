"""What a run does when its target or a dependency stops answering, as the target declares it."""

import http.server
import json
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import run_folder
from dastlib.domain.queue_control_models import HoldKind
from dastlib.domain.target_context_models import UnavailablePolicy
from dastlib.domain.workflow_models import AgentContractName, CoreJob, JobStatus, WorkflowJob, WorkflowOperation
from dastlib.registry import spec_models
from dastlib.registry.spec_models import Checks
from dastlib.registry.targets import TargetSpec
from dastlib.run import liveness, session_sandbox, snapshot_http
from dastlib.workflow import engine, run_conditions
from dastlib.workflow.agent_input_context import _asked_again
from dastlib.workflow.engine_jobs import check_job
from dastlib.workflow.engine_models import TRANSIENT_WAIT_REASONS, DecisionKind, WaitReason
from dastlib.workflow.stage_facts import StageFacts
from pydantic import ValidationError

from tests.conftest import write_run_state
from tests.unit.test_workflow_dispatcher import _runs, _store

RUN_PHASE = "6"


class _Refusing(http.server.BaseHTTPRequestHandler):
    """Answers every request with 403: a refusal is still an answer."""

    def do_GET(self):
        self.send_error(403)

    def log_message(self, *_args):
        pass


class Stand:
    """An HTTP service that can be taken down and brought back on the same port."""

    def __init__(self):
        self.port, self.server = 0, None
        self.up()

    def up(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), _Refusing)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def down(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    @property
    def address(self):
        return f"http://127.0.0.1:{self.port}"


@pytest.fixture
def stand(monkeypatch):
    monkeypatch.setattr(snapshot_http, "ANSWER_RETRY_SECONDS", 1)
    monkeypatch.setattr(snapshot_http, "ANSWER_RETRIES", 1)
    stand = Stand()
    yield stand
    stand.down()


def _run(tmp_path, stand, checks):
    runs_dir, run_id = _runs(tmp_path)
    write_run_state(runs_dir, run_id, phase=RUN_PHASE)
    armed = Path(runs_dir) / run_id / "snapshot" / "target-spec.armed.json"
    spec = json.loads(armed.read_text())
    spec["environments"]["prod"]["addresses"] = {"app": stand.address}
    armed.write_text(json.dumps(spec | {"checks": checks}))
    store = _store(runs_dir)
    for name in ("first", "second"):
        store.add_job(run_id, check_job(job_id=name, objective=f"Check {name}", scope=[stand.address],
                                        inputs=[name], origin="floor", phase=RUN_PHASE))
    return store, run_id


def test_a_production_re_test_waits_for_production_and_not_for_the_stand(tmp_path, stand):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    production = Stand()
    production.down()
    store.add_job(run_id, WorkflowJob(
        job_id="prodval-1", purpose="check", agent_contract="prodval", agent_execution_version=1, phase=RUN_PHASE,
        queue_name="prodval", source_verdict_id="verdict-1", scope=[stand.address],
        validation_asset=production.address))

    hold = run_conditions.settle(store, run_id)

    assert f"127.0.0.1:{production.port}" in hold.reason
    assert f"127.0.0.1:{stand.port}" not in hold.reason


def _next(store, run_id, **options):
    return engine._phase_work(store, run_id, RUN_PHASE, facts=StageFacts(), callables={}, performed=[], **options)


def _resume(store, run_id):
    ledger = store.ledger(run_id)
    store.control_queue(run_id, {
        "action": "resume", "item_id": ledger.standing_pauses[0].hold_id, "request_id": f"resume-{ledger.revision}",
        "expected_revision": ledger.revision, "reason": "the stand was restarted"}, actor="operator")


def test_a_target_that_went_down_pauses_the_run_until_an_operator_resumes_it(tmp_path, stand):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    stand.down()

    paused = _next(store, run_id)

    assert paused.kind == DecisionKind.WAIT_WORK
    assert paused.wait_reason in TRANSIENT_WAIT_REASONS, "an unattended run waits for the operator, it does not end"
    ledger = store.ledger(run_id)
    [hold] = ledger.standing_pauses
    assert hold.kind == HoldKind.TARGET_UNAVAILABLE
    assert f"127.0.0.1:{stand.port}" in hold.reason
    assert {job.status for job in ledger.jobs if job.phase == RUN_PHASE} == {JobStatus.PENDING}

    stand.up()
    assert store.queue_blocked(run_id), "the target coming back does not lift the pause by itself"
    _resume(store, run_id)
    assert _next(store, run_id).kind == DecisionKind.RUN_AGENT


def test_a_resume_while_the_target_is_still_down_pauses_again(tmp_path, stand):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    stand.down()
    _next(store, run_id)
    _resume(store, run_id)

    assert _next(store, run_id).kind == DecisionKind.WAIT_WORK
    assert [bool(hold.released_at) for hold in store.ledger(run_id).holds] == [True, False]


@pytest.mark.parametrize("checks", [{}, {"on_target_unavailable": "continue"}])
def test_a_target_that_does_not_ask_for_the_pause_keeps_handing_work_out(tmp_path, stand, checks):
    store, run_id = _run(tmp_path, stand, checks)
    stand.down()

    assert _next(store, run_id).kind == DecisionKind.RUN_AGENT
    assert not store.ledger(run_id).holds


def test_a_target_that_comes_back_while_it_is_asked_does_not_pause_the_run(tmp_path, stand, monkeypatch):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    stand.down()
    monkeypatch.setattr(snapshot_http, "ANSWER_RETRIES", 5)
    returning = threading.Timer(0.5, stand.up)
    returning.start()

    assert _next(store, run_id).kind == DecisionKind.RUN_AGENT
    returning.join()
    assert not store.ledger(run_id).holds


def test_a_target_that_answers_with_a_refusal_is_available(tmp_path, stand):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})

    assert _next(store, run_id).kind == DecisionKind.RUN_AGENT


def test_an_address_of_another_service_is_not_asked_over_http(stand):
    stand.down()

    assert snapshot_http.unanswered_addresses({f"rtsp://127.0.0.1:{stand.port}", "127.0.0.1"}) == []


def test_closing_a_run_is_not_held_by_an_unavailable_target(tmp_path, stand):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    stand.down()

    _next(store, run_id, closing=True)

    assert not store.ledger(run_id).holds


DECLARED = """\
name: example-web
description: A target that states what its run does when it stops answering.
component_type: spa-frontend
product_family: example
environments:
  default_tier: prod
  prod: {{addresses: {{web: "https://web.example.test"}}, rules: read-only}}
checks: {{on_target_unavailable: {policy}}}
assets:
  - id: web
    required_checks:
      - {{id: AUTHN, skill: auth, scope: "login handling"}}
"""


@pytest.mark.parametrize("policy", list(UnavailablePolicy))
def test_a_run_is_armed_with_the_policy_its_target_file_declares(isolated_dast, policy):
    isolated_dast.add_target("example-web", DECLARED.format(policy=policy))
    run_dir = isolated_dast.arm("2026-08-20_prod_deep_example-web", "example-web")

    spec = TargetSpec.from_mapping(isolated_dast.read_json(run_dir / "snapshot" / "target-spec.armed.json"))
    assert spec.check_settings.on_target_unavailable is policy


def test_an_unknown_policy_is_refused_in_the_declaration():
    with pytest.raises(ValidationError):
        Checks.model_validate({"on_target_unavailable": "wait"})


def test_a_dependency_the_run_can_do_without_cannot_ask_to_hold_it():
    with pytest.raises(ValidationError, match="optional"):
        spec_models.Dependency.model_validate(
            {"target": "backend", "why": "orders", "optional": True, "on_unavailable": "pause"})


class Dependency:
    """A required dependency of a prepared run, which the test takes down and brings back."""

    def __init__(self, tmp_path, monkeypatch, **declared):
        self.up, self.command = True, "probe"
        self.store, self.run_id = _run(tmp_path, Stand(), {})
        run_dir = Path(self.store.runs_dir) / self.run_id
        resolved = run_dir / "snapshot" / "resolved-target.json"
        resolved.write_text(json.dumps({
            "target_name": "qa", "tier": "prod", "env_rules": "full",
            "depends_on": [{"target": "backend", "setup": "../backend/launch.md", **declared}]}))
        self.store.add_job(self.run_id, WorkflowJob(
            job_id=CoreJob.ENVIRONMENT_PREPARATION, purpose="prepare", agent_contract="environment-preparation",
            agent_execution_version=1, phase="3"))
        monkeypatch.setattr(run_conditions.liveness, "serves", lambda *_args, **_options: self.up)
        self.prepared("ready")

    @property
    def runbook(self):
        return Path(run_folder.runbook_file(self.store.runs_dir, self.run_id))

    @property
    def row(self):
        return json.loads(self.runbook.read_text())["resources"][0]

    def prepared(self, status, *, failures=0):
        """The preparation answers, after `failures` handouts that did not."""
        if self.preparation.status == JobStatus.COMPLETED:
            self.store.reopen(self.run_id, CoreJob.ENVIRONMENT_PREPARATION)
        for _ in range(failures):
            claim = self.store.claim(self.run_id, "runner", job_id=CoreJob.ENVIRONMENT_PREPARATION)
            self.store.fail(self.run_id, claim.job_id, claim.claim_token, {"outcome": "failed", "detail": "no image"})
            self._set(claim.job_id, not_before="")
            assert self.next().job_id == CoreJob.ENVIRONMENT_PREPARATION
        self.runbook.parent.mkdir(parents=True, exist_ok=True)
        self.runbook.write_text(json.dumps({"resources": [{
            "resource": "backend", "kind": "dependency", "status": status, "detail": "observed",
            "alive_command": self.command}]}))
        claim = self.store.claim(self.run_id, "runner", job_id=CoreJob.ENVIRONMENT_PREPARATION)
        self.store.complete(self.run_id, claim.job_id, claim.claim_token, {"outcome": "completed"})

    @property
    def preparation(self):
        return self.store.ledger(self.run_id).job(CoreJob.ENVIRONMENT_PREPARATION)

    def _ended(self, job_id):
        """The ledger's own line that the job completed, without the outputs a real check owes."""
        with self.store._ledger_lock(self.run_id):
            ledger = self.store._load_ledger(self.run_id)
            self.store._record_transition(ledger, WorkflowOperation.COMPLETED, ledger.job(job_id))
            self.store._write_ledger(self.run_id, ledger)

    def _set(self, job_id, **changes):
        path = Path(run_folder.workflow_jobs_file(self.store.runs_dir, self.run_id))
        ledger = json.loads(path.read_text())
        next(row for row in ledger["jobs"] if row["job_id"] == job_id).update(changes)
        path.write_text(json.dumps(ledger))

    def falls_under_work(self):
        """It stops serving after research was handed out."""
        assert self.next().job_id == "first"
        self.up = False

    def next(self):
        """What the run hands out now; the handout is given back, so the next step decides afresh."""
        decision = _next(self.store, self.run_id)
        if decision.kind == DecisionKind.RUN_AGENT:
            self._set(decision.job_id, status=JobStatus.PENDING, claimed_by="", claim_token="", claimed_at="")
        return decision


@pytest.mark.parametrize("contract", [AgentContractName.CHECK, AgentContractName.RETEST])
def test_a_fallen_dependency_is_given_back_to_the_job_that_prepared_it(tmp_path, monkeypatch, contract):
    dependency = Dependency(tmp_path, monkeypatch)
    dependency._set("first", agent_contract=contract)
    assert dependency.next().job_id == "first"

    dependency.up = False
    given_back = dependency.next()
    assert given_back.job_id == CoreJob.ENVIRONMENT_PREPARATION, given_back
    assert dependency.row["status"] == "unavailable"
    told = _asked_again(dependency.store.ledger(dependency.run_id).job(CoreJob.ENVIRONMENT_PREPARATION))
    assert told.is_all_that_is_new and "backend" in told.reason and "probe" in told.reason

    dependency.up = True
    dependency.prepared("ready")
    assert dependency.next().job_id == "first"


@pytest.mark.parametrize(("policy", "kind"), [
    ("pause", DecisionKind.WAIT_WORK), ("continue", DecisionKind.RUN_AGENT)])
def test_the_declared_policy_applies_once_the_preparation_could_not_bring_it_back(
        tmp_path, monkeypatch, policy, kind):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable=policy)
    dependency.falls_under_work()
    dependency.next()
    dependency.prepared("unavailable")

    decision = dependency.next()

    assert decision.kind == kind
    assert decision.job_id != CoreJob.ENVIRONMENT_PREPARATION, "the same fall is not prepared twice"


def test_the_repairing_session_is_told_what_ended_last_and_reads_everything_after_a_failure(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    store, run_id = dependency.store, dependency.run_id
    claim = store.claim(run_id, "runner", job_id="second")
    result = Path(run_folder.workflow_result_file(store.runs_dir, run_id, "second"))
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(json.dumps({"agent_publication": {
        "attempt": claim.attempt, "input_digest": "", "result": {"detail": "the page size was set to 0"}}}))
    dependency._set("second", status=JobStatus.COMPLETED, claim_token="")
    dependency._ended("second")
    dependency.up = False
    dependency.next()

    first = store.ledger(run_id).job(CoreJob.ENVIRONMENT_PREPARATION)
    assert "the page size was set to 0" in _asked_again(first).reason and str(result) in _asked_again(first).reason

    dependency._set(first.job_id, status=JobStatus.PENDING)
    claim = store.claim(run_id, "runner", job_id=first.job_id)
    store.fail(run_id, claim.job_id, claim.claim_token, {"outcome": "failed", "detail": "no image"})
    retried = store.ledger(run_id).job(first.job_id)
    retried.attempt += 1
    assert not _asked_again(retried).is_all_that_is_new, "the failed attempt is new to it as well"


def test_the_repairing_session_is_told_why_the_work_that_ended_last_failed(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    store, run_id = dependency.store, dependency.run_id
    claim = store.claim(run_id, "runner", job_id="second")
    store.fail(run_id, claim.job_id, claim.claim_token, {"outcome": "failed", "detail": "the import used up the disk"})
    dependency.up = False

    assert dependency.next().job_id == CoreJob.ENVIRONMENT_PREPARATION

    assert "the import used up the disk" in dependency.preparation.asked_again.reason


def test_two_dependencies_that_fell_together_are_one_question(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    resolved = Path(dependency.store.runs_dir) / dependency.run_id / "snapshot" / "resolved-target.json"
    armed = json.loads(resolved.read_text())
    armed["depends_on"].append({"target": "queue", "setup": "../queue/launch.md"})
    resolved.write_text(json.dumps(armed))
    book = json.loads(dependency.runbook.read_text())
    book["resources"].append({**book["resources"][0], "resource": "queue"})
    dependency.runbook.write_text(json.dumps(book))
    dependency.falls_under_work()

    dependency.next()

    reason = dependency.store.ledger(dependency.run_id).job(CoreJob.ENVIRONMENT_PREPARATION).asked_again.reason
    assert "`backend` stopped" in reason and "`queue` stopped" in reason


def test_a_dependency_without_a_setup_costs_no_agent(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch, setup="", on_unavailable="pause")
    dependency.up = False

    assert dependency.next().wait_reason == WaitReason.OPERATOR_HOLD
    assert dependency.store.ledger(dependency.run_id).job(CoreJob.ENVIRONMENT_PREPARATION).status == JobStatus.COMPLETED


def test_a_dependency_that_returned_by_itself_is_prepared_again_when_it_falls_again(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    dependency.prepared("unavailable")
    assert dependency.next().job_id == "first"
    assert dependency.row["status"] == "ready"

    dependency.up = False
    assert dependency.next().job_id == CoreJob.ENVIRONMENT_PREPARATION


def test_failures_before_an_accepted_answer_do_not_count_against_the_next_recovery(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    for _ in range(6):
        dependency.falls_under_work()
        assert dependency.next().job_id == CoreJob.ENVIRONMENT_PREPARATION
        dependency.up = True
        dependency.prepared("ready", failures=2)
        assert dependency.next().job_id == "first"


def test_one_that_falls_before_any_work_is_not_prepared_again(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable="pause")
    dependency.up = False

    assert dependency.next().wait_reason == WaitReason.OPERATOR_HOLD
    assert dependency.preparation.status == JobStatus.COMPLETED


@pytest.mark.parametrize("command", ["probe", ""], ids=["did-not-come-up", "nothing-to-ask-it-by"])
def test_a_person_who_lifts_the_pause_has_the_preparation_asked_once_more(tmp_path, monkeypatch, command):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable="pause")
    dependency.falls_under_work()
    dependency.next()
    dependency.command = command
    dependency.prepared("unavailable")
    assert dependency.next().wait_reason == WaitReason.OPERATOR_HOLD

    _resume(dependency.store, dependency.run_id)
    assert dependency.next().job_id == CoreJob.ENVIRONMENT_PREPARATION
    assert "still does not serve" in dependency.preparation.asked_again.reason

    dependency.prepared("unavailable")
    assert dependency.next().wait_reason == WaitReason.OPERATOR_HOLD


def test_a_person_who_lifts_the_pause_has_a_preparation_that_failed_for_good_asked_once_more(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable="pause")
    dependency.falls_under_work()
    while (decision := dependency.next()).job_id == CoreJob.ENVIRONMENT_PREPARATION:
        claim = dependency.store.claim(dependency.run_id, "runner", job_id=decision.job_id)
        dependency.store.fail(
            dependency.run_id, claim.job_id, claim.claim_token, {"outcome": "failed", "detail": "no image"})
        dependency._set(claim.job_id, not_before="")
    assert decision.wait_reason == WaitReason.OPERATOR_HOLD
    assert dependency.preparation.status == JobStatus.FAILED

    _resume(dependency.store, dependency.run_id)

    assert dependency.next().job_id == CoreJob.ENVIRONMENT_PREPARATION
    assert "still does not serve" in dependency.preparation.asked_again.reason


def test_research_waits_while_the_preparation_waits_for_its_retry(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch)
    dependency.falls_under_work()
    claim = dependency.store.claim(dependency.run_id, "runner", job_id=dependency.next().job_id)
    dependency.store.fail(
        dependency.run_id, claim.job_id, claim.claim_token, {"outcome": "failed", "detail": "no image"})

    decision = dependency.next()

    assert (decision.wait_reason, decision.job_ids) == (WaitReason.RETRY_BACKOFF, (claim.job_id,))


def test_cleanup_does_not_wait_for_what_no_longer_answers(tmp_path, monkeypatch):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable="pause")
    for name in ("first", "second"):
        dependency._set(name, status=JobStatus.CANCELLED)
    dependency.store.add_job(dependency.run_id, WorkflowJob(
        job_id="close", purpose="close", agent_contract="close", agent_execution_version=1, phase="9"))
    dependency.up = False

    assert run_conditions.settle(dependency.store, dependency.run_id) is None


@pytest.mark.parametrize("state", [{"optional": True}, {"host_cannot_ask": True}])
def test_an_optional_dependency_and_one_the_host_cannot_ask_leave_the_run_as_it_was(tmp_path, monkeypatch, state):
    dependency = Dependency(tmp_path, monkeypatch, on_unavailable="pause", optional=state.get("optional", False))
    dependency.up = None if state.get("host_cannot_ask") else False

    assert dependency.next().job_id == "first"
    assert dependency.row["status"] == "ready"


@pytest.fixture
def ask(tmp_path, monkeypatch):
    """Ask through the real process supervisor, without the session boundary, under a bound the test names."""
    monkeypatch.setattr(snapshot_http, "ANSWER_RETRY_SECONDS", 0)
    monkeypatch.setattr(liveness.prepared_services, "running_socket", lambda *_args: "")
    monkeypatch.setattr(liveness.session_sandbox, "boundary_of_run", lambda *_args: None)
    monkeypatch.setattr(liveness.session_sandbox, "build",
                        lambda argv, *_args, **_options: session_sandbox.SessionSandbox(tuple(argv), ()))
    (tmp_path / "run").mkdir()
    layout = SimpleNamespace(run_services_dir=tmp_path, project_root=str(tmp_path), runs_dir=str(tmp_path))

    def ask(command, *, longest):
        monkeypatch.setattr(
            liveness.org_config, "operation_policy", lambda _org: SimpleNamespace(maximum_seconds=longest))
        return liveness.serves(command, layout=layout, run_id="run")

    return ask


@pytest.mark.parametrize(("command", "answer"), [("exit 0", True), ("exit 3", False)])
def test_a_command_answers_by_its_exit_code(ask, command, answer):
    assert ask(command, longest=600) is answer


def test_a_command_that_outlasts_the_operators_bound_leaves_the_answer_unknown(ask):
    assert ask("sleep 60; exit 3", longest=1) is None


def test_a_stopped_run_does_not_wait_for_the_command(ask, tmp_path):
    Path(run_folder.stop_sentinel_file(str(tmp_path), "run")).write_text("stop", encoding="utf-8")

    assert ask("sleep 60; exit 3", longest=600) is None


def test_a_preparation_that_failed_while_the_target_was_silent_is_asked_again_once_a_person_lets_the_run_go_on(
    tmp_path, stand,
):
    store, run_id = _run(tmp_path, stand, {"on_target_unavailable": "pause"})
    store.add_job(run_id, WorkflowJob(
        job_id=CoreJob.ENVIRONMENT_PREPARATION, purpose="troubleshoot", agent_contract="environment-preparation",
        agent_execution_version=1, phase=RUN_PHASE, objective="Prepare the stand"))
    claim = store.claim(run_id, "runner", job_id=CoreJob.ENVIRONMENT_PREPARATION)
    store.fail(run_id, claim.job_id, claim.claim_token, {"detail": "the camera does not answer"})
    stand.down()
    run_conditions.settle(store, run_id)
    stand.up()

    _resume(store, run_id)
    run_conditions.settle(store, run_id)

    again = store.ledger(run_id).job(CoreJob.ENVIRONMENT_PREPARATION)
    assert again.status == JobStatus.PENDING and "answers now" in again.asked_again.reason
