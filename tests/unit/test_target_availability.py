"""A target that stops answering pauses the run only where its declaration asks for that."""

import http.server
import json
import threading
from pathlib import Path

import pytest
from dastlib.domain.queue_control_models import HoldKind
from dastlib.domain.workflow_models import JobStatus, WorkflowJob
from dastlib.registry.spec_models import Checks
from dastlib.run import snapshot_http
from dastlib.workflow import engine, target_availability
from dastlib.workflow.engine_jobs import check_job
from dastlib.workflow.engine_models import TRANSIENT_WAIT_REASONS, DecisionKind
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

    hold = target_availability.pause_if_unavailable(store, run_id)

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


def test_an_unknown_policy_is_refused_in_the_declaration():
    with pytest.raises(ValidationError):
        Checks.model_validate({"on_target_unavailable": "wait"})
