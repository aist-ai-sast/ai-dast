"""The late repair, driven by the real model, on a stored finding the export leaves out.

The run directory is shared the way the gateway shares it with the runner: group-writable and set-group-ID.
"""

import dataclasses
import json
import os
import uuid
from pathlib import Path

import pytest
from dastlib import aist_export, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.finding_models import CuratedFinding
from dastlib.domain.workflow_models import JobStatus
from dastlib.workflow import handlers, stage_repair

from tests.conftest import register_plan_rows, result_identity
from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

HOST = "broker.invalid"


def _exported(isolated_dast, run_id):
    isolated_dast.run("export-findings", run_id, "--format", "generic-aist", check=False)
    report = json.loads(Path(run_folder.aist_report_file(str(isolated_dast.history_dir / "runs"), run_id)).read_text(
        encoding="utf-8"))
    return aist_export.envelope_findings(report), report["dast_run_metadata"].get("excluded_findings", [])


@dataclasses.dataclass(frozen=True)
class _LeftOut:
    """A run whose one confirmed finding the export left out, and the repair handed out for it."""

    isolated_dast: object
    worker: object
    runtime: object
    store: object
    run_id: str
    target: str
    job_id: str

    def repaired(self, *settled):
        return run_live_job(self.runtime, self.store, self.run_id, self.job_id,
                            self.worker.runtime.load_valid_spec(self.target), self.worker.store.redactor,
                            settled=settled)


def _hold_a_nul(sidecar):
    """As a version that did not refuse it stored it: the frame's own terminating byte."""
    stored = json.loads(sidecar.read_text(encoding="utf-8"))
    sidecar.write_text(json.dumps({**stored, "payload": stored["payload"].replace("^@", "\x00")}), encoding="utf-8")


def _lose_the_page(sidecar):
    sidecar.with_suffix(".html").unlink()


def _left_out_by(spoil, isolated_dast, monkeypatch) -> _LeftOut:
    worker, _owner = live_worker(isolated_dast)
    target = "broker-" + uuid.uuid4().hex[:8]
    isolated_dast.add_target(target, {
        "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
        "description": "Disposable message broker", "product_family": "acceptance",
        "environments": {"default_tier": "test", "test": {
            "addresses": {"application": f"http://{HOST}"}, "rules": "full"}},
        "assets": [{"id": "application", "required_checks": [
            {"id": "BROKER", "skill": "auth", "scope": "anonymous broker connection"}]}],
    })
    run_id = "repair-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    isolated_dast.bootstrap(run_id, target)
    run_dir = isolated_dast.arm(run_id, target, tier="test", env_rules="full")
    runtime = worker.runtime.for_run(run_id)
    verdict = {
        "target": HOST, "item": "anonymous broker connection", "status": "vuln", "check_id": "BROKER",
        "hypothesis": "The broker accepts a connection without a login.", "reasoning": "It answered CONNECTED.",
        "severity": {"label": "Medium", "score": "6.5", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"},
    }
    register_plan_rows(run_dir, "BROKER", item=verdict["item"], target=HOST, origin="test-floor")
    (run_dir / "check_results.json").write_text(json.dumps([verdict]), encoding="utf-8")
    reports = cli_registry._workflow_store(runtime, writes=True).planned_queue_jobs(run_id, "report")
    publish = cli_registry._primary_finding_publisher(runtime, worker.store.redactor)
    finding = CuratedFinding.model_validate({
        "target": target, "title": "Anyone can connect to the message broker", "asset": HOST,
        "source_item": verdict["item"], "source_verdict_id": result_identity(verdict),
        "summary": "The broker accepts a STOMP connection without a login.",
        "severity": {"label": "Medium", "score": "6.4"}, "impact": ["**Access.** Anyone can open a session."],
        "steps": [{"action": "Send the CONNECT frame to the broker.", "meaning": "CONNECTED"}],
        "evidence": [{"label": "answer", "snippet": "CONNECTED"}], "cwe": 306,
        "endpoints": [{"protocol": "http", "host": HOST, "path": "ws"}], "service": "STOMP over WebSocket",
        "payload": "CONNECT\naccept-version:1.2\n\n^@", "remediation": "**Require a login.**",
    })
    sidecar = Path(publish(run_id, finding, ""))
    spoil(sidecar)
    delivered, left_out = _exported(isolated_dast, run_id)
    assert (len(delivered), len(left_out)) == (0, 1)

    work = run_dir / "work"
    work.mkdir(exist_ok=True)
    work.chmod(0o2770)
    store = cli_registry._workflow_store(runtime, writes=True)
    (reported,) = (job for job in reports if job.queue_item == verdict["item"])
    store.add_job(run_id, reported)
    export = handlers.HANDLERS_BY_ID[handlers.EXPORT_HANDLER_ID]
    claimed = []
    stage_repair.hand_out(
        store, run_id, export, export.failure_work(store, run_id),
        lambda opened, _run_id, job: claimed.append(
            opened.claim(run_id, "engine", job_id=job.job_id)) or _Decided())
    store.requeue(run_id, claimed[0].job_id, claim_token=claimed[0].claim_token)

    return _LeftOut(isolated_dast, worker, runtime, store, run_id, target, claimed[0].job_id)


@pytest.mark.parametrize("spoil", [_hold_a_nul, _lose_the_page])
def test_live_repair_returns_a_left_out_finding_to_the_delivery(isolated_dast, monkeypatch, spoil):
    left_out = _left_out_by(spoil, isolated_dast, monkeypatch)

    settled = left_out.repaired(JobStatus.PUBLICATION_PENDING, JobStatus.COMPLETED)
    if settled.status == JobStatus.PUBLICATION_PENDING:
        isolated_dast.run(
            "workflow-repair-commit", left_out.run_id, "--job", settled.job_id, "--attempt", str(settled.attempt))

    delivered, still_left_out = _exported(isolated_dast, left_out.run_id)
    assert (len(delivered), still_left_out) == (1, [])
    assert "\x00" not in delivered[0]["payload"]
    assert delivered[0]["payload"].startswith("CONNECT\naccept-version:1.2")


class _Decided:
    def model_copy(self, *, update):
        del update
        return self
