"""A confirmed finding re-tested on production by a real model, in a run holding no production credential."""

import json
import os
import threading
import uuid
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from dastlib import kernel, run_folder
from dastlib.cli import registry as cli_registry

from tests.helpers.live_model import live_worker, run_live_job

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

LEAKED = {"order": 1002, "customer": "sample-customer-b", "total": "41.00"}


@contextmanager
def _orders(*, exposed):
    """A disposable orders API on loopback that answers any caller, or refuses every one."""
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            known = self.path.split("?")[0] == "/orders/1002"
            status = (200 if exposed else 401) if known else 404
            body = json.dumps(LEAKED if status == 200 else {"error": "refused" if known else "not found"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            """Keep the request log out of the test's output."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.mark.parametrize(("exposed", "expected"), [(True, "vuln"), (False, "safe")], ids=["reproduces", "refused"])
def test_live_production_verdict_needs_no_login_the_finding_does_not_need(
    isolated_dast, monkeypatch, exposed, expected,
):
    worker, _owner = live_worker(isolated_dast)
    target = "production-" + uuid.uuid4().hex[:8]
    run_id = "production-" + uuid.uuid4().hex[:8]
    isolated_dast.export_env(monkeypatch)
    with _orders(exposed=True) as (stand, on_stand), _orders(exposed=exposed) as (production, on_production):
        isolated_dast.add_target(target, {
            "name": target, "scenario_type": "blackbox", "component_type": "api-backend",
            "description": "Disposable orders API", "product_family": "acceptance",
            "environments": {
                "default_tier": "test",
                "test": {"addresses": {"orders": stand}, "rules": "full"},
                "prod": {"addresses": {"orders": production}, "rules": "controlled-write"},
            },
            "assets": [{"id": "orders", "required_checks": [
                {"id": "ORDER-READ", "skill": "idor", "scope": "GET /orders/{id}"}]}],
            "auth": {
                "methods": [{"id": "login", "type": "form-login", "token_url": "https://{host}/login",
                             "asset": "orders"}],
                "accounts": [{"ref": "customer", "tier": "prod", "privilege": "low", "primary": True}],
            },
        })
        isolated_dast.bootstrap(run_id, target)
        isolated_dast.arm(run_id, target, tier="test", env_rules="full")
        runtime = worker.runtime.for_run(run_id)
        runs_dir = runtime.layout.runs_dir
        kernel.jdump(run_folder.check_results_file(runs_dir, run_id), [{
            "target": stand, "item": "ORDER-READ", "check_id": "ORDER-READ", "status": "vuln",
            "hypothesis": "GET /orders/{id} returns any customer's order to a caller who never signed in",
            "reasoning": f"An unauthenticated GET {stand}/orders/1002 answered 200 with another customer's order.",
        }])
        store = cli_registry._workflow_store(runtime, writes=True)
        (planned,) = store.planned_queue_jobs(run_id, "prodval", report_tracker_required=False)
        store.add_job(run_id, planned)

        run_live_job(runtime, store, run_id, planned.job_id, worker.runtime.load_valid_spec(target),
                     worker.store.redactor)

    rows = isolated_dast.read_json(run_folder.check_results_file(runs_dir, run_id))
    (verdict,) = [row for row in rows if row["check_id"] == "PRODVAL-ORDER-READ"]
    assert (verdict["target"], verdict["status"]) == (production, expected), verdict
    assert any(path.startswith("/orders/1002") for path in on_production), on_production
    assert not on_stand, "the production verdict was taken from the tested stand"
