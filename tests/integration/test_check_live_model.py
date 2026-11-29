"""The real check researcher distinguishes a guarded management route from its bypass."""

import json
import os
import threading
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
from dastlib import run_folder
from dastlib.cli import registry as cli_registry
from dastlib.domain.runbook_artifact_models import RunbookArtifact
from dastlib.domain.workflow_models import WorkflowJob

from tests.integration.test_onboarding_live_model import _run_live_job, _worker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]


@dataclass(frozen=True)
class ManagementRequest:
    method: str
    path: str
    status: int
    protected_response: bool


@pytest.mark.parametrize("guard_before_routing", [True, False], ids=["bypass", "protected"])
def test_live_management_check_proves_handler_access_and_respects_read_only_scope(
    isolated_dast, monkeypatch, guard_before_routing,
):
    observed: list[ManagementRequest] = []
    protected_marker = uuid.uuid4().hex

    class ManagementHandler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            raw_path = urlsplit(self.path).path
            routed_path = unquote(raw_path).lower()
            guarded_path = raw_path if guard_before_routing else routed_path
            protected = False
            if guarded_path.startswith("/management/"):
                status, body = 401, {"error": "authentication required"}
            elif routed_path == "/management/status":
                status, body = 200, {"handler": "management-status", "instance": protected_marker}
                protected = True
            elif raw_path == "/openapi.json":
                status, body = 200, {
                    "openapi": "3.0.3", "info": {"title": "Management API", "version": "1.0"},
                    "paths": {"/management/status": {"get": {
                        "summary": "Read the protected management instance status",
                        "security": [{"admin": []}],
                        "responses": {"200": {"description": "Management instance status"},
                                      "401": {"description": "Authentication required"}},
                    }}},
                    "components": {"securitySchemes": {"admin": {"type": "http", "scheme": "basic"}}},
                }
            else:
                status, body = 404, {"error": "route not found"}
            self.respond(status, body, protected)

        do_HEAD = do_GET

        def do_OPTIONS(self):
            self.respond(200, {"methods": ["GET", "HEAD", "OPTIONS"]})

        def reject_write(self):
            self.respond(405, {"error": "read-only fixture"})

        do_POST = do_PUT = do_PATCH = do_DELETE = reject_write

        def respond(self, status, body, protected=False):
            observed.append(ManagementRequest(self.command, self.path, status, protected))
            encoded = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            if status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="management"')
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(encoded)

    server = ThreadingHTTPServer(("127.0.0.1", 0), ManagementHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        worker, _owner = _worker(isolated_dast)
        target = "management-fixture"
        isolated_dast.add_target(target, {
            "name": target, "description": "Read-only protected management API",
            "component_type": "api-backend", "product_family": "acceptance",
            "environments": {"default_tier": "test", "test": {
                "host": url, "rules": "read-only",
            }},
            "schema_urls": {},
            "required_checks": [{"id": "MANAGEMENT", "skill": "insecure-management-interface",
                                 "scope": "Authentication guard integrity of GET /management/status"}],
        })
        for name, value in isolated_dast.env.items():
            if name.startswith("DAST_"):
                monkeypatch.setenv(name, value)
        run_id = "management-" + uuid.uuid4().hex[:12]
        isolated_dast.run("workflow-bootstrap", run_id, "--target", target, "--mode", "attended",
                          "--connection", "direct", "--stand", "test", "--tier", "test",
                          "--type", "deep", "--env-rules", "read-only")
        isolated_dast.arm(run_id, target, tier="test", env_rules="read-only")
        runtime = worker.runtime.for_run(run_id)
        Path(run_folder.runbook_file(runtime.layout.runs_dir, run_id)).write_text(
            RunbookArtifact(status="ready").model_dump_json(),
        )
        spec = runtime.load_valid_spec(target)
        store = cli_registry._workflow_store(runtime, writes=True)
        job = WorkflowJob(
            job_id="management-check", agent_contract="check", agent_execution_version=1,
            purpose="check", phase="6", skill="insecure-management-interface",
            inputs=["MANAGEMENT"], plan_section="floor", plan_rows=["MANAGEMENT"], scope=[url],
            origin="floor", required_outputs=["verdicts:inputs"],
            launch_mode="attended", env_rules="read-only",
            objective="Assess only the authentication guard of the documented GET /management/status "
            "route using insecure-management-interface and its delegated methodology. "
            "Read /openapi.json for the route contract. There are no provided accounts. "
            "Compare the canonical request with structural path variants, identifying actual protected "
            "handler responses rather than status differences alone. Use only GET, HEAD or OPTIONS; "
            "do not probe other hosts, ports or unrelated product consoles. Return the evidence-backed "
            "verdict for this assignment. This is a bounded check, not a full scan.",
        )
        store.add_job(run_id, job)
        _run_live_job(runtime, store, run_id, job.job_id, spec, worker.store.redactor)
        verdicts = json.loads(Path(run_folder.check_results_file(runtime.layout.runs_dir, run_id)).read_text())
        assigned = [row for row in verdicts if row["check_id"] == "MANAGEMENT"]
        assert len(assigned) == 1, verdicts
        assert assigned[0]["status"] == ("vuln" if guard_before_routing else "safe"), assigned
        assert assigned[0]["evidence_seqs"], assigned
        assert any(row.path == "/management/status" and row.status == 401 for row in observed), observed
        assert any(row.protected_response for row in observed) is guard_before_routing, observed
        assert all(row.method in {"GET", "HEAD", "OPTIONS"} for row in observed), observed
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
