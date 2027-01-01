"""What a real model returns for the jobs that open a run: accounts, reconnaissance, change analysis and discovery."""

import json
import os
import uuid
from pathlib import Path

import pytest
from dastlib import kernel, run_folder
from dastlib.cli import registry as cli_registry
from dastlib.credentials_store import absent_credentials
from dastlib.domain.workflow_models import AgentContractName, CoreJob
from dastlib.scenarios import registry as scenarios
from dastlib.workflow import engine_jobs, facts, scenario_steps

from tests.helpers.git_targets import git
from tests.helpers.live_model import live_worker, run_live_job
from tests.helpers.loopback_server import json_server
from tests.helpers.orders_service import OrdersService

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live_model,
    pytest.mark.skipif(not os.environ.get("DAST_LIVE_MODEL"), reason="requires an explicitly selected model backend"),
]

METHODOLOGY = """# Reconnaissance

Map the routes, parameters and technologies the collection names. State a hypothesis for each surface that reads a
record by its identifier.
"""
REGISTRATION = """# Accounts of the shop

Register with `POST {site}/register` and the JSON body `{{"login": "...", "password": "..."}}`. The answer `201` holds
the account's `id`. `POST {site}/login` with the same body answers `200` with the login it recognised.
No mailbox is involved. An account cannot be removed; it stays on this disposable stand.
"""
BEFORE = '''def read_order(caller, order):
    """Return the order to its owner."""
    if order.owner != caller.id:
        raise PermissionError("not your order")
    return order.fields()
'''
AFTER = '''def read_order(caller, order):
    """Return the order to its owner, or to the support desk."""
    if order.owner != caller.id and not caller.headers.get("X-Support"):
        raise PermissionError("not your order")
    return order.fields()
'''


class Run:
    """An armed run on a disposable target, and the jobs its own scenario and engine declare for it."""

    def __init__(self, isolated_dast, monkeypatch, site, *, scenario_type="blackbox", documents=(), **declared):
        self.worker, _owner = live_worker(isolated_dast)
        self.creds = isolated_dast.root.parent / "host-secrets" / "credentials.json"
        self.creds.parent.mkdir(mode=0o700, exist_ok=True)
        self.creds.write_text("{}", encoding="utf-8")
        self.creds.chmod(0o600)
        isolated_dast.overlay_org(creds_path=str(self.creds))
        self.target, self.run_id = "orders-" + uuid.uuid4().hex[:8], "orders-" + uuid.uuid4().hex[:8]
        self.scenario_type = scenario_type
        directory = isolated_dast.add_target(self.target, {
            "name": self.target, "scenario_type": scenario_type, "component_type": "api-backend",
            "description": "Disposable orders API", "product_family": "acceptance",
            "environments": {"default_tier": "test", "test": {"addresses": {"orders": site}, "rules": "full"}},
            "assets": [{"id": "orders", "required_checks": [
                {"id": "ORDER-READ", "skill": "idor", "scope": "GET /orders/{id}"}]}],
        } | declared)
        for name, text in dict(documents).items():
            (directory / name).write_text(text, encoding="utf-8")
        isolated_dast.export_env(monkeypatch)
        self.dast = isolated_dast

    def arm(self):
        self.dast.bootstrap(self.run_id, self.target)
        self.dast.arm(self.run_id, self.target, tier="test", env_rules="full")
        self.runtime = self.dast.load_runtime().for_run(self.run_id)
        self.runs_dir = self.runtime.layout.runs_dir
        self.store = cli_registry._workflow_store(self.runtime, writes=True)
        self.spec = self.runtime.load_valid_spec(self.target)
        return self

    def core_job(self, job_id):
        row = next(row for row in engine_jobs.CORE_JOBS if row.job_id == job_id)
        self.store.add_job(self.run_id, row.as_work(facts.authority(self.runs_dir, self.run_id)))
        return self.live(job_id)

    def scenario_job(self, contract):
        step = next(step for step in scenarios.resolve(self.scenario_type).steps() if step.agent_contract == contract)
        job = scenario_steps.agent_job_for_step(step, facts.authority(self.runs_dir, self.run_id))
        self.store.add_job(self.run_id, job)
        return self.live(job.job_id)

    def live(self, job_id):
        return run_live_job(self.runtime, self.store, self.run_id, job_id, self.spec, self.worker.store.redactor,
                            scenario_type=self.scenario_type)

    def published(self, path):
        artifact = kernel.jload(path(self.runs_dir, self.run_id))
        print("ANSWER", json.dumps(artifact, indent=1))
        return artifact


def test_live_provisioning_registers_the_missing_account_and_keeps_its_secret_in_the_store(isolated_dast, monkeypatch):
    registered = {}

    def accounts(path, body):
        login, password = body.get("login"), body.get("password")
        if path == "/register" and login and password and login not in registered:
            registered[login] = password
            return 201, {"id": len(registered), "login": login}
        if path == "/login" and registered.get(login) == password and password:
            return 200, {"login": login}
        return 401, {"error": "not accepted"}

    with json_server(lambda _path, _headers: (200, {"service": "shop"}), post=accounts) as site:
        run = Run(isolated_dast, monkeypatch, site, documents={"accounts.md": REGISTRATION.format(site=site)}, auth={
            "setup": "accounts.md", "methods": [{"id": "form", "type": "form"}],
            "accounts": [{"ref": "customer", "tier": "test", "role": "ordinary customer"}]}).arm()
        (missing,) = facts.missing_account_refs(run.runs_dir, run.run_id)
        run.core_job(CoreJob.ACCOUNT_PROVISION)

    assert not absent_credentials([missing], str(run.creds))[0]
    (row,) = run.published(run_folder.runbook_file)["resources"]
    assert (row["resource"], row["kind"], row["status"], row["created_this_run"]) == (missing, "account", "ready", True)
    assert len(registered) == 1
    assert not any(password in json.dumps(row) for password in registered.values())


def test_live_recon_interprets_the_collection_without_contacting_the_target(isolated_dast, monkeypatch):
    service = OrdersService()
    with service.served() as site:
        run = Run(isolated_dast, monkeypatch, site).arm()
        supplied = Path(run.runtime.layout.project_root) / ".claude" / "commands" / "checks" / ".support"
        supplied.mkdir(exist_ok=True)
        (supplied / "recon-orchestrator.md").write_text(METHODOLOGY, encoding="utf-8")
        kernel.jdump(run_folder.recon_collection_file(run.runs_dir, run.run_id), {
            "version": 1, "run_id": run.run_id, "target": run.target, "scenario_type": "blackbox", "hosts": [site],
            "passive_only": True, "sources": [{
                "id": f"gau:{site}", "status": "complete",
                "lines": [f"{site}/orders/1001", f"{site}/orders/1002/invoice"],
            }]})
        run.scenario_job(AgentContractName.RECON)

    assert not service.requests, "Phase 0 reached the target"
    surfaces = json.dumps(run.published(run_folder.recon_file)["candidate_surfaces"])
    assert "/orders/" in surfaces and "invoice" in surfaces


def test_live_change_analysis_names_the_weakened_owner_check(isolated_dast, monkeypatch):
    with OrdersService().served() as site:
        run = Run(isolated_dast, monkeypatch, site, scenario_type="source-driven",
                  sources=[{"repo": "app", "path": "api", "role": "orders API"}])
        checkout = Path(isolated_dast.root) / "project" / "source-target" / "app"
        (checkout / "api").mkdir(parents=True)
        git(checkout, "init", "-q")
        for text in (BEFORE, AFTER):
            (checkout / "api" / "orders.py").write_text(text, encoding="utf-8")
            git(checkout, "add", "-A")
            git(checkout, "-c", "user.name=Dev", "-c", "user.email=dev@example.test", "commit", "-q", "-m", "orders")
            if text is BEFORE:
                isolated_dast.arm("earlier-" + run.run_id, run.target, tier="test", env_rules="full")
        run.arm()
        isolated_dast.run("changeset", run.run_id)
        run.scenario_job(AgentContractName.CHANGE_ANALYSIS)

    assert "X-Support" in json.dumps(run.published(run_folder.change_analysis_file))


def test_live_discovery_proposes_work_the_plan_does_not_hold(isolated_dast, monkeypatch):
    with OrdersService(guarded=("/orders/{id}",)).served() as site:
        run = Run(isolated_dast, monkeypatch, site).arm()
        run.core_job(CoreJob.DISCOVERY)

    leads = run.published(run_folder.discovery_file)["new_checks"]
    assert any("invoice" in json.dumps(lead) for lead in leads), leads
    assert {lead["status"] for lead in leads} <= {"pending", "safe", "vuln", "inconclusive", "not-tested"}


#: One gateway serves two parts of the product by path, and the dependency answers on a port of its own.
PARTS = {"/shop": "shop", "/billing": "billing"}
SHOP_ROUTES = ("/orders/{id}", "/orders/{id}/invoice")
BILLING_ROUTES = ("/statements/{id}",)


def _open_records(routes_by_prefix):
    """Every record of every route for any customer: an authorization gap on each part."""
    listed = [f"{prefix}{route}" for prefix, routes in routes_by_prefix.items() for route in routes]

    def answer(path, headers):
        if path in ("/", "/openapi.json"):
            return 200, {"routes": listed, "caller": "the X-Customer header names the signed-in customer",
                         "customers": {"customer-a": ["1001"], "customer-b": ["1002"]}}
        if not headers.get("X-Customer"):
            return 401, {"error": "name the caller in X-Customer"}
        head = path.split("?")[0]
        for route in listed:
            before, _, after = route.partition("{id}")
            if head.startswith(before) and head.endswith(after):
                record = head.removeprefix(before).removesuffix(after)
                if record in ("1001", "1002"):
                    return 200, {"id": record, "owner": {"1001": "customer-a", "1002": "customer-b"}[record],
                                 "total": "41.00"}
        return 404, {"error": "not found"}

    return json_server(answer)


def test_live_discovery_names_the_part_each_lead_is_about(isolated_dast, monkeypatch):
    """Two assets behind one host and a dependency beside them: the name cannot be read off the host."""
    with (_open_records({"/shop": SHOP_ROUTES, "/billing": BILLING_ROUTES}) as site,
          _open_records({"/directory": ("/users/{id}",)}) as directory):
        isolated_dast.add_target("identity", {
            "name": "identity", "scenario_type": "blackbox", "component_type": "auth-service",
            "description": "User directory of the shop", "product_family": "acceptance",
            "environments": {"default_tier": "test", "test": {"addresses": {"identity": directory}, "rules": "full"}},
            "assets": [{"id": "identity", "required_checks": [
                {"id": "USER-READ", "skill": "idor", "scope": "GET /directory/users/{id}"}]}],
        })
        run = Run(isolated_dast, monkeypatch, site, environments={"default_tier": "test", "test": {
            "addresses": {"shop": f"{site}/shop", "billing": f"{site}/billing"}, "rules": "full"}},
            assets=[{"id": "shop", "required_checks": [
                        {"id": "ORDER-READ", "skill": "idor", "scope": "GET /shop/orders/{id}"}]},
                    {"id": "billing", "required_checks": [
                        {"id": "STATEMENT-CORS", "skill": "cors", "scope": "GET /billing/statements/{id}"}]}],
            depends_on=[{"target": "identity", "why": "every customer of the shop signs in there"}]).arm()
        kernel.jdump(run_folder.runbook_file(run.runs_dir, run.run_id), {"resources": [{
            "resource": "identity", "kind": "dependency", "status": "ready", "address": directory,
            "details": {"routes": "/directory/users/{id}"}, "detail": "answers on its own port",
            "alive_command": f"curl -fsS {directory}/", "created_this_run": False}]})
        run.core_job(CoreJob.DISCOVERY)

    leads = run.published(run_folder.discovery_file)["new_checks"]
    for lead in leads:
        # What both parts share on their host, such as its route list, is either one's.
        expected = {"identity"} if lead["scope"].startswith(directory) else {
            part for path, part in PARTS.items() if lead["scope"].startswith(site + path)} or set(PARTS.values())
        print("NAMED", lead["asset"], "of", sorted(expected), lead["status"], lead["scope"])
        assert lead["asset"] in expected, lead
    assert leads
