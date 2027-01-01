"""What a job re-testing a finding on production is told and granted, and what missing access costs."""

import json
import pathlib
from argparse import Namespace
from types import SimpleNamespace

import pytest
from dastlib import run_folder
from dastlib.cli import job_query
from dastlib.gateway import integrators
from dastlib.registry.targets import TargetSpec
from dastlib.run import run_prep
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import agent_input, engine as engine_mod
from dastlib.workflow.store import WorkflowStore

RUN_ID = "2026-12-23_qa_deep_production"
TESTED = "https://qa.example.test"
PRODUCTION = "https://prod.example.test"
SPEC = {
    "name": "form-login-product",
    "sources": [{"repo": "r", "path": "."}],
    "environments": {
        "default_tier": "test",
        "test": {"stands": ["qa"], "addresses": {"app": "https://{stand}.example.test"}, "rules": "full"},
        "prod": {"addresses": {"app": PRODUCTION}, "rules": "controlled-write"},
    },
    "assets": [{"id": "app", "required_checks": [{"id": "AUTHZ", "skill": "idor"}]}],
    "auth": {
        "methods": [{"id": "login", "type": "form-login", "token_url": "https://{host}/login", "asset": "app"}],
        "accounts": [
            {"ref": "tester", "tier": "test", "privilege": "low", "primary": True},
            {"ref": "customer", "tier": "prod", "privilege": "low", "primary": True},
            {"ref": "manager", "tier": "prod", "privilege": "high", "primary": True},
        ],
    },
}


def _write(path, payload):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")


@pytest.fixture
def run(tmp_path, monkeypatch):
    """A run of the test stand holding one confirmed finding, and one of two production credentials."""
    return _run(tmp_path, monkeypatch, SPEC)


def _run(tmp_path, monkeypatch, payload, *, asset="", dependency_production=None):
    """A run of the target `payload` describes, with one finding in `asset`."""
    from dastlib.registry import targets

    runs_dir = str(tmp_path / "runs")
    spec = TargetSpec.from_mapping(payload)
    resolved = targets.resolved_target_from_spec(
        spec, run_id=RUN_ID, stand="qa", generated_at="2026-12-23T00:00:00", scenario_type="source-driven",
        run_type="deep", tier="test",
    )
    _write(run_folder.resolved_target_file(runs_dir, RUN_ID), resolved.model_dump(mode="json", by_alias=True))
    _write(run_folder.armed_target_spec_file(runs_dir, RUN_ID), payload)
    _write(run_folder.workflow_launch_file(runs_dir, RUN_ID), {
        "run_id": RUN_ID, "target": spec.name, "mode": "attended", "phase_0_prepared": True,
        "prepared": {"stand": "qa", "tier": "test", "target_host": TESTED, "env_rules": "full",
                     "dependency_production": dependency_production or {}},
    })
    _write(run_folder.check_results_file(runs_dir, RUN_ID), [
        {"target": TESTED, "item": "AUTHZ", "check_id": "AUTHZ", "status": "vuln", "asset": asset},
    ])
    _write(run_folder.check_plan_file(runs_dir, RUN_ID), {"floor": [
        {"id": "AUTHZ", "item": "AUTHZ", "target": TESTED, "skill": "idor", "origin": "spec"},
    ]})
    _write(run_folder.runbook_file(runs_dir, RUN_ID), {"resources": [
        {"resource": "tenant", "kind": "object", "status": "ready", "resource_id": "qa-tenant-7"},
    ]})
    _write(tmp_path / ".claude" / "commands" / "scenario-source-driven.md", "# Scenario\n")
    creds = tmp_path / "creds.json"
    _write(creds, {"tester@qa": {"password": "toy"}, "customer@prod": {"password": "toy"}})
    _write(tmp_path / "org.yaml", f"creds_path: {creds}\n")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(tmp_path / "org.yaml"))
    store = WorkflowStore(runs_dir, redactor=ProjectRedactor((), ()))
    (planned,) = store.planned_queue_jobs(RUN_ID, "prodval", report_tracker_required=False)
    store.add_job(RUN_ID, planned)
    claim = store.claim(RUN_ID, "runner", job_id=planned.job_id)
    return SimpleNamespace(root=tmp_path, runs_dir=runs_dir, spec=spec, store=store, claim=claim, creds=str(creds))


def _invocation(run):
    return agent_input.build_agent_invocation(
        decision=engine_mod.Decision(
            kind="RUN_AGENT", run_id=RUN_ID, phase="7b", job_id=run.claim.job_id, attempt=run.claim.attempt,
            claim_token=run.claim.claim_token, agent_contract=run.claim.agent_contract,
        ),
        job=run.claim, target_spec=run.spec, runs_dir=run.runs_dir, project_root=str(run.root),
        scenario=SimpleNamespace(
            scenario_type="source-driven", contract=".claude/commands/scenario-source-driven.md",
        ),
        session_read_boundary=(), redactor=ProjectRedactor((), ()),
    )


def _packet(run):
    return json.loads(_invocation(run).agent_input)


def test_the_schema_a_job_is_handed_offers_the_one_verdict_it_owes(run):
    """The host refuses two rows for one owed verdict, and each refusal counts against the job's attempts."""
    schema = _invocation(run).result_schema

    assert schema["$defs"]["ProdvalCheckResult"]["properties"]["check_id"]["enum"] == ["PRODVAL-AUTHZ"]
    assert schema["$defs"]["ProdvalPayload"]["properties"]["results"]["maxItems"] == 1


def test_a_production_job_is_told_production_s_environment_and_never_the_tested_stand_s(run):
    """The stand's rules and accounts would let the job act on production more widely than production allows."""
    packet = _packet(run)
    resolved = packet["target"]["resolved"]

    assert packet["prepared_context"]["validation_asset"] == PRODUCTION
    assert packet["authority"]["env_rules"] == "controlled-write"
    assert packet["target"]["tier"] == "prod"
    assert (resolved["target_host"], resolved["env_rules"]) == (PRODUCTION, "controlled-write")
    assert resolved["account_refs"] == ["customer@prod", "manager@prod"]
    assert "stand" not in resolved
    assert "qa-tenant-7" not in json.dumps(packet), "a fixture of the tested stand does not exist on production"


def test_a_finding_in_a_dependency_is_re_tested_under_what_its_own_target_says_of_production(tmp_path, monkeypatch):
    """Its address, accounts and exclusions, as they were when the run was launched."""
    from dastlib.workflow import facts

    identity = TargetSpec.from_mapping({
        "name": "identity", "exclude": ["payments.example.test"], "sources": [{"repo": "i", "path": "."}],
        "environments": {"default_tier": "test", "test": {"addresses": {"sign-in": TESTED}, "rules": "full"},
                         "prod": {"addresses": {"sign-in": "https://login.example.test"}, "rules": "controlled-write"}},
        "assets": [{"id": "sign-in", "required_checks": [{"id": "LOGIN", "skill": "authn"}]}],
        "auth": {"accounts": [{"ref": "visitor", "tier": "prod", "privilege": "low", "primary": True}]}})
    shop = {**SPEC, "depends_on": [{"target": "identity", "why": "signs customers in"}]}
    specs = {"identity": identity, "form-login-product": TargetSpec.from_mapping(shop)}
    prepared = run_prep.prepare(
        "form-login-product", tier="test", stand="qa", settings=SimpleNamespace(org={"creds_path": ""}),
        history_db=tmp_path / "history.db", load_valid_spec=specs.get)
    run = _run(tmp_path, monkeypatch, shop, asset="identity", dependency_production={
        name: production.model_dump(mode="json", by_alias=True)
        for name, production in prepared.dependency_production.items()})

    packet = _packet(run)

    assert packet["prepared_context"]["validation_asset"] == "https://login.example.test"
    resolved = packet["target"]["resolved"]
    assert (resolved["target_host"], resolved["env_rules"]) == ("https://login.example.test", "controlled-write")
    assert resolved["account_refs"] == ["visitor@prod"]
    (gap,) = packet["target"]["account_gaps"]
    assert gap.startswith("account visitor@prod:"), "only the accounts of the production this job works on"
    boundary = facts.engagement_boundary(run.runs_dir, RUN_ID, job=run.claim)
    assert boundary.excluded == ["payments.example.test"] and "https://login.example.test" in boundary.in_scope
    assert facts.engagement_boundary(run.runs_dir, RUN_ID).excluded == [], "the target's own work is not narrowed"


def test_only_the_account_with_no_credential_is_named_as_unavailable(run):
    packet = _packet(run)
    (gap,) = packet["target"]["account_gaps"]

    assert gap.startswith("account manager@prod:") and "not-tested" in gap
    assert packet["authority"]["degradation_caveats"] == [], "a verdict would be refused for not repeating it"


def test_an_unreadable_store_is_not_told_as_an_absent_credential(run):
    pathlib.Path(run.creds).write_text("{torn", encoding="utf-8")

    (gap,) = _packet(run)["target"]["account_gaps"]
    assert "could not be read" in gap and "customer@prod" in gap and "no credential is available" not in gap


@pytest.mark.parametrize(("what", "expected"), [
    ("target_url", PRODUCTION),
    ("auth_methods", f"login\tform-login\t{PRODUCTION}/login\t\t"),
])
def test_a_methodology_asking_from_a_production_job_is_answered_for_production(run, capsys, what, expected):
    runtime = SimpleNamespace(layout=SimpleNamespace(
        runs_dir=run.runs_dir, history_dir=str(run.root), project_root=str(run.root),
    ))

    assert job_query.run_job(
        Namespace(what=what, run=RUN_ID, job=run.claim.job_id), runtime, workflow_store=lambda _runtime: run.store,
    ) is None
    assert capsys.readouterr().out.rstrip("\n") == expected


@pytest.mark.parametrize("rules", ["read-only", ""], ids=["read-only", "unresolved"])
def test_rules_no_wider_than_production_s_follow_a_run_there(run, rules):
    from dastlib.workflow import facts

    path = pathlib.Path(run_folder.resolved_target_file(run.runs_dir, RUN_ID))
    _write(path, {**json.loads(path.read_text(encoding="utf-8")), "env_rules": rules})

    assert facts.authority(run.runs_dir, RUN_ID, validation_asset=PRODUCTION).env_rules == rules
    assert facts.job_target(run.runs_dir, RUN_ID, PRODUCTION).env_rules == rules


def test_a_production_job_an_earlier_engine_queued_with_the_stand_s_rules_is_handed_out_with_production_s(run):
    path = pathlib.Path(run_folder.workflow_jobs_file(run.runs_dir, RUN_ID))
    ledger = json.loads(path.read_text(encoding="utf-8"))
    ledger["jobs"][0].update(env_rules="full", status="pending", attempt=0, claim_token="", claimed_by="")
    _write(path, ledger)

    run.claim = run.store.claim(RUN_ID, "runner", job_id=run.claim.job_id)

    assert run.claim.env_rules == "controlled-write"
    assert _packet(run)["authority"]["env_rules"] == "controlled-write"


@pytest.mark.parametrize(("tier", "absent"), [("test", ["manager@prod"]), ("prod", [])])
def test_a_launch_names_the_production_accounts_it_has_no_credential_for(run, tier, absent):
    """Said at the start, while a person can still add one; a run of production itself owes no re-test."""
    prepared = run_prep.prepare(
        "form-login-product", tier=tier, stand="qa" if tier == "test" else "",
        settings=SimpleNamespace(org={"creds_path": run.creds}), history_db=run.root / "history.db",
        load_valid_spec=lambda _name: run.spec,
    )

    assert prepared.auth.absent_production_account_refs == absent


def test_a_registration_that_still_names_the_retired_abort_keeps_working_without_it():
    stored = {**integrators.DEFAULT_POLICY, "prod_validation": {"on_unavailable": "abort"}}

    merged = integrators.merge_policy(stored)
    policy, _assumed = integrators.policy_for_run(stored)

    assert integrators.validate_policy(merged) == []
    assert "prod_validation" not in merged and "prod_validation" not in policy
