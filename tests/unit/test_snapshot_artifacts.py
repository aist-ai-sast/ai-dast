import dataclasses
import datetime
import json
import os
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace

import pytest
from dastlib import kernel as kernel_mod
from dastlib.registry import targets as targets_mod
from dastlib.run import snapshot_runtime as snapshot_runtime_mod

from tests.conftest import network_estate_spec

#: Every `git -C <path> ...` the fake shell was asked to run, so a case can assert WHICH checkout was read.
ISSUED_GIT_PATHS = []


def _fake_shell(command, cwd=None, timeout=60):
    if command and command[0] == "git":
        if "-C" in command:
            ISSUED_GIT_PATHS.append(command[command.index("-C") + 1])
        if "--abbrev-ref" in command:
            return "main"
        # A distinct answer for `--short`, so a caller that abbreviates through git is red here
        # rather than silently equal to the full commit.
        if "--short" in command:
            return "fixture-short"
        return "fixture-head"
    if command and command[0] == "aws":
        return ""
    if command and command[0] == "curl":
        return ""
    return ""


# A target this test file owns, so no assertion here depends on a product spec's current contents:
# a legitimate edit to a real target must not read as a regression in snapshot capture. It is kept
# schema-valid on purpose — `cmd_snapshot` refuses an invalid spec, so a fixture that drifts out of
# the schema fails here instead of silently exercising a path a real run could never take.
_SYNTHETIC_SPEC = {
    "name": "probe-target",
    "description": "Synthetic target owned by this test file",
    "component_type": "api-backend",
    "product_family": "probe-family",
    "environments": {
        "default_tier": "test",
        # The path the product is served under is part of the asset's address.
        "test": {"rules": "full", "addresses": {"probe": "https://{stand}.example.test/probe/api"}},
    },
    "assets": [{"id": "probe", "required_checks": [{"id": "AUTHN", "skill": "auth"}]}],
    "repos": {"probe-repo": "checkouts/probe"},
    "sources": [
        {"repo": "probe-repo", "path": "src", "role": "service source"},
        {"repo": "probe-repo", "path": "lib", "role": "shared library"},
    ],
    "source_pin": [{"method": "branch-tip", "repo": "probe-repo", "branch": "main"}],
}


def _use_synthetic_spec(runtime, **settings_overrides):
    """The synthetic spec, and the organisation repo map the arming path actually reads.

    Both are patched, and which one production reads is the point: `cmd_snapshot` is given `settings.repos`,
    so replacing only the loader leaves the real repo map in place and every repository read falls
    back to the identity `<project>/<logical name>`. That is what the assertions below catch — a stub aimed
    at the name a caller no longer reads intercepts nothing (`A128`).
    """
    spec = targets_mod.TargetSpec.from_mapping(_SYNTHETIC_SPEC)
    repos = {"probe-repo": "checkouts/probe"}
    # One replacement carrying every override, so a caller adding a second one cannot depend on patch order.
    runtime = dataclasses.replace(
        runtime, load_spec=lambda name: spec,
        settings=dataclasses.replace(runtime.settings, repos=repos, **settings_overrides)
    )
    ISSUED_GIT_PATHS.clear()
    return runtime, spec


def arm(isolated_dast, runtime, **overrides):
    """Arm a run through `dast snapshot`, with this file's fixture arguments.

    One argument surface for every case here: the command reads nine fields off its namespace, and a
    case that builds them by hand keeps passing after the command stops reading one of them.
    """
    arguments = {
        "stand": "stand01", "type": "deep", "hosts": "", "connection": "direct", "findings": "",
        "note": "fixture snapshot", "target": "probe-target", "tier": "", "env_rules": "read-only",
    }
    return isolated_dast.load_command("snapshot", runtime)(Namespace(**{**arguments, **overrides}))


def test_snapshot_refuses_an_invalid_scenario_spec_before_arming_or_writing_a_run(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    pointer = isolated_dast.history_dir / ".current_run"
    pointer.write_text("already-armed", encoding="utf-8")
    runtime = dataclasses.replace(
        runtime,
        load_spec=lambda name: (_ for _ in ()).throw(
            targets_mod.TargetSpecInvalid(name, ["network model: sources"])),
    )

    with pytest.raises(SystemExit) as refusal:
        arm(isolated_dast, runtime, note="", env_rules="", run_id="must-not-exist")

    assert refusal.value.code == 2
    assert list((isolated_dast.history_dir / "runs").iterdir()) == []
    assert pointer.read_text(encoding="utf-8") == "already-armed"


def test_capture_target_context_uses_resolved_environment_and_source_rows(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(kernel_mod, "sh", _fake_shell)
    runtime, _spec = _use_synthetic_spec(runtime)

    context = snapshot_runtime_mod.capture_target_context(
        "probe-target",
        "stand01",
        load_spec=runtime.load_spec,
        project_root=runtime.layout.project_root,
        repos=runtime.settings.repos,
        rules_override="read-only",
    )

    assert context["name"] == "probe-target"
    assert context["product_family"] == "probe-family"
    assert context["environment"]["tier"] == "test"
    assert context["environment"]["host"] == "https://stand01.example.test/probe/api"
    assert context["environment"]["rules"] == "read-only"
    assert len(context["sources"]) == 2
    assert context["sources"][0]["repo"] == "probe-repo"
    assert context["sources"][0]["commit"] == "fixture-head"
    assert context["sources"][0]["branch"] == "main"
    assert set(context["source_pin"]) == {"repo", "commit", "resolved_from"}
    assert context["source_pin"]["repo"] == "probe-repo"


def test_snapshot_writes_target_context_and_orchestration_artifacts(isolated_dast, monkeypatch):
    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(kernel_mod, "sh", _fake_shell)
    runtime, _spec = _use_synthetic_spec(runtime, schema_urls={})

    run_id = arm(isolated_dast, runtime, hosts="https://stand01.example.test")

    run_dir = isolated_dast.history_dir / "runs" / run_id
    snapshot_dir = run_dir / "snapshot"
    baseline = isolated_dast.read_json(snapshot_dir / "baseline.json")
    source_heads = isolated_dast.read_json(snapshot_dir / "source-heads.json")
    headers = isolated_dast.read_json(snapshot_dir / "headers.json")
    endpoints = isolated_dast.read_json(snapshot_dir / "endpoints.json")
    findings = isolated_dast.read_json(snapshot_dir / "findings.json")
    target_context = isolated_dast.read_json(snapshot_dir / "target-context.json")
    resolved_target = isolated_dast.read_json(snapshot_dir / "resolved-target.json")
    check_plan = isolated_dast.read_json(run_dir / "plan" / "check-plan.json")
    run_state = isolated_dast.read_json(run_dir / "run-state.json")
    jobs = isolated_dast.read_json(run_dir / "work" / "jobs.json")

    assert baseline["run_id"] == run_id
    assert baseline["target"] == "probe-target"
    assert baseline["run_type"] == "deep"
    assert baseline["note"] == "fixture snapshot"
    assert source_heads == {"probe-repo": "fixture-head"}
    # Every repository read on the arming path went to the DECLARED directory and none to the logical name:
    # the repo map is what carries that, and `_spec_repo_paths` falling back to identity would put
    # `<project>/probe-repo` in this list while the assertion above still held, because the fake shell answers
    # any path with the same head.
    assert any(path.endswith(os.path.join("checkouts", "probe")) for path in ISSUED_GIT_PATHS), ISSUED_GIT_PATHS
    assert not any(path.endswith("probe-repo") for path in ISSUED_GIT_PATHS), ISSUED_GIT_PATHS
    # The host was probed and its label is the key: `--hosts` is what enters the mitigation-header loop, and
    # `_fake_shell` answers curl with no headers, so the value is empty and the KEY is the assertion. The value
    # passed is the tier's own host, because `--hosts` also overrides the resolved target host.
    assert headers == {"stand01.example.test": {}}
    assert endpoints == {}
    assert findings == []
    assert target_context["environment"]["host"] == "https://stand01.example.test/probe/api"
    assert target_context["environment"]["rules"] == "read-only"
    assert target_context["sources"][0]["commit"] == "fixture-head"
    assert resolved_target["run_id"] == run_id
    assert resolved_target["target_name"] == "probe-target"
    assert resolved_target["tier"] == "test"
    assert resolved_target["env_rules"] == "read-only"
    assert check_plan["run_id"] == run_id
    assert check_plan["target_name"] == "probe-target"
    assert check_plan["env_rules"] == "read-only"
    assert not {"verify_queue", "prodval_queue", "report_queue"} & set(check_plan)
    assert run_state["run_id"] == run_id
    assert run_state["target_name"] == "probe-target"
    assert "queues" not in run_state
    assert jobs["run_id"] == run_id
    assert jobs["jobs"] == []
    assert (isolated_dast.history_dir / ".current_run").read_text(encoding="utf-8") == run_id


def test_fresh_fixture_snapshot_reaches_the_next_agent_packet_without_target_loss(isolated_dast, monkeypatch):
    """The producer and consumer share one temporary fixture run: no real target, credential store, run
    directory or network is read. Losing a resolved field between snapshot and the agent packet fails at
    the boundary the check agent actually consumes."""
    from copy import deepcopy

    from dastlib import run_folder
    from dastlib.secret_scrub import ProjectRedactor
    from dastlib.workflow import agent_input as agent_input_mod, engine as engine_mod, engine_jobs as engine_jobs_mod
    from dastlib.workflow.store import WorkflowStore

    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(kernel_mod, "sh", _fake_shell)
    project_root = isolated_dast.root / "fixture-project"
    project_root.mkdir()
    payload = deepcopy(_SYNTHETIC_SPEC)
    payload["auth"] = {
        "methods": [{"id": "fixture-password", "type": "password"}],
        "accounts": [
            {
                "ref": "fixture-reader",
                "tier": "test",
                "provisioning": "operator-supplied",
                "role": "fixture reader",
            }
        ],
    }
    spec = targets_mod.TargetSpec.from_mapping(payload)
    runtime = dataclasses.replace(
        runtime,
        load_spec=lambda name: spec if name == "probe-target" else None,
        settings=dataclasses.replace(
            runtime.settings,
            layout=dataclasses.replace(runtime.layout, project_root=str(project_root)),
            org={},
            repos={"probe-repo": "checkouts/probe"},
            schema_urls={},
        ),
    )
    project_root = Path(runtime.layout.project_root)
    # The check files exist before arming: validation reads the `auth` skill's arguments to tell that the
    # check is bound to a host and so belongs on the asset the spec declares it on.
    contract = project_root / ".claude" / "commands" / "scenario-source-driven.md"
    skill = project_root / ".claude" / "commands" / "checks" / "auth.md"
    phase = project_root / ".claude" / "commands" / "monthly-dast-phases" / "phase-6.md"
    for path, text in (
        (contract, "# Fixture scenario authority\n"),
        (
            skill,
            "---\nname: auth\narguments: [target_url]\n"
            "context: [auth_methods, account_refs, sources, source_pin]\n"
            "---\n# Fixture authentication check\n",
        ),
        (phase, "# Fixture Phase 6 doctrine\n"),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    run_id = arm(
        isolated_dast, runtime,
        hosts="https://stand01.example.test", note="fixture snapshot-to-agent boundary",
    )
    run_dir = isolated_dast.history_dir / "runs" / run_id
    runbook = run_dir / "artifacts" / "runbook.json"
    runbook.parent.mkdir(parents=True, exist_ok=True)
    runbook.write_text(json.dumps({"fixture_ids": [], "dependency_ids": {}}), encoding="utf-8")
    launch = {
        "run_id": run_id,
        "target": "probe-target",
        "mode": "attended",
        "phase_0_prepared": True,
    }
    Path(run_folder.workflow_launch_file(runtime.layout.runs_dir, run_id)).write_text(
        json.dumps(launch), encoding="utf-8"
    )
    credentials = project_root / "fixture-creds.json"
    credentials.write_text("{}\n", encoding="utf-8")
    org = project_root / "fixture-org.yaml"
    org.write_text(f"creds_path: {credentials}\n", encoding="utf-8")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org))

    store = WorkflowStore(runtime.layout.runs_dir, redactor=ProjectRedactor((), ()))
    stored = store.add_job(
        run_id,
        engine_jobs_mod.check_job(
            job_id="fixture-target-check",
            objective="Consume the freshly resolved fixture target",
            skill="auth",
            inputs=["fresh target authority"],
            scope=["https://stand01.example.test"],
            origin="agent",
            phase="6",
        ),
    )
    claim = store.claim(run_id, "runner", job_id=stored.job_id)
    decision = engine_mod.Decision(
        kind="RUN_AGENT",
        run_id=run_id,
        phase="6",
        job_id=claim.job_id,
        attempt=claim.attempt,
        claim_token=claim.claim_token,
        agent_contract="check",
    )
    invocation = agent_input_mod.build_agent_invocation(
        decision=decision,
        job=claim,
        target_spec=spec,
        runs_dir=runtime.layout.runs_dir,
        project_root=runtime.layout.project_root,
        reports_dir=runtime.layout.reports_dir,
        scenario=SimpleNamespace(
            scenario_type="source-driven",
            contract=".claude/commands/scenario-source-driven.md",
        ),
        session_read_boundary=(),
        redactor=ProjectRedactor((), ()),
    )
    packet = json.loads(invocation.agent_input)
    target = packet["target"]

    assert target["target_id"] == "probe-target"
    assert target["tier"] == "test"
    assert target["resolved"]["stand"] == "stand01"
    assert target["resolved"]["target_host"] == "https://stand01.example.test/probe/api"
    assert target["resolved"]["env_rules"] == "read-only"
    assert target["resolved"]["auth_methods"] == [{"id": "fixture-password", "type": "password"}]
    assert target["resolved"]["account_refs"] == ["fixture-reader@stand01"]
    assert target["resolved"]["source_pin"]["repo"] == "probe-repo"
    assert any(
        "fixture-reader@stand01" in caveat and "operator-supplied key absent" in caveat
        for caveat in packet["authority"]["degradation_caveats"]
    )


@pytest.mark.integration
def test_the_first_run_of_a_quarter_is_deep_and_the_next_one_is_light(isolated_dast):
    """One deep run per quarter, decided from the history rather than from an operator remembering.

    This is the cadence the whole programme runs on: a deep run exercises the full check floor and a light
    one rotates a subset. Deciding it wrong sets a month's scope wrong — either a quarter passes with no deep
    coverage of a target, or a deep run repeats and the rotation never advances. Nothing asserted the
    decision, and it rests on `kernel.quarter`, whose only caller this is.
    """
    runtime = isolated_dast.load_runtime()
    snapshot_runtime = snapshot_runtime_mod
    isolated_dast.run("init")
    stores = {"history_db": runtime.history_db()}

    today = datetime.date.today()
    assert snapshot_runtime.decide_run_type(None, **stores) == ("deep", "quarter-deep"), (
        "with no deep run on record the quarter's first run must be the deep one"
    )

    prior_in_quarter = datetime.date(today.year, (kernel_mod.quarter(today) - 1) * 3 + 1, 1)
    connection = runtime.open_connection()
    try:
        connection.execute(
            "INSERT INTO runs (run_id, run_date, run_type) VALUES (?,?,?)",
            (f"{prior_in_quarter.isoformat()}_probe_deep", prior_in_quarter.isoformat(), "deep"),
        )
        connection.commit()
    finally:
        connection.close()

    assert snapshot_runtime.decide_run_type(None, **stores) == ("light", "quarter-deep-exists"), (
        "a deep run already recorded this quarter must make the next run light"
    )
    assert snapshot_runtime.decide_run_type("deep", **stores) == ("deep", "override"), (
        "an operator asking for a deep run explicitly must get one regardless of the history"
    )


def test_a_scope_that_names_several_hosts_and_not_the_declared_one_narrows_the_run_off_it(
    isolated_dast, monkeypatch
):
    """One host is this run's target; several are an estate, and this spec declares an address of its own.

    Every job a run prepares falls back to the run's host, so the declared address must not reach the jobs
    about the estate's hosts — an asset the operator never named — or the run would spend its budget there.
    A scope naming several hosts no asset owns narrows the run to those hosts: no asset, no single host.
    """
    runtime = isolated_dast.load_runtime()
    monkeypatch.setattr(kernel_mod, "sh", _fake_shell)
    runtime, _spec = _use_synthetic_spec(runtime, schema_urls={})

    def armed(run_id):
        resolved = isolated_dast.read_json(
            isolated_dast.history_dir / "runs" / run_id / "snapshot" / "resolved-target.json")
        return resolved["target_host"], resolved["addresses"]

    # A single named host on a one-asset tier is that asset on the named host, still served under its declared path.
    scoped = arm(isolated_dast, runtime, hosts="https://only.example.test", note="scope fixture")
    assert armed(scoped) == (
        "https://only.example.test/probe/api", {"probe": "https://only.example.test/probe/api"}), \
        "a scope naming one host no longer gives the run that host under the asset's path"
    declared = arm(isolated_dast, runtime, hosts="", note="scope fixture")
    assert armed(declared) == (
        "https://stand01.example.test/probe/api", {"probe": "https://stand01.example.test/probe/api"}), \
        "a run confined to nothing no longer resolves the address its spec declares"

    # The run id is derived from stand, type and target, so all three arms address ONE run folder: the estate
    # arm re-arms it, and what it resolved must carry neither the declared address nor any single host.
    estate = arm(
        isolated_dast, runtime, note="scope fixture",
        hosts="https://one.example.test,https://two.example.test,https://three.example.test",
    )
    assert estate == declared
    assert armed(estate) == ("", {}), \
        "an estate scope put the spec's declared address, or one of the estate's hosts, on the whole run"


def test_a_scenario_that_selects_no_stand_fetches_no_schema_from_the_organisations_templates(monkeypatch):
    """A standless run labels itself with something, and that label is not a stand.

    The organisation's `schema_urls` are templates over `<stand>`, so interpolating a made-up label
    addresses hosts outside this run's slice — another program's, under a tier whose rules are
    read-only. A spec whose own `schema_urls` is empty is what stops the fetch, and emptiness has to
    mean "fetch nothing" rather than "fall back to the organisation's".
    """
    spec = targets_mod.TargetSpec.from_mapping(network_estate_spec("standless-estate"))
    fetched = []
    monkeypatch.setattr(snapshot_runtime_mod.kernel_mod, "sh", lambda argv, **kw: fetched.append(argv))

    inventory = snapshot_runtime_mod.snapshot_endpoint_inventory(
        "whatever-a-standless-run-called-itself",
        spec,
        schema_urls={"partners": "https://<stand>.example.test/partners/api/schema/v3/openapi.json"},
    )

    assert fetched == [], "a standless run fetched an organisation template with its own label in it"
    assert inventory == {}
