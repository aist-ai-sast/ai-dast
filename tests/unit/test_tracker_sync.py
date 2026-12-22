import json
from argparse import Namespace

import pytest
from dastlib import tracker as tracker_mod
from dastlib.domain.check_result_models import RecordedCheckResults
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow.store import WorkflowStore


def _arm_tracker_run(isolated_dast, run_id="tracker-run", resolved=None):
    run = isolated_dast.history_dir / "runs" / run_id
    snapshot = run / "snapshot"
    snapshot.mkdir(parents=True)
    (snapshot / "target-spec.armed.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "tracker": {
                    "enabled": True,
                    "assets": {"include_resolved_hosts": True, "aliases": ["Demo API"]},
                    "queries": [
                        {
                            "id": "open-security",
                            "purposes": ["dedup", "regression"],
                            "skill": "web-vuln-hunter",
                            "require_asset_match": True,
                            "jql": (
                                'project = SEC AND summary ~ "literal ORDER BY token" '
                                "AND ${asset_clause} ${key_clause} ORDER BY updated DESC"
                            ),
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )
    (snapshot / "resolved-target.json").write_text(
        json.dumps(
            resolved or {
                "target_name": "demo",
                "target_host": "https://api.demo.example/v1",
            }
        ),
        encoding="utf-8",
    )
    return run


def test_host_tracker_reconciles_a_lost_create_response_without_reposting(isolated_dast, monkeypatch):
    from dastlib import atlassian, finding_sidecar

    from tests.unit.test_atlassian_client import _Response

    run_id = "tracker-lost-response"
    run = _arm_tracker_run(isolated_dast, run_id)
    armed_path = run / "snapshot/target-spec.armed.json"
    armed = json.loads(armed_path.read_text())
    armed["scenario_type"] = "network"
    armed["tracker"]["publication"] = {"project_key": "SEC", "issue_type_id": "10001"}
    armed_path.write_text(json.dumps(armed))
    row = {"check_id": "check-owner", "item": "shared-account", "target": "https://asset.example", "status": "vuln"}
    (run / "check_results.json").write_text(json.dumps([row]))
    source = RecordedCheckResults.from_list([row]).rows[0]
    job = WorkflowJob(job_id="report", queue_item=row["item"], scope=[row["target"]],
                      source_verdict_id=source.identity, required_outputs=["tracker-record:inputs"])
    layout = isolated_dast.load_runtime().layout
    stored = finding_sidecar.StoredFinding(base="one", title="Finding", inconclusive=False, grade="High", score="8.2",
                                          prod_status="", source_item=row["item"], asset=row["target"],
                                          source_verdict_id=source.identity)
    monkeypatch.setattr(finding_sidecar, "for_run", lambda *_args: (stored,))
    org = {"atlassian": {"site_url": "https://tracker.example"}}
    monkeypatch.setattr(tracker_mod.org_config, "load_org_config", lambda *_args: org)
    calls, marker = [], {}

    def transport(request, **_kwargs):
        calls.append((request.method, request.full_url))
        if request.full_url.endswith("/rest/api/3/issue"):
            marker.update(json.loads(request.data)["properties"][0]["value"])
            raise TimeoutError("committed, response lost")
        if request.full_url.endswith("/search/jql"):
            return _Response({"issues": [{"key": "SEC-42"}]})
        return _Response({"value": marker})

    client = atlassian.AtlassianClient(org["atlassian"]["site_url"], atlassian.AtlassianCredential("writer", "secret"),
                                      opener=transport)

    def factory(_org, service):
        assert service == "jira_write"
        return client

    finding = {"title": "Finding", "source_item": row["item"], "asset": row["target"]}
    with pytest.raises(ValueError, match="unconfirmed"):
        tracker_mod.publish_report_issue(layout, run_id, job, finding, client_factory=factory)
    tracker_mod.publish_report_issue(layout, run_id, job, finding, client_factory=factory)

    def unavailable(_org, _service):
        raise AssertionError("a durable binding must not require fresh credentials or network access")

    tracker_mod.publish_report_issue(layout, run_id, job, finding, client_factory=unavailable)
    assert sum(url.endswith("/rest/api/3/issue") for _method, url in calls) == 1
    assert len(calls) == 3
    records = json.loads((run / "artifacts/tracker-created.json").read_text())["records"]
    assert len(records) == 1 and records[0]["source_verdict_id"] == source.identity
    assert records[0]["key"] == "SEC-42"


def test_confirmed_estate_finding_records_the_exact_created_tracker_identity(isolated_dast):
    run_id = "estate-tracker-run"
    run = _arm_tracker_run(isolated_dast, run_id)
    armed = json.loads((run / "snapshot" / "target-spec.armed.json").read_text())
    armed["scenario_type"] = "network"
    (run / "snapshot" / "target-spec.armed.json").write_text(json.dumps(armed))
    finding = "NET-api.demo.example-network-services: exposed service"
    (run / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "item": finding,
                    "status": "vuln",
                    "check_id": "NET-api.demo.example-network-services",
                }
            ]
        )
    )
    site = "https://tracker.example.test"
    org = {"atlassian": {"site_url": site}}

    status = tracker_mod.cmd_tracker_record(
        Namespace(run_id=run_id, finding=finding, key="SEC-4242", url=f"{site}/browse/SEC-4242"),
        runs_dir=str(isolated_dast.history_dir / "runs"),
        org=org,
        redactor=ProjectRedactor((), ()),
    )

    assert status == 0
    payload = json.loads((run / "artifacts" / "tracker-created.json").read_text())
    assert payload["records"][0]["finding"] == finding
    assert payload["records"][0]["key"] == "SEC-4242"

    store = WorkflowStore(
        str(isolated_dast.history_dir / "runs"),
        project_root=str(isolated_dast.root),
        redactor=ProjectRedactor((), ()),
    )
    store.add_job(
        run_id,
        WorkflowJob(
            job_id="tracker-create",
            agent_contract="report",
            agent_execution_version=1,
            purpose="report",
            phase="8",
            inputs=[finding],
            required_outputs=["tracker-record:inputs"],
        ),
    )
    claim = store.claim(run_id, "agent", job_id="tracker-create")
    completed = store.complete(run_id, "tracker-create", claim.claim_token, {"outcome": "settled"})
    assert completed.status == "completed"


def test_tracker_record_refuses_noncanonical_or_conflicting_identity(isolated_dast):
    for refusal in ("scenario", "verdict", "key", "url", "conflict"):
        run_id = f"tracker-refusal-{refusal}"
        run = _arm_tracker_run(isolated_dast, run_id)
        armed_path = run / "snapshot" / "target-spec.armed.json"
        armed = json.loads(armed_path.read_text())
        armed["scenario_type"] = "network"
        armed_path.write_text(json.dumps(armed), encoding="utf-8")
        finding = "NET-api.demo.example-network-services: exposed service"
        (run / "check_results.json").write_text(json.dumps([{"item": finding, "status": "vuln"}]), encoding="utf-8")
        site = "https://tracker.example.test"
        org = {"atlassian": {"site_url": site}}
        args = Namespace(run_id=run_id, finding=finding, key="SEC-4242", url=f"{site}/browse/SEC-4242")
        if refusal == "scenario":
            armed["scenario_type"] = "blackbox"
            armed_path.write_text(json.dumps(armed), encoding="utf-8")
        elif refusal == "verdict":
            (run / "check_results.json").write_text("[]", encoding="utf-8")
        elif refusal == "key":
            args.key = "not-a-key"
        elif refusal == "url":
            args.url = "https://other.example/browse/SEC-4242"
        elif refusal == "conflict":
            assert (
                tracker_mod.cmd_tracker_record(
                    args,
                    runs_dir=str(isolated_dast.history_dir / "runs"),
                    org=org,
                    redactor=ProjectRedactor((), ()),
                )
                == 0
            )
            args.key = "SEC-9999"
            args.url = f"{site}/browse/SEC-9999"

        status = tracker_mod.cmd_tracker_record(
            args,
            runs_dir=str(isolated_dast.history_dir / "runs"),
            org=org,
            redactor=ProjectRedactor((), ()),
        )

        assert status == (4 if refusal == "conflict" else 3), refusal


#: The two tracker queries a spec declares, in spec order.
_BOTH_TRACKER_QUERIES = ("recent-target-mentions", "active-security-issues")

#: A target declaring the tracker shape these cases are about: asset aliases, and two queries whose
#: purposes are `dedup` only. Declared here rather than loaded from the registry — the cases opt one
#: query into `regression` and assert what that changes, so a registry edit to a live target's
#: `purposes` would decide the outcome instead.
_TRACKED_SPEC = """\
name: orbit-backend
description: Synthetic backend whose tracker block carries the two queries these cases read.
component_type: api-backend
product_family: orbit
environments:
  default_tier: test
  test: {stands: [qa], addresses: {api: "https://{stand}.orbit.example.test"}, rules: full}
tracker:
  enabled: true
  assets: {include_resolved_hosts: true, aliases: [orbit-backend, orbit-portal-backend, partners-api]}
  queries:
    - id: recent-target-mentions
      purposes: [dedup]
      require_asset_match: true
      jql: >-
        project in (SEC) AND ${asset_clause} ${key_clause} AND updated >= -400d ORDER BY updated DESC
    - id: active-security-issues
      purposes: [dedup]
      require_asset_match: true
      jql: >-
        (issueType = "Security Issue" AND statusCategory != Done) AND ${asset_clause} ${key_clause}
        ORDER BY priority ASC, created ASC
schema_urls: {}
assets:
  - id: api
    required_checks:
      - {id: BOLA, skill: idor, scope: "cross-tenant object access"}
"""

#: The same tracker shape on the network scenario, whose surface is a run-frozen asset selection
#: rather than a stand. The cases below read both, and the difference between them is the subject.
_TRACKED_ESTATE_SPEC = """\
name: estate
description: Synthetic external estate whose tracker block carries the same two queries.
component_type: network-perimeter
product_family: estate
environments:
  default_tier: external
  external: {rules: read-only}
scenario_type: network
tracker:
  enabled: true
  # `include_resolved_hosts: false` and `include_selected_assets: true` are the network shape: this
  # scenario resolves no host, and its surface is the run-frozen asset selection.
  assets: {include_resolved_hosts: false, include_selected_assets: true, aliases: [external estate]}
  queries:
    - id: recent-target-mentions
      purposes: [dedup]
      require_asset_match: true
      jql: >-
        project in (SEC) AND ${asset_clause} ${key_clause} AND updated >= -400d ORDER BY updated DESC
    - id: active-security-issues
      purposes: [dedup]
      require_asset_match: true
      jql: >-
        (issueType = "Security Issue" AND statusCategory != Done) AND ${asset_clause} ${key_clause}
        ORDER BY priority ASC, created ASC
network_checks:
  - {skill: network-services, scope_note: "service enumeration per asset"}
explore: []
schema_urls: {}
required_checks: []
"""


def _arm_shipped_target_run(isolated_dast, target_name="orbit-backend", run_id="monthly-tracker-run",
                            *, regression_queries=()):
    """Arm a run on the tracked spec this module declares.

    `regression_queries` names the armed snapshot's queries, by id, that this case opts into the
    `regression` purpose. A spec declares `dedup` only — turning a tracked issue into a re-test row
    needs an asset binding a tokenising `text ~` search cannot promise — so a case that exercises that
    mechanism states its own opt-in. Naming the queries rather than opting all of them in is what lets
    a case assert that purposes stay bound per query, which opting in wholesale silently erases.
    """
    isolated_dast.add_target(
        target_name, _TRACKED_ESTATE_SPEC if target_name == "estate" else _TRACKED_SPEC)
    runtime = isolated_dast.load_runtime()
    run = isolated_dast.history_dir / "runs" / run_id
    snapshot = run / "snapshot"
    snapshot.mkdir(parents=True)
    spec = runtime.load_spec(target_name)
    armed = spec.to_dict()
    for query in armed.get("tracker", {}).get("queries") or []:
        if query.get("id") in regression_queries and "regression" not in query.get("purposes", []):
            query["purposes"] = [*query.get("purposes", []), "regression"]
            # A regression query names the check that re-tests its issues, because a tracker issue
            # records no work this engine performed and a re-test row is one methodology on one asset.
            query["skill"] = "web-vuln-hunter"
    (snapshot / "target-spec.armed.json").write_text(json.dumps(armed), encoding="utf-8")
    (snapshot / "resolved-target.json").write_text(
        json.dumps(
            {
                "target_name": target_name,
                "tier": "test",
                "target_host": "https://api.demo.example/v1",
                "addresses": {} if target_name == "estate" else {"api": "https://api.demo.example/v1"},
                "env_rules": "full",
            }
        ),
        encoding="utf-8",
    )
    (snapshot / "baseline.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "target": target_name,
                "run_type": "light",
                "run_date": "2026-08-20",
                "stand": "test",
                "type_basis": "override",
                "connection": "direct",
                "created_at": "2026-08-20T10:00:00Z",
                "source_heads": {},
            }
        ),
        encoding="utf-8",
    )
    (run / "plan").mkdir()
    (run / "plan" / "check-plan.json").write_text("{}", encoding="utf-8")
    return runtime, run


def test_tracker_sync_renders_assets_normalises_and_stores_once(monkeypatch, isolated_dast):
    run = _arm_tracker_run(isolated_dast)
    calls = []

    class FakeJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            calls.append(jql)
            return [
                {
                    "key": "SEC-42",
                    "fields": {
                        "summary": "api.demo.example accepts another tenant's object id",
                        "description": {"content": [{"text": "repro on api.demo.example"}]},
                        "status": {"name": "Open", "statusCategory": {"name": "In Progress"}},
                        "priority": {"name": "High"},
                        "updated": "2026-08-20T10:00:00.000+0000",
                        "issuetype": {"name": "Security Issue"},
                        "project": {"key": "SEC"},
                        "labels": ["Vulnerabilities"],
                    },
                }
            ]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: FakeJira())
    command = isolated_dast.load_command("tracker-sync")
    assert command(Namespace(run_id="tracker-run", refresh=False)) == 0
    assert len(calls) == 2
    assert all('text ~ "api.demo.example"' in jql and 'text ~ "Demo API"' in jql for jql in calls)
    assert all('summary ~ "literal ORDER BY token"' in jql for jql in calls)
    assert 'key in ("SEC-42")' in calls[1]

    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert artifact["status"] == "complete"
    assert artifact["issues"][0]["key"] == "SEC-42"
    assert artifact["issues"][0]["matched_assets"] == ["api.demo.example"]
    assert "jql" not in artifact["queries"][0]

    assert command(Namespace(run_id="tracker-run", refresh=False)) == 0
    assert len(calls) == 2, "an ordinary resume must use the run's immutable tracker snapshot"


def test_a_run_of_several_assets_matches_issues_on_every_assets_host(monkeypatch, isolated_dast):
    """A run testing several assets has no single host; every asset's address is a term an issue binds to."""
    _arm_tracker_run(isolated_dast, resolved={
        "target_name": "demo", "target_host": "",
        "addresses": {"site": "https://demo.example", "admin": "https://admin.demo.example/panel"},
    })
    calls = []

    class FakeJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            calls.append(jql)
            return [{"key": "SEC-7", "fields": {
                "summary": "admin.demo.example exposes another tenant's invoices",
                "status": {"name": "Open", "statusCategory": {"name": "In Progress"}},
                "priority": {"name": "High"}, "updated": "2026-08-20T10:00:00.000+0000",
                "issuetype": {"name": "Security Issue"}, "project": {"key": "SEC"}, "labels": [],
            }}]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: FakeJira())
    assert isolated_dast.load_command("tracker-sync")(Namespace(run_id="tracker-run", refresh=False)) == 0
    assert 'text ~ "demo.example"' in calls[0] and 'text ~ "admin.demo.example"' in calls[0]
    artifact = json.loads((isolated_dast.history_dir / "runs" / "tracker-run" / "artifacts"
                           / "jira-known-issues.json").read_text())
    assert "admin.demo.example" in artifact["issues"][0]["matched_assets"]


def test_monthly_target_syncs_jira_then_plans_and_queries_the_regression(monkeypatch, isolated_dast, capsys):
    """The operator's business flow, armed from the shipped catalog exactly as a real run arms it.

    The catalog declares `purposes: [dedup]`, so what this flow delivers is dedup CONTEXT: the issue is
    collected, redacted, queryable and recorded as complete, and it plans no re-test row. Arming this
    case with a purpose no shipped spec declares would certify a flow no target can perform.
    """
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast)
    secret = "jira-token-that-must-not-land"
    creds = isolated_dast.root / "credentials.json"
    creds.write_text(json.dumps({"jira-reader": {"secret": secret}}), encoding="utf-8")
    org = isolated_dast.root / "org.yaml"
    org.write_text(f"creds_path: {creds}\n", encoding="utf-8")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(org))

    class FakeJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            assert 'text ~ "api.demo.example"' in jql
            # The engine's own default, which this organisation states nothing against: asking the
            # org dict would only read back a number the fixture had restated.
            assert kwargs["limit"] == tracker_mod.DEFAULT_MAX_ISSUES_PER_QUERY + 1
            return [
                {
                    "key": "SEC-42",
                    "fields": {
                        "summary": f"Cross-tenant read observed with {secret}",
                        "description": {"content": [{"text": "api.demo.example"}]},
                        "status": {"name": "Open", "statusCategory": {"name": "In Progress"}},
                        "priority": {"name": "High"},
                        "updated": "2026-08-20T10:00:00.000+0000",
                        "issuetype": {"name": "Security Issue"},
                        "project": {"key": "SEC"},
                        "labels": ["Vulnerabilities"],
                    },
                },
                {
                    "key": "SEC-43",
                    "fields": {
                        "summary": "A second api.demo.example regression",
                        "status": {"name": "Open", "statusCategory": {"name": "In Progress"}},
                        "priority": {"name": "Medium"},
                        "updated": "2026-08-19T10:00:00.000+0000",
                        "issuetype": {"name": "Security Issue"},
                        "project": {"key": "SEC"},
                        "labels": ["Vulnerabilities"],
                    },
                },
            ]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: FakeJira())
    sync = isolated_dast.load_command("tracker-sync", runtime=runtime)
    assert sync(Namespace(run_id="monthly-tracker-run", refresh=False)) == 0

    plan_build = isolated_dast.load_command("plan-build", runtime=runtime)
    assert plan_build(Namespace(run_id="monthly-tracker-run", target="orbit-backend", top=8, assets_file="")) is None
    capsys.readouterr()

    query = isolated_dast.load_command("tracker-issues", runtime=runtime)
    assert (
        query(
            Namespace(
                run_id="monthly-tracker-run",
                key="",
                asset="https://api.demo.example/v1",
                purpose="dedup",
                candidate="tenant read",
                limit=20,
            )
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["issues"][0]["key"] == "SEC-42"

    keyed_result = isolated_dast.run("tracker-issues", "monthly-tracker-run", "--key", "SEC-43")
    keyed = json.loads(keyed_result.stdout)["issues"]
    assert [issue["key"] for issue in keyed] == ["SEC-43"]

    rows = isolated_dast.load_command("plan-rows", runtime=runtime)
    assert rows(Namespace(run_id="monthly-tracker-run", section="regression", status="pending")) == 0
    planned = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    # The shipped stance, asserted here rather than left to the mechanism cases: a tracked issue is dedup
    # context, and a `text ~` match on a hostname is not an asset binding a re-test row may rest on.
    assert [row["id"] for row in planned if row["id"].startswith("REG-JIRA-")] == [], (
        "the shipped catalog planned a Jira-derived re-test row")
    assert all(
        query.get("purposes") == ["dedup"]
        for query in (runtime.load_spec("orbit-backend").tracker.get("queries") or [])
    ), "a shipped tracker query declares a purpose beyond dedup"
    # What makes the empty list above a statement rather than a vacuous pass is that the issue WAS
    # collected: it is queryable as dedup two assertions up, and it is in the artifact three below.

    artifact_text = (run / "artifacts" / "jira-known-issues.json").read_text()
    plan_text = (run / "plan" / "check-plan.json").read_text()
    assert secret not in artifact_text + plan_text
    assert "«redacted:jira-reader.secret»" in json.loads(artifact_text)["issues"][0]["summary"]
    assert json.loads(plan_text)["tracker_status"] == "complete"

    capabilities = json.loads(isolated_dast.run("targets", "capabilities", "orbit-backend", "--tier", "test").stdout)
    assert capabilities["has_tracker"] is True


def test_a_known_issues_artifact_carrying_a_word_no_sync_writes_is_a_damaged_input(isolated_dast):
    """One field carries two vocabularies — what the sync recorded, and what the plan itself answers
    when no sync ran. A reader that accepts the whole vocabulary takes `disabled` from the artifact
    and publishes a tracker-enabled run as having no tracker, while `missing` would refuse a run whose
    artifact is right there. Neither is a sync that ran and went wrong, which is what the file can say.
    """
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, run_id="jira-damaged")
    issues = run / "artifacts" / "jira-known-issues.json"
    issues.parent.mkdir(parents=True, exist_ok=True)

    for plan_side_word in ("disabled", "missing"):
        issues.write_text(json.dumps({"status": plan_side_word, "issues": []}), encoding="utf-8")
        assert (
            isolated_dast.load_command("plan-build", runtime=runtime)(
                Namespace(run_id="jira-damaged", target="orbit-backend", top=8, assets_file="")
            )
            is None
        ), f"a run whose artifact says {plan_side_word!r} was refused instead of planned"
        published = json.loads((run / "plan" / "check-plan.json").read_text())["tracker_status"]
        assert published == "failed", f"{plan_side_word!r} was published as the run's own tracker state"


def test_jira_unavailable_is_a_failed_input_not_an_empty_success(monkeypatch, isolated_dast, capsys):
    """An autonomous run may continue after Jira is unavailable, but the run artifact, plan and
    bounded query must all preserve that degradation instead of claiming there were no known issues."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, run_id="jira-unavailable")
    monkeypatch.setattr(
        tracker_mod.atlassian_mod,
        "client_from_org",
        lambda org, service: (_ for _ in ()).throw(tracker_mod.atlassian_mod.AtlassianError("offline")),
    )

    assert (
        isolated_dast.load_command("tracker-sync", runtime=runtime)(Namespace(run_id="jira-unavailable", refresh=False))
        == 0
    )
    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert artifact["status"] == "failed" and artifact["issues"] == []

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="jira-unavailable", target="orbit-backend", top=8, assets_file="")
        )
        is None
    )
    assert json.loads((run / "plan" / "check-plan.json").read_text())["tracker_status"] == "failed"

    capsys.readouterr()
    assert (
        isolated_dast.load_command("tracker-issues", runtime=runtime)(
            Namespace(
                run_id="jira-unavailable",
                key="",
                asset="",
                purpose="",
                candidate="",
                limit=20,
            )
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out) == {"status": "failed", "issues": []}


def test_tracker_consumers_refuse_before_the_monthly_sync(isolated_dast, capsys):
    """Skipping the Phase-4 prerequisite must not look like an empty Jira result or a valid plan."""
    isolated_dast.run("init")
    runtime, _run = _arm_shipped_target_run(isolated_dast, run_id="sync-was-skipped")

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="sync-was-skipped", target="orbit-backend", top=8, assets_file="")
        )
        == 3
    )
    assert "requires tracker-sync" in capsys.readouterr().err

    missing = isolated_dast.run("tracker-issues", "sync-was-skipped", check=False)
    invalid_limit = isolated_dast.run("tracker-issues", "sync-was-skipped", "--limit", "0", check=False)
    assert missing.returncode == 3 and "no tracker artifact" in missing.stderr
    assert invalid_limit.returncode != 0 and "must be at least 1" in invalid_limit.stderr


def test_estate_jira_uses_the_run_frozen_selection_and_plans_each_asset(monkeypatch, isolated_dast, capsys):
    """An estate selection belongs to one run: both configured JQL queries use that surface,
    a shared issue keeps both purposes, and a later workspace selection cannot alter refresh."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, target_name="estate", run_id="estate-tracker-run",
                                            regression_queries=_BOTH_TRACKER_QUERIES)
    selection = isolated_dast.root / "scenario-output" / "selected-external-assets.json"
    selection.parent.mkdir(parents=True)
    selection.write_text(json.dumps({"all": ["edge-one.example", "https://edge-two.example/path"]}), encoding="utf-8")
    rendered = []

    class FakeJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            rendered.append(jql)
            if all(
                term in jql
                for term in (
                    'text ~ "edge-one.example"',
                    'text ~ "edge-two.example"',
                    'text ~ "external estate"',
                )
            ):
                return [
                    {
                        "key": "SEC-77",
                        "fields": {
                            "summary": "Exposure confirmed by the environment record",
                            "status": {"name": "Open"},
                            "updated": "2026-08-20",
                        },
                    },
                    {
                        "key": "SEC-78",
                        "fields": {
                            "summary": "External estate inventory review",
                            "status": {"name": "Open"},
                            "updated": "2026-08-20",
                        },
                    },
                ]
            if 'text ~ "external estate"' in jql:
                return [
                    {
                        "key": "SEC-78",
                        "fields": {
                            "summary": "External estate inventory review",
                            "status": {"name": "Open"},
                            "updated": "2026-08-20",
                        },
                    }
                ]
            return [
                {
                    "key": "SEC-77",
                    "fields": {
                        # Jira may have matched a comment/environment field not retained in the compact artifact.
                        # The exact per-asset request, not a local substring guess, owns the regression binding.
                        "summary": "Exposure confirmed by the environment record",
                        "status": {"name": "Open"},
                        "updated": "2026-08-20",
                    },
                }
            ]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: FakeJira())
    sync = isolated_dast.load_command("tracker-sync", runtime=runtime)
    assert sync(Namespace(run_id="estate-tracker-run", refresh=False, assets_file=str(selection))) == 0

    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    issue = artifact["issues"][0]
    assert issue["matched_assets"] == ["edge-one.example", "edge-two.example"]
    assert issue["purposes"] == ["dedup", "regression"]
    assert artifact["issues"][1]["matched_assets"] == []
    assert len(rendered) == 8
    assert sum('text ~ "edge-one.example"' in jql for jql in rendered) == 4
    assert sum('text ~ "edge-two.example"' in jql for jql in rendered) == 4
    assert sum('text ~ "external estate"' in jql for jql in rendered) == 4

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="estate-tracker-run", target="estate", top=8, assets_file=str(selection))
        )
        is None
    )
    capsys.readouterr()
    assert (
        isolated_dast.load_command("plan-rows", runtime=runtime)(
            Namespace(run_id="estate-tracker-run", section="regression", status="pending")
        )
        == 0
    )
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert {row["target"] for row in rows if row["id"].startswith("REG-JIRA-SEC-77-")} == {
        "edge-one.example",
        "edge-two.example",
    }
    assert not any("SEC-78" in row["id"] or row["target"] == "estate" for row in rows)

    selection.write_text(json.dumps({"all": ["other-run.example"]}), encoding="utf-8")
    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="estate-tracker-run", target="estate", top=8, assets_file=str(selection))
        )
        == 3
    )
    assert "differs from this run's frozen" in capsys.readouterr().err
    selection.write_text(json.dumps({"all": []}), encoding="utf-8")
    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="estate-tracker-run", target="estate", top=8, assets_file=str(selection))
        )
        == 3
    )
    assert "must contain a non-empty 'all' list" in capsys.readouterr().err
    missing_selection = selection.with_name("selection-was-removed.json")
    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(
                run_id="estate-tracker-run",
                target="estate",
                top=8,
                assets_file=str(missing_selection),
            )
        )
        == 3
    )
    assert "cannot read supplied assets file" in capsys.readouterr().err
    selection.write_text("{unfinished", encoding="utf-8")
    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="estate-tracker-run", target="estate", top=8, assets_file=str(selection))
        )
        == 3
    )
    assert "cannot read supplied assets file" in capsys.readouterr().err
    assert sync(Namespace(run_id="estate-tracker-run", refresh=True, assets_file="")) == 0
    assert len(rendered) == 16
    assert all("other-run.example" not in jql for jql in rendered)
    frozen = json.loads((run / "snapshot" / "assets-scoped.json").read_text())
    assert frozen["all"] == ["edge-one.example", "https://edge-two.example/path"]


def test_one_host_estate_keeps_target_alias_for_dedup_without_inventing_a_regression_host(
    monkeypatch, isolated_dast, capsys
):
    """A target-wide inventory ticket is useful dedup context, but it cannot claim that the run's
    sole selected endpoint is the affected host unless that endpoint's own JQL clause returned it."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, target_name="estate", run_id="one-host-estate",
                                            regression_queries=_BOTH_TRACKER_QUERIES)
    selection = isolated_dast.root / "scenario-output" / "one-host.json"
    selection.parent.mkdir(parents=True)
    selection.write_text(json.dumps({"all": ["only-edge.example"]}), encoding="utf-8")

    class FakeJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **_kwargs):
            if all(
                term in jql
                for term in (
                    'text ~ "only-edge.example"',
                    'text ~ "external estate"',
                )
            ):
                return [
                    {"key": "SEC-HOST", "fields": {"summary": "Evidence stored in a Jira comment"}},
                    {"key": "SEC-ALIAS", "fields": {"summary": "External estate review"}},
                ]
            if 'text ~ "external estate"' in jql:
                return [{"key": "SEC-ALIAS", "fields": {"summary": "External estate review"}}]
            return [{"key": "SEC-HOST", "fields": {"summary": "Evidence stored in a Jira comment"}}]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: FakeJira())
    assert (
        isolated_dast.load_command("tracker-sync", runtime=runtime)(
            Namespace(run_id="one-host-estate", refresh=False, assets_file=str(selection))
        )
        == 0
    )
    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    by_key = {issue["key"]: issue for issue in artifact["issues"]}
    assert by_key["SEC-HOST"]["matched_assets"] == ["only-edge.example"]
    assert by_key["SEC-ALIAS"]["matched_assets"] == []

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="one-host-estate", target="estate", top=8, assets_file=str(selection))
        )
        is None
    )
    capsys.readouterr()
    assert (
        isolated_dast.load_command("plan-rows", runtime=runtime)(
            Namespace(run_id="one-host-estate", section="regression", status="pending")
        )
        == 0
    )
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert any("SEC-HOST" in row["id"] and row["target"] == "only-edge.example" for row in rows)
    assert not any("SEC-ALIAS" in row["id"] for row in rows)


def test_estate_partial_fanout_preserves_purpose_asset_binding_and_query_limit(monkeypatch, isolated_dast, capsys):
    """A bounded estate collection may degrade differently per asset and JQL purpose. The run
    keeps at most the configured number of issues per reviewed query and only plans the asset that
    a successful regression request actually associated with the shared ticket."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, target_name="estate", run_id="bounded-estate",
                                            regression_queries=("active-security-issues",))
    runtime.settings.org["tracker"]["max_issues_per_query"] = 1
    selection = isolated_dast.root / "scenario-output" / "bounded-assets.json"
    selection.parent.mkdir(parents=True)
    selection.write_text(json.dumps({"all": ["dedup-only.example", "regression.example"]}), encoding="utf-8")

    def issue(key):
        return {"key": key, "fields": {"summary": f"Jira row {key}", "status": {"name": "Open"}}}

    class PartlyAvailableJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            assert kwargs["limit"] == 2
            recent = "updated >= -400d" in jql
            if all(
                term in jql
                for term in (
                    'text ~ "dedup-only.example"',
                    'text ~ "regression.example"',
                )
            ):
                return [issue("SEC-SHARED"), issue("SEC-RECENT-EXTRA" if recent else "SEC-REGRESSION-EXTRA")]
            if 'text ~ "dedup-only.example"' in jql:
                if not recent:
                    raise tracker_mod.atlassian_mod.AtlassianError("regression view unavailable for A")
                return [issue("SEC-SHARED")]
            if 'text ~ "regression.example"' in jql:
                return [issue("SEC-RECENT-EXTRA")] if recent else [issue("SEC-SHARED"), issue("SEC-REGRESSION-EXTRA")]
            return []

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: PartlyAvailableJira())
    assert (
        isolated_dast.load_command("tracker-sync", runtime=runtime)(
            Namespace(run_id="bounded-estate", refresh=False, assets_file=str(selection))
        )
        == 0
    )
    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert artifact["status"] == "partial"
    assert [query["issue_count"] for query in artifact["queries"]] == [1, 1]
    assert all(query["truncated"] for query in artifact["queries"])
    shared = next(issue for issue in artifact["issues"] if issue["key"] == "SEC-SHARED")
    assert shared["matched_assets"] == ["dedup-only.example", "regression.example"]
    assert {(match["asset"], tuple(match["purposes"])) for match in shared["matches"] if match["asset"]} == {
        ("dedup-only.example", ("dedup",)),
        ("regression.example", ("dedup", "regression")),
    }
    assert any("ordered result exceeded" in failure for failure in artifact["failures"])

    query = isolated_dast.load_command("tracker-issues", runtime=runtime)
    capsys.readouterr()
    assert (
        query(
            Namespace(
                run_id="bounded-estate",
                key="",
                asset="dedup-only.example",
                purpose="regression",
                candidate="",
                limit=20,
            )
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["issues"] == []
    assert (
        query(
            Namespace(
                run_id="bounded-estate",
                key="",
                asset="regression.example",
                purpose="regression",
                candidate="",
                limit=20,
            )
        )
        == 0
    )
    assert [row["key"] for row in json.loads(capsys.readouterr().out)["issues"]] == ["SEC-SHARED"]

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="bounded-estate", target="estate", top=8, assets_file=str(selection))
        )
        is None
    )
    capsys.readouterr()
    assert (
        isolated_dast.load_command("plan-rows", runtime=runtime)(
            Namespace(run_id="bounded-estate", section="regression", status="pending")
        )
        == 0
    )
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    jira_rows = [row for row in rows if row["id"].startswith("REG-JIRA-")]
    assert [(row["id"], row["target"]) for row in jira_rows] == [("REG-JIRA-SEC-SHARED", "regression.example")]


def test_estate_query_limit_keeps_jira_order_across_selected_assets(monkeypatch, isolated_dast, capsys):
    """When only one active issue may be retained, the reviewed JQL's global priority order wins;
    the first selected asset must not displace a higher-ranked issue belonging to a later asset."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(isolated_dast, target_name="estate", run_id="ordered-estate",
                                            regression_queries=_BOTH_TRACKER_QUERIES)
    runtime.settings.org["tracker"]["max_issues_per_query"] = 1
    selection = isolated_dast.root / "scenario-output" / "ordered-assets.json"
    selection.parent.mkdir(parents=True)
    selection.write_text(json.dumps({"all": ["first-low.example", "later-critical.example"]}), encoding="utf-8")

    def issue(key, priority):
        return {
            "key": key,
            "fields": {"summary": key, "priority": {"name": priority}, "status": {"name": "Open"}},
        }

    class OrderedJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **kwargs):
            assert kwargs["limit"] == 2
            recent = "updated >= -400d" in jql
            combined = all(
                term in jql
                for term in (
                    'text ~ "first-low.example"',
                    'text ~ "later-critical.example"',
                )
            )
            if combined:
                return [] if recent else [issue("SEC-CRITICAL", "Critical"), issue("SEC-LOW", "Low")]
            if recent or 'text ~ "external estate"' in jql:
                return []
            if 'text ~ "later-critical.example"' in jql:
                assert 'key in ("SEC-CRITICAL")' in jql
                return [issue("SEC-CRITICAL", "Critical")]
            if 'text ~ "first-low.example"' in jql:
                assert 'key in ("SEC-CRITICAL")' in jql
                return []
            return []

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: OrderedJira())
    assert (
        isolated_dast.load_command("tracker-sync", runtime=runtime)(
            Namespace(run_id="ordered-estate", refresh=False, assets_file=str(selection))
        )
        == 0
    )
    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert [row["key"] for row in artifact["issues"]] == ["SEC-CRITICAL"]
    assert artifact["queries"][1]["issue_count"] == 1
    assert artifact["queries"][1]["truncated"] is True

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="ordered-estate", target="estate", top=8, assets_file=str(selection))
        )
        is None
    )
    capsys.readouterr()
    assert (
        isolated_dast.load_command("plan-rows", runtime=runtime)(
            Namespace(run_id="ordered-estate", section="regression", status="pending")
        )
        == 0
    )
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines() if line.strip()]
    jira_rows = [row for row in rows if row["id"].startswith("REG-JIRA-")]
    assert [(row["id"], row["target"]) for row in jira_rows] == [("REG-JIRA-SEC-CRITICAL", "later-critical.example")]


def test_partial_jira_input_stays_usable_and_visible_to_plan_audit_and_inventory(monkeypatch, isolated_dast, capsys):
    """One Jira view being unavailable must retain the other view's regression work while every
    downstream operator surface continues to say that the known-issues input is partial."""
    isolated_dast.run("init")
    runtime, run = _arm_shipped_target_run(
        isolated_dast, run_id="partial-jira", regression_queries=_BOTH_TRACKER_QUERIES)

    class PartlyAvailableJira:
        site_url = "https://tracker.example"

        def jira_search(self, jql, **_kwargs):
            if "updated >= -400d" in jql:
                raise tracker_mod.atlassian_mod.AtlassianError("recent-search unavailable")
            return [
                {
                    "key": "SEC-AVAILABLE",
                    "fields": {
                        "summary": "Active issue from the available Jira view",
                        "description": "api.demo.example",
                        "status": {"name": "Open"},
                    },
                }
            ]

    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: PartlyAvailableJira())
    assert (
        isolated_dast.load_command("tracker-sync", runtime=runtime)(
            Namespace(run_id="partial-jira", refresh=False, assets_file="")
        )
        == 0
    )
    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert artifact["status"] == "partial"
    assert [query["status"] for query in artifact["queries"]] == ["failed", "complete"]
    assert artifact["issues"][0]["key"] == "SEC-AVAILABLE"
    assert any("recent-search unavailable" in failure for failure in artifact["failures"])

    assert (
        isolated_dast.load_command("plan-build", runtime=runtime)(
            Namespace(run_id="partial-jira", target="orbit-backend", top=8, assets_file="")
        )
        is None
    )
    assert json.loads((run / "plan" / "check-plan.json").read_text())["tracker_status"] == "partial"
    capsys.readouterr()
    assert (
        isolated_dast.load_command("plan-rows", runtime=runtime)(
            Namespace(run_id="partial-jira", section="regression", status="pending")
        )
        == 0
    )
    assert "REG-JIRA-SEC-AVAILABLE" in capsys.readouterr().out

    isolated_dast.load_command("check", runtime=runtime)(
        Namespace(
            run_id="partial-jira",
            target="https://api.demo.example/v1",
            item="confirmed partial-source finding",
            status="vuln",
            hypothesis="",
            reasoning="",
            evidence_seqs="1",
            evidence_files="",
            check_id="BOLA",
        )
    )
    (run / "activity.jsonl").write_text(
        json.dumps(
            {
                "seq": 1,
                "ts": "2026-08-20T10:10:00Z",
                "tool": "Bash",
                "agent": "business-probe",
                "command": "curl -ks https://api.demo.example/tenant-object",
                "exit_code": 0,
                "out_bytes": 20,
                "out_sha1": "123456789abc",
                "evidence_file": "evidence/auto/0001.txt",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    isolated_dast.run("reindex")
    audit = isolated_dast.run("audit", "partial-jira", "--target", "orbit-backend", check=False)
    assert "KNOWN-ISSUES WARN [orbit-backend]: partial tracker snapshot" in audit.stdout

    inventory = isolated_dast.run("run-files", "partial-jira", "--name", "artifacts/jira-known-issues.json")
    assert json.loads(inventory.stdout) == {
        "artifact": "artifacts/jira-known-issues.json",
        "bytes": (run / "artifacts" / "jira-known-issues.json").stat().st_size,
        "present": True,
        "queried": True,
        "rows": None,
    }


def test_tracker_sync_marks_a_truncated_query_partial(monkeypatch, isolated_dast):
    run = _arm_tracker_run(isolated_dast)

    class TruncatedJira:
        site_url = "https://tracker.example"

        def jira_search(self, _jql, **_kwargs):
            return [{"key": f"SEC-{number}", "fields": {"summary": f"Issue {number}"}} for number in range(1, 4)]

    runtime = isolated_dast.load_runtime()
    runtime.settings.org["tracker"]["max_issues_per_query"] = 2
    monkeypatch.setattr(tracker_mod.atlassian_mod, "client_from_org", lambda org, service: TruncatedJira())

    command = isolated_dast.load_command("tracker-sync", runtime=runtime)
    assert command(Namespace(run_id="tracker-run", refresh=False)) == 0

    artifact = json.loads((run / "artifacts" / "jira-known-issues.json").read_text())
    assert artifact["status"] == "partial"
    assert artifact["queries"][0]["truncated"] is True
    assert len(artifact["issues"]) == 2
