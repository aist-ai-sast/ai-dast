import dataclasses
import json

from dastlib.domain.production_surface import ProductionSurface
from dastlib.findings import (
    agent_attribution as agent_attribution_mod,
    production_gate as production_gate_mod,
    run_insights as run_insights_mod,
)

from tests.conftest import network_services_spec, write_asset_pool


def _write_check_results_fixture(isolated_dast, run_id, check_results):
    run_dir = isolated_dast.history_dir / "runs" / run_id
    snapshot_dir = run_dir / "snapshot"
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    (snapshot_dir / "baseline.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "run_date": "2026-07-16",
                "stand": "qa",
                "run_type": "deep",
                "type_basis": "override",
                "connection": "direct",
                "created_at": "2026-07-16T12:00:00",
                "source_heads": {},
                "target": "twostand",
                "note": "",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(json.dumps(check_results), encoding="utf-8")
    return run_dir


def _write_discovery_artifact(run_dir, payload):
    artifacts_dir = run_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "discovery.json").write_text(json.dumps(payload), encoding="utf-8")


def _index(**fields):
    """An agent index holding exactly `fields`, everything else empty."""
    return agent_attribution_mod.AgentIndex(
        **{"seq_agent": {}, "agent_probes": {}, "asset_probes": {}, "checkcalls": [], "has_agent": False, **fields})


def test_cve_swept_and_evidenced_true_with_populated_sweep(isolated_dast):
    isolated_dast.run("init")
    run_id = "insights-cve-populated"
    run_dir = _write_check_results_fixture(
        isolated_dast,
        run_id,
        [{"target": "twostand", "item": "x", "status": "not-tested", "check_id": ""}],
    )
    _write_discovery_artifact(
        run_dir,
        {
            "version_fingerprints": [{"component": "nginx", "version": "1.25.3", "asset": "qa.example.test"}],
            "cves_checked": [{"identifier": "CVE-2024-1234", "status": "not-applicable", "reason": "checked"}],
        },
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()
    connection = runtime.open_connection()
    try:
        metrics = run_insights_mod.exploration_metrics(connection, run_id, runs_dir=runtime.layout.runs_dir)
    finally:
        connection.close()

    assert metrics.cve_swept is True
    assert metrics.cve_research_evidenced is True


def test_a_discovery_lead_is_counted_once_as_the_check_it_became(isolated_dast):
    """A lead's contribution shows up as the verdict of the check it turned into, and only there.

    Discovery leads travel as pending `new_checks` and become agent-origin registered checks, so `novel`
    already counts them. A second count read from the discovery artifact reported the same research
    twice while it had a producer, and reported zero once it stopped having one.
    """
    isolated_dast.run("init")
    run_id = "insights-discovery-lead"
    run_dir = _write_check_results_fixture(
        isolated_dast,
        run_id,
        [{"target": "twostand", "item": "x", "status": "not-tested", "check_id": ""}],
    )
    _write_discovery_artifact(
        run_dir,
        {
            "new_checks": [
                {"item": "OTLP-ingested content rendered unsafely", "status": "pending",
                 "skill": "xss", "scope": "api.demo.example", "reason": "renderer reachable"},
            ],
        },
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()
    connection = runtime.open_connection()
    try:
        metrics = run_insights_mod.exploration_metrics(connection, run_id, runs_dir=runtime.layout.runs_dir)
    finally:
        connection.close()

    assert "candidate_findings" not in metrics.model_dump(), (
        "the run report still publishes a lead count no run can produce")
    assert metrics.novel == 0, "an unworked lead was counted as a novel check before it was tested"


def test_exploration_metrics_report_no_discovery_evidence_when_the_artifact_is_absent(isolated_dast):
    isolated_dast.run("init")
    run_id = "insights-no-candidate-findings"
    _write_check_results_fixture(
        isolated_dast,
        run_id,
        [{"target": "twostand", "item": "x", "status": "not-tested", "check_id": ""}],
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()
    connection = runtime.open_connection()
    try:
        metrics = run_insights_mod.exploration_metrics(connection, run_id, runs_dir=runtime.layout.runs_dir)
    finally:
        connection.close()

    assert metrics.cve_swept is False
    assert metrics.cve_research_evidenced is False
    # No plan was built, so the floor the run owed is unknown rather than an empty one it met.
    assert metrics.floor.planned is False


def test_prod_validation_counts_each_answer_its_rows_settle(isolated_dast):
    isolated_dast.run("init")
    run_id = "insights-prodval-answers"
    _write_check_results_fixture(
        isolated_dast,
        run_id,
        [
            {"target": "qa.api.example", "item": "SQLi in orders", "status": "vuln", "check_id": "SQLI-orders"},
            {
                "target": "prod.api.example",
                "item": "SQLi in orders",
                "status": "inconclusive",
                "check_id": "PRODVAL-SQLI-orders",
            },
            {"target": "qa.api.example", "item": "SSRF via proxy", "status": "vuln", "check_id": "SSRF-proxy"},
            {
                "target": "prod.api.example",
                "item": "SSRF via proxy",
                "status": "vuln",
                "check_id": "PRODVAL-SSRF-proxy",
            },
            {"target": "qa.api.example", "item": "IDOR on export", "status": "vuln", "check_id": "IDOR-export"},
            {
                "target": "unrelated.api.example",
                "item": "IDOR on export",
                "status": "safe",
                "check_id": "PRODVAL-IDOR-export",
            },
            {
                "target": "prod.api.example",
                "item": "Stored XSS found directly on production",
                "status": "vuln",
                "check_id": "XSS-stored",
            },
        ],
    )
    isolated_dast.run("reindex")
    runtime = isolated_dast.load_runtime()
    connection = runtime.open_connection()
    try:
        # The run tested the `api` asset on qa; production carries it at its own address.
        prod_validation = production_gate_mod.prod_validation(
            connection, run_id,
            production=ProductionSurface(addresses={"api": "prod.api.example"}, tested={"api": "qa.api.example"}))
    finally:
        connection.close()

    assert prod_validation.findings == 3
    assert prod_validation.counts == {
        "prod-vulnerable": 1, "prod-safe": 0, "prod-not-validated": 1, "pending": 1,
    }
    by_finding = {item.finding: item.prod for item in prod_validation.items}
    # The panel and the finding's own tag answer one question, so they answer it with one word: an
    # inconclusive cross-validation settled nothing about production.
    assert by_finding["SQLi in orders"] == "prod-not-validated"
    assert by_finding["SSRF via proxy"] == "prod-vulnerable"
    assert by_finding["IDOR on export"] == "pending"
    assert "Stored XSS found directly on production" not in by_finding


def test_agent_index_labels_and_verdict_resolution_use_recording_agent(isolated_dast):
    runtime = isolated_dast.load_runtime()
    run_id = "fixture-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    activity_log_path = run_dir / "activity.jsonl"
    activity_log_path.write_text(
        "\n".join(
            [
                json.dumps({"seq": 1, "agent": "agent-a", "command": "curl https://example.invalid/a"}),
                json.dumps({"seq": 2, "agent": "agent-a", "command": "dast snapshot fixture-run"}),
                json.dumps(
                    {
                        "seq": 3,
                        "agent": "agent-a",
                        "command": (
                            "python dast_engine.py check --check-id AUTHN --item Broken auth chain --status safe"
                        ),
                    }
                ),
                json.dumps({"seq": 4, "agent": "agent-b", "command": "curl https://example.invalid/b"}),
                json.dumps(
                    {
                        "seq": 5,
                        "agent": "agent-b",
                        "command": "python dast_engine.py check --check-id=XPL-searchsploit '--item=CVE sweep'",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    agent_index = agent_attribution_mod.agent_index(runtime.layout.runs_dir, run_id)
    labels = agent_attribution_mod.agent_labels(agent_index)
    authn_sequences = agent_attribution_mod.verdict_agent_seqs("Broken auth chain", "AUTHN", agent_index)
    agent_summary = agent_attribution_mod.agent_summary(
        [
            {"agent_label": labels["agent-a"]},
            {"agent_label": labels["agent-b"]},
            {"agent_label": labels["agent-a"]},
        ]
    )

    assert agent_index.has_agent is True
    assert agent_index.seq_agent[1] == "agent-a"
    assert agent_index.agent_probes["agent-a"] == [1]
    assert 2 not in agent_index.agent_probes["agent-a"]
    assert labels == {"agent-a": "AUTHN", "agent-b": "XPL-searchsploit"}
    assert authn_sequences == [1]
    assert agent_summary == [
        {"label": "AUTHN", "count": 2},
        {"label": "XPL-searchsploit", "count": 1},
    ]


def test_a_check_option_without_a_value_does_not_create_a_false_match():
    payload = _index(
        has_agent=True,
        checkcalls=[("agent-a", "dast check --check-id")],
        agent_probes={"agent-a": [1]},
    )

    assert agent_attribution_mod.verdict_agent_seqs("different item", "AUTHN", payload) == []


def test_a_mentioned_check_command_is_not_recorded_as_execution(isolated_dast):
    runtime = isolated_dast.load_runtime()
    run_id = "fixture-run-mention"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "activity.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"seq": 1, "agent": "agent-a", "command": "echo dast check --check-id AUTHN"}),
                json.dumps({"seq": 2, "agent": "agent-a", "command": "python3"}),
                json.dumps(
                    {
                        "seq": 3,
                        "agent": "agent-a",
                        "command": "dast snapshot run-1 && dast check --check-id AUTHN --item 'Broken auth'",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    index = agent_attribution_mod.agent_index(runtime.layout.runs_dir, run_id)

    assert index.checkcalls == [
        ("agent-a", "dast snapshot run-1 && dast check --check-id AUTHN --item 'Broken auth'")
    ]
    assert index.agent_probes["agent-a"] == [1, 2]


def test_option_equals_item_matches_the_recording_agent():
    payload = _index(
        has_agent=True,
        checkcalls=[("agent-a", "dast check --check-id=AUTHN '--item=Broken auth chain'")],
        agent_probes={"agent-a": [3, 4]},
    )

    assert agent_attribution_mod.verdict_agent_seqs("Broken auth chain", "", payload) == [3, 4]


def test_only_the_scenario_decides_which_asset_a_verdict_names(tmp_path):
    """The asset comes from the target's own scenario, so a scenario that places none gets none.

    A scenario answering `""` for every row is saying its verdicts name a component rather than a host. If this
    module decided instead, a single-host target would hand back the host out of its own recorded URL and every
    verdict would be credited by any probe of the one host the run tests — the evidence gate, emptied.
    """
    write_asset_pool(tmp_path, ["alias.example.invalid"])
    rows = [("https://alias.example.invalid:8443/admin", ""), ("some-component", "")]

    placed = agent_attribution_mod.verdict_assets(
        rows, target_spec=network_services_spec(name="net-probe"), workspace_dir=str(tmp_path)
    )
    unplaced = agent_attribution_mod.verdict_assets(rows, target_spec=None, workspace_dir=str(tmp_path))

    # The URL reduces to its pooled host through the pool's own normaliser; the component names no asset.
    assert placed == {("https://alias.example.invalid:8443/admin", ""): "alias.example.invalid"}
    assert unplaced == {}


def test_the_asset_probe_is_preferred_to_the_recording_agents_probes():
    """Which branch answers decides the seqs recorded as the verdict's evidence, so the order is the contract.

    The second call is the case that keeps the agent branch: a verdict whose subject is not one of the target's
    assets — every non-network scenario — has no annotation to read and still has to resolve its evidence.
    """
    payload = _index(
        has_agent=True,
        checkcalls=[("recorder", 'dast check --item "Reachable both ways" --status safe')],
        agent_probes={"recorder": [2]},
        asset_probes={"alias.example.invalid": [1]},
    )

    evidence_seqs = agent_attribution_mod.verdict_evidence_seqs
    assert evidence_seqs("alias.example.invalid", "Reachable both ways", None, payload) == [1]
    assert evidence_seqs("", "Reachable both ways", None, payload) == [2]


def test_only_an_annotated_probe_backs_its_asset(isolated_dast):
    """The annotation beside the trail is the answer, and a command's text is never searched for a host.

    Row 1 names its asset nowhere in the command — it reached the host through a variable, the shape no reader
    of the text can resolve — and it backs the verdict because the annotation says it visited the asset. Row 2
    is the inverse and the reason this replaced text matching: the asset's name is right there in the command,
    and it backs nothing, because the annotation says that command visited nothing.
    """
    runtime = isolated_dast.load_runtime()
    run_id = "annotated-run"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    (run_dir / "activity.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"seq": 1, "agent": "prober", "command": 'curl -ks "https://$h/health"'}),
                json.dumps({"seq": 2, "agent": "prober", "command": "curl -ks https://alias.example.invalid/"}),
                json.dumps(
                    {
                        "seq": 3,
                        "agent": "recorder",
                        "command": 'dast check --item "Recorded here" --status safe',
                    }
                ),
                json.dumps({"seq": 4, "agent": "prober", "command": 'curl -ks "https://$h/again"'}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "artifacts" / "command-assets.jsonl").write_text(
        "\n".join(
            [
                json.dumps({"seq": 1, "assets": ["alias.example.invalid"]}),
                # A truncated final line is what a killed writer leaves; skipping it must not cost the rows
                # after it, because a missing row reads downstream as a command that visited nothing.
                '{"seq": 2, "asse',
                json.dumps({"seq": 2, "assets": []}),
                # The recording command names the asset in its own arguments; crediting it would make a
                # verdict its own evidence, so a check call is not a probe and this row must not count.
                json.dumps({"seq": 3, "assets": ["alias.example.invalid"]}),
                # A row AFTER the torn one that contributes, so skipping the bad line is distinguishable from
                # stopping at it: a reader that stopped would return the same answer without this.
                json.dumps({"seq": 4, "assets": ["alias.example.invalid"]}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    index = agent_attribution_mod.agent_index(runtime.layout.runs_dir, run_id)

    assert index.asset_probes == {"alias.example.invalid": [1, 4]}
    assert agent_attribution_mod.verdict_asset_seqs("alias.example.invalid", index) == [1, 4]


def test_the_recording_agent_is_read_from_the_check_call_and_is_blank_for_an_unstamped_log():
    """A verdict's author is whoever ran its `dast check`, and unknowable for a run logged before agent ids.

    Answering the second case with a name would be worse than answering with nothing: every verdict in such a
    run would be credited to the same arbitrary agent.
    """
    stamped = _index(
        has_agent=True,
        checkcalls=[("recorder", 'dast check --check-id AUTHN --item "Broken auth chain" --status safe')],
        agent_probes={},
    )
    unstamped = dataclasses.replace(stamped, has_agent=False)

    assert agent_attribution_mod.verdict_recording_agent("Broken auth chain", "", stamped) == "recorder"
    assert agent_attribution_mod.verdict_recording_agent("A verdict nobody recorded", "", stamped) == ""
    assert agent_attribution_mod.verdict_recording_agent("Broken auth chain", "", unstamped) == ""


def test_a_label_counts_every_check_id_in_one_batched_command():
    """An agent's label counts each `dast check` it ran, including several in one command.

    Reading only the first left an agent that batched a whole asset's verdicts labelled by whichever check
    happened to come first, so run insights named it for one of the checks it ran and hid the rest.
    """
    payload = _index(
        has_agent=True,
        checkcalls=[
            (
                "agent-a",
                'dast check --check-id AUTHN --item "Broken auth chain" --status safe\n'
                'dast check --check-id CORS --item "Reflected origin" --status safe',
            )
        ],
        agent_probes={"agent-a": [1]},
    )

    assert agent_attribution_mod.agent_labels(payload) == {"agent-a": "AUTHN +1"}


def test_agent_index_classifies_pre_rename_historical_commands(isolated_dast):
    """Runs with an installation-prefixed command recorded `legacy_dast(.py) check ...` — agent_index
    must keep classifying those as check-calls (not probes) so historical run insights don't shift."""
    runtime = isolated_dast.load_runtime()
    run_id = "fixture-run-legacy"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    activity_log_path = run_dir / "activity.jsonl"
    activity_log_path.write_text(
        "\n".join(
            [
                json.dumps({"seq": 1, "agent": "agent-a", "command": "curl https://example.invalid/a"}),
                json.dumps(
                    {
                        "seq": 2,
                        "agent": "agent-a",
                        "command": "python3 dast/engine/legacy_dast.py check "
                        "--check-id AUTHN --item 'Broken auth chain'",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    agent_index = agent_attribution_mod.agent_index(runtime.layout.runs_dir, run_id)

    assert agent_index.checkcalls == [
        ("agent-a", "python3 dast/engine/legacy_dast.py check --check-id AUTHN --item 'Broken auth chain'")
    ]
    assert agent_index.agent_probes.get("agent-a", []) == [1]  # only the curl probe, not the check call
