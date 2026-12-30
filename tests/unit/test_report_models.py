import json
from pathlib import Path

from dastlib.findings import check_publication
from dastlib.reporting import run_data as run_data_mod
from dastlib.run import command_assets as command_assets_mod
from dastlib.scenarios.network import assets as assets_mod
from dastlib.secret_scrub import ProjectRedactor

from tests.conftest import EXAMPLE_TARGETS

_REPORT_TARGET = """\
name: report-web
description: A web target whose run the report payload is built from.
component_type: spa-frontend
product_family: report
environments:
  default_tier: prod
  prod: {rules: read-only, addresses: {app: "https://report.example.test"}}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: report-user, role: "standard user"}
schema_urls: {}
assets:
  - id: app
    required_checks:
      - {id: AUTHN, skill: auth, scope: "login/session handling"}
"""

_REPORT_RUN_ID = "2026-08-20_prod_deep_report-web"
_SPARSE_TARGET = "https://report.example.test"
_SPARSE_ITEM = "AUTHN: login/session handling"


def test_reporting_models_preserve_run_and_hub_payload_shapes(isolated_dast):
    isolated_dast.run("init")
    isolated_dast.add_target("report-web", _REPORT_TARGET)
    run_dir = isolated_dast.arm(_REPORT_RUN_ID, "report-web")
    isolated_dast.run(
        "check", "--run-id", _REPORT_RUN_ID, "--target", _SPARSE_TARGET, "--item", _SPARSE_ITEM,
        "--check-id", "AUTHN", "--status", "safe", "--reasoning", "no defect on the login surface",
    )
    isolated_dast.run("reindex")
    isolated_dast.run("report", _REPORT_RUN_ID)
    check_publication.store_decision_trace(
        str(isolated_dast.history_dir / "runs"), run_dir.name,
        target=_SPARSE_TARGET, item=_SPARSE_ITEM, trace={"verdict": "safe"},
        redactor=ProjectRedactor((), ()),
    )

    runtime = isolated_dast.load_runtime()
    conn = runtime.open_connection()
    try:
        run_data = run_data_mod.build_run_data(
            conn,
            _REPORT_RUN_ID,
            settings=runtime.settings,
            load_spec=runtime.load_spec,
        )
        hub_data = run_data_mod.build_hub_data(
            conn,
            layout=runtime.layout,
            load_spec=runtime.load_spec,
            engagement=runtime.settings.report_engagement,
        )
    finally:
        conn.close()

    assert run_data["run_id"] == _REPORT_RUN_ID
    assert run_data["status"]["coverage"]["total"] > 0
    assert isinstance(run_data["activities"], list)
    assert isinstance(run_data["verdicts"], list)
    assert "changed" in run_data
    assert "integrity" in run_data["status"]
    sparse_verdict = next(
        row
        for row in run_data["verdicts"]
        if row["target"] == _SPARSE_TARGET and row["item"] == _SPARSE_ITEM
    )
    assert sparse_verdict["decision"] == {"verdict": "safe", "origin": "authored"}

    assert hub_data["engagement"] == runtime.settings.report_engagement
    hub_run = next(run for run in hub_data["runs"] if run["run_id"] == _REPORT_RUN_ID)
    assert hub_run["href"] == f"_runs/{_REPORT_RUN_ID}/index.html"
    assert isinstance(hub_data["programs"], dict)
    assert all(
        link["href"] == f"{program}/{link['label']}.html"
        for program, links in hub_data["programs"].items()
        for link in links
    )
    assert "findings" in hub_data["matrix"]


def _write_asset_run(isolated_dast, run_id):
    """One run whose verdict was recorded by an agent that ran no probe, on an asset another agent visited."""
    isolated_dast.add_target("perimeter", (EXAMPLE_TARGETS / "perimeter" / "target.yaml").read_text())
    pool_path = Path(assets_mod.pool_file(str(isolated_dast.root / "dast" / "operator-workspace")))
    pool_path.parent.mkdir(parents=True, exist_ok=True)
    pool_path.write_text(json.dumps({"all": ["alias.example.invalid"]}), encoding="utf-8")
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "snapshot").mkdir(parents=True, exist_ok=True)
    (run_dir / "snapshot" / "baseline.json").write_text(
        json.dumps(
            {
                "run_id": run_id,
                "run_date": "2026-06-30",
                "stand": "external",
                "run_type": "deep",
                "type_basis": "override",
                "connection": "direct",
                "created_at": "2026-06-30T12:00:00",
                "source_heads": {},
                "target": "perimeter",
                "note": "",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "target": "alias.example.invalid",
                    "item": "NET-alias-example-invalid-network-services: alias service inventory",
                    "status": "safe",
                    "hypothesis": "",
                    "reasoning": "",
                    "evidence_seqs": "",
                    "evidence_files": "",
                    "check_id": "",
                }
            ]
        ),
        encoding="utf-8",
    )
    (run_dir / "activity.jsonl").write_text(
        "".join(
            json.dumps(row) + "\n"
            for row in [
                {
                    "seq": 1,
                    "ts": "2026-06-30T12:00:10",
                    "tool": "Bash",
                    "agent": "asset-prober",
                    "command": "curl -ks https://alias.example.invalid/ -o /dev/null",
                    "exit_code": 0,
                    "out_bytes": 3,
                    "out_sha1": "aaaabbbbcccc",
                    "evidence_file": "evidence/auto/0001.txt",
                },
                {
                    "seq": 2,
                    "ts": "2026-06-30T12:00:20",
                    "tool": "Bash",
                    "agent": "verdict-recorder",
                    "command": (
                        "dast check --target alias.example.invalid --check-id "
                        "NET-alias-example-invalid-network-services"
                        ' --item "NET-alias-example-invalid-network-services: alias service inventory" --status safe'
                    ),
                    "exit_code": 0,
                    "out_bytes": 1,
                    "out_sha1": "ddddeeeeffff",
                    "evidence_file": "evidence/auto/0002.txt",
                },
            ]
        ),
        encoding="utf-8",
    )


def test_a_verdict_cites_the_asset_probe_and_is_credited_to_its_recorder(isolated_dast):
    """The report resolves a verdict's steps through the audit's own rule, and still names the recorder.

    Two separate claims, because the round-2 fixes pulled them apart. The steps come from whoever probed the
    asset — that is what stops one `dast report` publishing a decision trace citing a probe beside a verdict
    whose step list renders empty. The author does not: a verdict is the claim of the agent that recorded it,
    and labelling it with the prober's name is a misattribution nothing on the page would reveal.
    """
    run_id = "asset-report-run"
    isolated_dast.run("init")
    _write_asset_run(isolated_dast, run_id)
    isolated_dast.run("reindex")

    runtime = isolated_dast.load_runtime()
    # The annotation `dast audit` derives, produced here by the same call, because this test runs no audit.
    command_assets_mod.annotate_run(
        run_id,
        runs_dir=runtime.layout.runs_dir,
        load_spec=runtime.load_spec,
        workspace_dir=runtime.layout.operator_workspace_dir,
    )
    connection = runtime.open_connection()
    try:
        run_data = run_data_mod.build_run_data(
            connection, run_id, settings=runtime.settings, load_spec=runtime.load_spec
        )
    finally:
        connection.close()

    verdict = next(row for row in run_data["verdicts"] if row["item"].startswith("NET-alias-example-invalid"))
    assert [step["seq"] for step in verdict["steps"]] == [1]
    assert verdict["agent"] == "verdict-recorder"
