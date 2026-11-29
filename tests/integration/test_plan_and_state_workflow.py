import datetime
import json
from pathlib import Path

import pytest

from tests.conftest import network_estate_spec

TARGET = "acme-web"
QA = "https://qa.acme.example.test"
PROD = "https://acme.example.test"
#: Three required checks and five exploration skills: the floor and the exploration menu every case below
#: counts against.
SPEC = f"""\
name: {TARGET}
description: Synthetic web target for the plan and state commands.
component_type: spa-frontend
product_family: acme
environments:
  default_tier: qa
  qa: {{host: "{QA}", rules: full}}
  prod: {{host: "{PROD}", rules: controlled-write}}
auth:
  methods:
    - {{id: form-login, type: form}}
  accounts:
    - {{ref: acme-user, role: "standard user"}}
schema_urls: {{}}
required_checks:
  - {{id: AUTHN, skill: auth, scope: "login/session handling"}}
  - {{id: AUTHZ, skill: idor, scope: "object access across users"}}
  - {{id: CSRF, skill: csrf, scope: "state-changing actions"}}
explore:
  - {{skill: xss, scope: "reflected/stored in app inputs"}}
  - {{skill: prototype, scope: "client-side merge of query parameters"}}
  - {{skill: csp-bypass, scope: "script sources the policy allows"}}
  - {{skill: open-redirect, scope: "redirect parameters"}}
  - {{skill: cors, scope: "credentialed cross-origin reads"}}
"""
RUN_ID = "2026-08-20_qa_deep_acme-web"

#: A network estate this file owns, for the one case about the asset bound a per-run floor is built under.
ESTATE = "probe-estate"
ESTATE_SPEC = network_estate_spec(ESTATE, network_scope={"default_limit": 5, "recheck_after_days": 90})


def _armed(isolated_dast):
    """A run armed against the stated spec, through `snapshot` and `plan-build`."""
    isolated_dast.run("init")
    isolated_dast.add_target(TARGET, SPEC)
    return isolated_dast.arm(RUN_ID, TARGET, tier="qa", env_rules="full")


def _record(isolated_dast, check_id, item, status="safe"):
    isolated_dast.run(
        "check", "--run-id", RUN_ID, "--target", QA, "--item", item, "--status", status,
        "--check-id", check_id, "--hypothesis", "h", "--reasoning", "r", "--evidence-seqs", "1")


def _plan(isolated_dast):
    return isolated_dast.read_json(isolated_dast.history_dir / "runs" / RUN_ID / "plan" / "check-plan.json")


@pytest.mark.integration
def test_plan_build_materializes_target_worklist(isolated_dast):
    """The floor is every required check the spec declares, and rebuilding the plan keeps the rows a run has
    already worked — a rebuild that reset them would relaunch every finished check."""
    _armed(isolated_dast)
    _record(isolated_dast, "AUTHN", "session cookie survives logout")

    result = isolated_dast.run("plan-build", RUN_ID)
    plan = _plan(isolated_dast)

    assert "check plan ->" in result.stdout
    assert plan["target_name"] == TARGET
    assert plan["run_type"] == "deep"
    assert [row["id"] for row in plan["floor"]] == ["AUTHN", "AUTHZ", "CSRF"]
    assert {row["id"] for row in plan["explore"]} == {
        "XPL-xss", "XPL-prototype", "XPL-csp-bypass", "XPL-open-redirect", "XPL-cors"}
    assert {row["id"]: row["status"] for row in plan["floor"]} == {
        "AUTHN": "done", "AUTHZ": "pending", "CSRF": "pending"}


@pytest.mark.integration
def test_state_set_updates_run_state_and_the_only_job_ledger(isolated_dast):
    _armed(isolated_dast)

    isolated_dast.run(
        "state-set",
        RUN_ID,
        "--phase",
        "6",
        "--wave",
        "2",
        "--runbook-done",
        "true",
        "--verify-add",
        "verify fixture",
        "--prodval-add",
        "prodval fixture",
        "--report-add",
        "report fixture",
    )

    state = isolated_dast.read_json(isolated_dast.history_dir / "runs" / RUN_ID / "run-state.json")
    plan = _plan(isolated_dast)
    ledger_path = isolated_dast.history_dir / "runs" / RUN_ID / "work" / "jobs.json"
    ledger = isolated_dast.read_json(ledger_path)

    assert state["phase"] == "6"
    assert state["wave"] == 2
    assert state["runbook_done"] is True
    # The queues are the ledger's; neither artifact declares them, so neither can carry a stale copy.
    assert "queues" not in state
    assert not {"verify_queue", "prodval_queue", "report_queue"} & set(plan)
    assert {
        (job["queue_name"], job["queue_item"]) for job in ledger["jobs"] if job["status"] in ("pending", "running")
    } == {
        ("verify", "verify fixture"),
        ("prodval", "prodval fixture"),
        ("report", "report fixture"),
    }
    prodval_job = next(job for job in ledger["jobs"] if job["queue_name"] == "prodval")
    # The spec's controlled-write production tier is where a production validation is sent.
    assert prodval_job["validation_asset"] == PROD

    isolated_dast.run("state-set", RUN_ID, "--verify-remove", "verify fixture")
    after = isolated_dast.read_json(ledger_path)
    settled = next(job for job in after["jobs"] if job["queue_item"] == "verify fixture")
    assert settled["status"] == "cancelled"
    assert settled["result_ref"] == ""


@pytest.mark.integration
def test_explore_plan_offers_the_least_recently_tested_slice_first(isolated_dast):
    """The rotation is what makes a light run cover new ground instead of re-testing the familiar.

    A light run works the slice this command recommends, so the ordering IS the scope decision: with the
    ranking inverted or the join to the run's date broken, every light run repeats what the last one covered
    and the rest of the menu is never reached. The menu has five skills and the slice is three, so a skill
    with a recorded verdict may not be in it while never-tested ones remain.
    """
    _armed(isolated_dast)
    for skill in ("prototype", "csp-bypass"):
        _record(isolated_dast, f"XPL-{skill}", f"explored {skill}")
    isolated_dast.run("reindex")

    result = isolated_dast.run("explore-plan", TARGET, "--top", "3")

    slice_line = next(line for line in result.stdout.splitlines() if "rotation slice" in line)
    recommended = [name.strip() for name in slice_line.split(":", 1)[1].split(",")]
    assert sorted(recommended) == ["cors", "open-redirect", "xss"], result.stdout
    # The two that were tested rank last, and the listing carries the date they were tested on rather than
    # `never` — which is the join this ranking rests on. The run was armed today.
    listed = [line.split() for line in result.stdout.splitlines() if line.startswith("  ")]
    tested = {parts[1]: parts[0] for parts in listed if len(parts) == 2}
    today = datetime.date.today().isoformat()
    assert tested["prototype"] == today
    assert tested["csp-bypass"] == today


@pytest.mark.integration
def test_plan_build_settles_prior_findings_outside_the_selected_assets(isolated_dast):
    """The bound as `plan-build` actually wires it, which is what a perimeter run spends its money on.

    Asserted through the command rather than its helpers because the two arguments that decide the bound —
    the assets this run selected and the assets the target has — are both host lists, so swapping them
    leaves every unit test green while the run settles exactly the findings it did select and re-tests the
    ones it did not.
    """
    import os

    from dastlib.scenarios.network import assets as network_assets

    isolated_dast.run("init")
    # A network target of this case's own. Driven against a committed one, an edit to that target's
    # assets or checks decides this case's verdict, and the case is about the asset bound alone.
    isolated_dast.add_target(ESTATE, ESTATE_SPEC)
    workspace = isolated_dast.env["DAST_OPERATOR_WORKSPACE"]
    # Through the scenario's own resolver: the pool lives under the SCENARIO's namespace, not under the
    # target's name, so a path written out here would stop being the one plan-build reads.
    recon = network_assets.recon_dir(workspace)
    os.makedirs(recon, exist_ok=True)
    pool = ["picked.example.com", "skipped.example.com"]
    with open(network_assets.pool_file(workspace), "w") as fh:
        json.dump({"all": pool, "domains": pool, "ips": []}, fh)
    # The scoped file is this case's own: it is handed to `plan-build` as `--assets-file`, so the test
    # chooses the path rather than reading one the scenario owns.
    scoped_path = os.path.join(recon, "assets-scoped.json")
    with open(scoped_path, "w") as fh:
        json.dump({"all": ["picked.example.com"], "domains": ["picked.example.com"], "ips": []}, fh)

    # Dated well past the regression cooldown, so what this test measures is the scope bound alone: a
    # finding settled within the cooldown is deferred whichever side of the bound it falls, and would make
    # both halves of the assertion below pass for the wrong reason.
    run_id = f"2026-01-15_external_deep_{ESTATE}"
    run_dir = isolated_dast.history_dir / "runs" / run_id
    (run_dir / "snapshot").mkdir(parents=True)
    (run_dir / "check_results.json").write_text(
        json.dumps(
            [
                {
                    "target": "picked.example.com",
                    "item": "open admin console",
                    "status": "vuln",
                    "check_id": "AGENT-open-admin",
                },
                {
                    "target": "skipped.example.com",
                    "item": "anonymous upload",
                    "status": "vuln",
                    "check_id": "AGENT-anonymous-upload",
                },
            ]
        )
    )
    # The work each verdict was recorded against. A verdict whose `check_id` names nothing registered
    # cannot be published at all, and a later run asks this ledger which check produced the finding, so
    # a fixture without it describes a state production does not reach. Built through the models that
    # own the artifact, so a field they gain fails here rather than inside plan-build.
    from dastlib import run_folder
    from dastlib.domain.workflow_models import JobLedger, WorkflowJob

    ledger = JobLedger(
        run_id=run_id,
        jobs=[
            WorkflowJob(
                job_id=check_id, origin="agent", purpose="check", phase="6",
                agent_contract="check", agent_execution_version=1, status="completed",
                objective=item, scope=[asset], inputs=[item], skill="cors",
            )
            for check_id, item, asset in (
                ("AGENT-open-admin", "open admin console", "picked.example.com"),
                ("AGENT-anonymous-upload", "anonymous upload", "skipped.example.com"),
            )
        ],
    )
    ledger_path = Path(run_folder.workflow_jobs_file(str(isolated_dast.history_dir / "runs"), run_id))
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(ledger.model_dump_json(), encoding="utf-8")
    (run_dir / "snapshot" / "baseline.json").write_text(
        json.dumps({"run_id": run_id, "target": ESTATE, "run_date": "2026-01-15"})
    )
    isolated_dast.run("reindex")

    result = isolated_dast.run("plan-build", run_id, "--target", ESTATE, "--assets-file", scoped_path)
    plan = isolated_dast.read_json(run_dir / "plan" / "check-plan.json")

    settled = {row["item"]: row for row in plan["regression"] if row["status"] == "out-of-scope"}
    dispatched = {row["item"] for row in plan["regression"] if row["status"] == "pending"}
    assert set(settled) == {"anonymous upload"}
    assert settled["anonymous upload"]["target"] == "skipped.example.com"
    assert "open admin console" in dispatched
    # The summary counts every settled state, so the number left is the number Phase 5 will launch.
    assert "regression 1 +1 settled" in result.stdout


@pytest.mark.integration
def test_plan_row_gives_a_runner_its_own_row_and_nothing_else(isolated_dast):
    """A runner is handed one row's identity and confirms what it is executing against the plan.

    Reading the plan file for that gets the run's every other row with it — hundreds, on a target whose floor
    is materialised per asset — so the runner pays for the whole worklist to learn its own skill and scope.
    """
    _armed(isolated_dast)

    row = json.loads(isolated_dast.run("plan-row", RUN_ID, "--section", "floor", "--id", "AUTHZ").stdout)
    missing = isolated_dast.run("plan-row", RUN_ID, "--section", "floor", "--id", "NO-SUCH-ROW", check=False)

    assert row["id"] == "AUTHZ" and row["skill"] == "idor"
    assert row["scope"] == "object access across users"
    assert "AUTHN" not in json.dumps(row) and "CSRF" not in json.dumps(row)
    assert missing.returncode == 3


@pytest.mark.integration
def test_plan_rows_lists_the_wave_to_launch_without_the_rest_of_the_worklist(isolated_dast):
    """Each wave asks one question of the plan — which rows of this section are still pending — and answering
    it by loading `plan/check-plan.json` pulls every worked and deferred row in with the ones to launch.

    The answer carries what a check-runner is spawned with, and the tally is what separates "this section is
    worked out" from "the filter matched nothing"; a plan that cannot be read is refused, since answering it
    as nothing-pending would skip the section and read as worked out.
    """
    _armed(isolated_dast)
    _record(isolated_dast, "AUTHN", "session cookie survives logout")

    listed = isolated_dast.run("plan-rows", RUN_ID, "--section", "floor", "--status", "pending")
    missing = isolated_dast.run("plan-rows", "no-such-run", "--section", "floor", check=False)

    rows = [json.loads(line) for line in listed.stdout.splitlines()]
    # The worked row stays out of the answer, and the tally still accounts for it.
    assert [row["id"] for row in rows] == ["AUTHZ", "CSRF"]
    # Spawnable as listed: the runner is given the skill to work and the id to address the row by.
    assert [row["skill"] for row in rows] == ["idor", "csrf"]
    assert "of 3 in floor" in listed.stderr
    assert missing.returncode == 3
    # A half-written plan is refused for the same reason a missing one is: answered as "nothing pending" the
    # wave launches nothing and the section reads as worked out.
    plan_path = isolated_dast.history_dir / "runs" / RUN_ID / "plan" / "check-plan.json"
    plan_path.write_text('{"version": 1, "floor": [{"id": "NET-')
    corrupt = isolated_dast.run("plan-rows", RUN_ID, "--section", "floor", check=False)
    assert corrupt.returncode == 3


@pytest.mark.integration
def test_an_undeclared_lifecycle_is_refused(isolated_dast):
    """The persisted lifecycle has one vocabulary and no compatibility coercion."""
    run_dir = _armed(isolated_dast)
    state = isolated_dast.read_json(run_dir / "run-state.json")
    state["lifecycle"] = "done"
    (run_dir / "run-state.json").write_text(json.dumps(state), encoding="utf-8")

    assert isolated_dast.run("workflow-status", RUN_ID, "--json", check=False).returncode != 0
    assert isolated_dast.read_json(run_dir / "run-state.json")["lifecycle"] == "done"

    from dastlib.domain import plan_models as plan_models_mod

    with pytest.raises(ValueError):
        plan_models_mod.RunState.model_validate(state)


@pytest.mark.integration
def test_a_dispatch_event_does_not_bypass_terminal_finalization(isolated_dast):
    """A DONE event alone is never a terminal state; the application finalizer must still run."""
    from dastlib import secret_scrub as secret_scrub_mod
    from dastlib.cli import registry as registry_mod
    from dastlib.workflow import engine as engine_mod, store as workflow_store_mod

    run_dir = _armed(isolated_dast)
    isolated_dast.run("request-stop", RUN_ID)
    project_root, database_path = str(isolated_dast.root), str(isolated_dast.db_path)
    store = workflow_store_mod.WorkflowStore(
        str(isolated_dast.history_dir / "runs"),
        project_root=project_root,
        redactor=secret_scrub_mod.project_redactor(project_root, database_path),
    )

    registry_mod._record_decision(
        store, RUN_ID, engine_mod.Decision(kind="DONE", run_id=RUN_ID, phase="9", complete=True, reasons=())
    )

    state = isolated_dast.read_json(run_dir / "run-state.json")
    assert "lifecycle" not in state
    assert "terminal_outcome" not in state
    assert (run_dir / ".stop-requested").exists()


@pytest.mark.integration
def test_state_set_cannot_bypass_the_terminal_finalizer(isolated_dast):
    """Terminal state requires the outcome contract, so the generic state writer has no lifecycle flag."""
    run_dir = _armed(isolated_dast)

    refused = isolated_dast.run("state-set", RUN_ID, "--lifecycle", "failed", check=False)

    assert refused.returncode == 2
    assert isolated_dast.read_json(run_dir / "run-state.json").get("lifecycle") != "failed"
