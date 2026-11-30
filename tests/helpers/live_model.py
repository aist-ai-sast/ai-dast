"""Shared real-model execution through the production onboarding and job owners."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from dastlib.gateway import integrators
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.run import runner_operation
from dastlib.scenarios import registry as scenarios
from dastlib.workflow import agent_input, engine, operations

from deployment.gateway import dast_runner


def live_worker(isolated_dast, *, preparation=None):
    isolated_dast.own_project()
    auth_directory = isolated_dast.root.parent / "claude-client"
    auth_directory.mkdir(mode=0o700, exist_ok=True)
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["onboarding_worker"] = {
        "scan_cli": shutil.which("claude") or "claude",
    }
    config["claude"] = {
        "backend": "acceptance",
        "backends": {"acceptance": {
            "auth_directory": str(auth_directory) if not os.environ.get("ANTHROPIC_BASE_URL") else "",
            "base_url": os.environ.get("ANTHROPIC_BASE_URL") or None,
            "model": os.environ["DAST_LIVE_MODEL"],
            "provider": os.environ.get("DAST_LIVE_MODEL_PROVIDER", "ollama"),
            "auth_token_env": os.environ.get("DAST_LIVE_AUTH_TOKEN_ENV", ""),
        }},
    }
    if preparation is not None:
        config["preparation"] = preparation
        secrets = isolated_dast.root.parent / "host-secrets"
        secrets.mkdir(mode=0o700, exist_ok=True)
        config["creds_path"] = str(secrets / "credentials.json")
    config_path = isolated_dast.root / "live-model-org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    runtime = isolated_dast.load_runtime()
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection, name="local-model-acceptance", cidrs=[], targets=[],
            policy=integrators.merge_policy({}), expires_at=None, now=runtime.now(),
            capabilities=["targets:onboard"],
        )
    worker = OnboardingWorker(runtime)
    return worker, str(owner["id"])


def run_live_job(runtime, store, run_id, job_id, spec, redactor):
    """Drive only the selected existing job contract, using the deployed model/result/operation owners."""
    layout = runtime.layout
    scenario = scenarios.resolve("blackbox")
    boundary = (*scenario.read_boundary(layout), layout.preparation_dir)
    run_directory = str(Path(layout.runs_dir) / run_id)
    for _ in range(8):
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        decision = engine._claim_decision(store, run_id, job)
        assert decision.kind == "RUN_AGENT", decision.model_dump_json()
        held = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        built = agent_input.build_agent_invocation(
            decision=decision, job=held, target_spec=spec,
            runs_dir=layout.runs_dir, project_root=layout.project_root, instance_root=layout.instance_root,
            reports_dir=layout.reports_dir, scenario=scenario, session_read_boundary=boundary, redactor=redactor,
        )
        prepared = decision.model_copy(update={
            "agent_input": built.agent_input, "agent_profile": built.agent_profile,
            "result_schema": built.result_schema, "session_read_boundary": boundary,
        })
        outcome = dast_runner._run_job_session(
            runs_root=layout.runs_dir, project_root=layout.project_root, run_id=run_id,
            decision=prepared.wire_dump(), scan_cli=shutil.which("claude"), scan_run_dir=run_directory,
            spool_dir=run_directory, grace_seconds=2, poll_seconds=1, popen=subprocess.Popen, mirror_stop=False,
        )
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        if job.status == "completed":
            return job
        assert job.status == "waiting", (job.status, outcome.detail)
        assert operations.next_action(store, run_id).job_id == job_id
        runner_operation.execute(store, run_id, job_id, job.claim_token, attempt=job.attempt, layout=layout)
    pytest.fail(f"{job_id} did not settle after its isolated operations")
