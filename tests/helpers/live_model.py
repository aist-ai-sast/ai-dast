"""Shared real-model execution through the production onboarding and job owners."""

import contextlib
import os
import shutil
import subprocess
import unittest.mock
from pathlib import Path

import pytest
from dastlib import model_acceptance
from dastlib.domain.claude_models import ModelProvider
from dastlib.gateway import integrators
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.run import runner_operation
from dastlib.scenarios import registry as scenarios
from dastlib.workflow import agent_input, engine, operations

from deployment.gateway import dast_runner

#: Read at import: the suite clears every `DAST_*` variable before each test runs, so a read inside a test
#: sees none of them.
ACCEPTANCE_DIR = os.environ.get("DAST_LIVE_ACCEPTANCE_DIR", "")
LIVE_MODEL = os.environ.get("DAST_LIVE_MODEL", "")
LIVE_PROVIDER = ModelProvider(os.environ.get("DAST_LIVE_MODEL_PROVIDER") or ModelProvider.OLLAMA)
LIVE_AUTH_TOKEN_ENV = os.environ.get("DAST_LIVE_AUTH_TOKEN_ENV", "")


def _carry_acceptance(isolated_dast):
    """Give the test's own history the acceptance the live backend earned through `dast model-check --acceptance`.

    A compatible backend serves no session without it, and acceptance is the operator's onboarding step, so a
    lane that has not run it skips rather than recording a passing result of its own.
    """
    source = Path(ACCEPTANCE_DIR) / model_acceptance.ACCEPTANCE_DIRNAME
    if not ACCEPTANCE_DIR or not source.is_dir():
        pytest.skip("run `dast model-check --acceptance` for the live backend and set DAST_LIVE_ACCEPTANCE_DIR "
                    "to that history directory")
    shutil.copytree(source, Path(isolated_dast.env["DAST_HIST"]) / model_acceptance.ACCEPTANCE_DIRNAME,
                    dirs_exist_ok=True)


def live_worker(isolated_dast, *, preparation=None):
    isolated_dast.own_project()
    auth_directory = isolated_dast.root.parent / "claude-client"
    auth_directory.mkdir(mode=0o700, exist_ok=True)
    sections = {
        "onboarding_worker": {"scan_cli": shutil.which("claude") or "claude"},
        "claude": {
            "backend": "acceptance",
            "backends": {"acceptance": {
                "auth_directory": str(auth_directory) if not os.environ.get("ANTHROPIC_BASE_URL") else "",
                "base_url": os.environ.get("ANTHROPIC_BASE_URL") or None,
                "model": LIVE_MODEL,
                "provider": LIVE_PROVIDER.value,
                "auth_token_env": LIVE_AUTH_TOKEN_ENV,
            }},
        },
    }
    if preparation is not None:
        secrets = isolated_dast.root.parent / "host-secrets"
        secrets.mkdir(mode=0o700, exist_ok=True)
        sections.update(preparation=preparation, creds_path=str(secrets / "credentials.json"))
    isolated_dast.overlay_org(**sections)
    if os.environ.get("ANTHROPIC_BASE_URL"):
        _carry_acceptance(isolated_dast)
    runtime = isolated_dast.load_runtime()
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection, name="local-model-acceptance", cidrs=[], targets=[],
            policy=integrators.merge_policy({}), expires_at=None, now=runtime.now(),
            capabilities=["targets:onboard"],
        )
    worker = OnboardingWorker(runtime)
    return worker, str(owner["id"])


@contextlib.contextmanager
def recorded_corrections():
    """The refusals the runner returned to the session, gathered while it still corrects them."""
    refused = []
    correct = dast_runner.result_correction_mod.correct_in_session

    def recorded(**request):
        refused.append(request["refusal"])
        return correct(**request)

    with unittest.mock.patch.object(dast_runner.result_correction_mod, "correct_in_session", recorded):
        yield refused


def run_live_job(runtime, store, run_id, job_id, spec, redactor):
    """Drive only the selected existing job contract, using the deployed model/result/operation owners.

    A result the host sent back for correction fails here even when the correction was accepted: that turn is
    the cost a contract the model can follow does not have.
    """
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
        with recorded_corrections() as refused:
            outcome = dast_runner._run_job_session(
                runs_root=layout.runs_dir, project_root=layout.project_root, run_id=run_id,
                decision=prepared.wire_dump(), scan_cli=shutil.which("claude"), scan_run_dir=run_directory,
                spool_dir=run_directory, grace_seconds=2, poll_seconds=1, popen=subprocess.Popen, mirror_stop=False,
            )
        assert not refused, refused
        job = next(row for row in store.ledger(run_id).jobs if row.job_id == job_id)
        if job.status == "completed":
            return job
        assert job.status == "waiting", (job.status, outcome.detail)
        assert operations.next_action(store, run_id).job_id == job_id
        runner_operation.execute(store, run_id, job_id, job.claim_token, attempt=job.attempt, layout=layout)
    pytest.fail(f"{job_id} did not settle after its isolated operations")
