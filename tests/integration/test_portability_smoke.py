"""Portability invariant: the engine runs a target from an organization that has NONE of the
machinery this repository grew up with — no source repos, no AWS profile, no source_pin, no
tracker, schema_urls disabled — end to end (validate -> snapshot -> plan -> check -> reindex ->
report), fully offline.

This is the machine proof for WS1 of the portability roadmap — the work that moved every
organisation-specific fact out of the engine and into config. If it passes, a fresh organization
can drive the engine with only a target.yaml. It uses a synthetic target in a throwaway project
dir so it never touches the committed target specs.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import TEST_ORG_CONFIG, assert_engine_env_pinned, pin_engine_env

REPO_ROOT = Path(__file__).resolve().parents[2]
DAST_ENGINE = REPO_ROOT / "dast" / "engine" / "dast_engine.py"

# A generic web target with zero coupling to this repository's own organization: no
# `sources`/`repos`, no `aws_profile` on the tier, no `source_pin`, and `schema_urls: {}` to override
# the organisation-level default in dast/config/org.yaml, which is where the OpenAPI URLs the snapshot
# phase would otherwise fetch are declared. This is the shape a new organization would author.
SYNTHETIC_TARGET = """\
name: acme-web
description: Synthetic web target for the portability smoke. No source, no build, no AWS, no tracker.
component_type: spa-frontend
product_family: acme
environments:
  default_tier: prod
  prod: {host: "https://acme.example.test", rules: read-only}
auth:
  methods:
    - {id: form-login, type: form}
  accounts:
    - {ref: acme-user, role: "standard user"}
schema_urls: {}
required_checks:
  - {id: AUTHN, skill: auth, scope: "login/session handling"}
  - {id: AUTHZ, skill: idor, scope: "object access across users"}
explore:
  - {skill: xss, scope: "reflected/stored in app inputs"}
  - {skill: open-redirect, scope: "redirect parameters"}
history: {last_image: null, last_commit: null}
notes: |
  Standalone fixture with no source repositories, AWS profiles or source pin;
  schema_urls are disabled.
"""


@pytest.fixture
def synthetic_org(tmp_path):
    """A throwaway product checkout rooted at tmp_path holding one foreign-organization target.

    Engine-owned assets (sql/, dast/report-templates/, the check library) currently resolve relative
    to the project root, so a faithful fresh-org install ships them alongside the workspace. We copy
    exactly those product assets and add a single target — none of this repository's own specs or
    config.
    """
    # Product assets that the engine resolves from the project root.
    shutil.copytree(REPO_ROOT / "sql", tmp_path / "sql")
    shutil.copytree(REPO_ROOT / "dast" / "report-templates", tmp_path / "dast" / "report-templates")
    # The check library. A target's `skill:` names a file here, and spec validation, plan build and
    # packet build all resolve it the same way — so an install without it can validate a spec whose
    # every row is unrunnable. Copied rather than stubbed: the point of this test is a faithful
    # fresh-org install, and a fresh org ships the checks.
    shutil.copytree(
        REPO_ROOT / ".claude" / "commands" / "checks", tmp_path / ".claude" / "commands" / "checks")

    target_dir = tmp_path / "dast" / "targets" / "acme-web"
    target_dir.mkdir(parents=True)
    (target_dir / "target.yaml").write_text(SYNTHETIC_TARGET, encoding="utf-8")

    runtime = tmp_path / "dast" / "runtime"
    (runtime / "runs").mkdir(parents=True)
    (runtime / "reports").mkdir(parents=True)

    env = pin_engine_env(
        os.environ.copy(),
        PROJ=tmp_path,
        HIST=runtime,
        DB=runtime / "history.db",
        REPORTS=runtime / "reports",
        REQUIRE_DURABLE="0",  # no rclone remote in the smoke
        # For the reason `tests/fixtures/org.yaml`'s header states: this env is built from
        # `os.environ.copy()`, so an unpinned organisation is whatever the box exports.
        ORG_CONFIG=TEST_ORG_CONFIG,
    )
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "dast" / "engine"), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)
    assert_engine_env_pinned(env, tmp_path, "PROJ", "HIST", "DB", "REPORTS")
    return tmp_path, runtime, env


def _run(env, project, *args, check=True):
    proc = subprocess.run(
        [sys.executable, str(DAST_ENGINE), *args],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"dast_engine {' '.join(args)} failed (exit {proc.returncode})\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


@pytest.mark.integration
def test_engine_runs_a_standalone_target_end_to_end(synthetic_org):
    project, runtime, env = synthetic_org

    def run(*args, check=True):
        return _run(env, project, *args, check=check)

    run("init")

    # The spec resolves using only this installation's configuration.
    validate = run("targets", "validate", "acme-web")
    assert "acme-web" in (validate.stdout + validate.stderr)
    run("targets", "show", "acme-web")

    # Snapshot with no hosts so the run touches zero network (no source repos to
    # git-read, no aws_profile to query, schema_urls disabled).
    run(
        "snapshot",
        "--type", "light",
        "--stand", "acme",
        "--target", "acme-web",
        "--tier", "prod",
        "--env-rules", "read-only",
        "--hosts", "",
    )

    run_id = (runtime / ".current_run").read_text(encoding="utf-8").strip()
    assert run_id.endswith("acme-web")

    snapshot_dir = runtime / "runs" / run_id / "snapshot"

    # This installation declares no source repositories.
    source_heads = json.loads((snapshot_dir / "source-heads.json").read_text(encoding="utf-8"))
    assert source_heads == {}

    resolved = json.loads((snapshot_dir / "resolved-target.json").read_text(encoding="utf-8"))
    assert resolved["target_name"] == "acme-web"
    assert resolved["tier"] == "prod"
    assert resolved["env_rules"] == "read-only"

    # No AWS context resolved (the tier declares no aws_profile).
    target_context = json.loads((snapshot_dir / "target-context.json").read_text(encoding="utf-8"))
    assert not target_context.get("environment", {}).get("aws_profile")

    # Plan builds the floor from the spec, a verdict records, and the report renders.
    run("plan-build", run_id)
    run(
        "check",
        "--run-id", run_id,
        "--target", "https://acme.example.test",
        "--item", "AUTHN: login/session handling",
        "--check-id", "AUTHN",
        "--status", "safe",
        "--reasoning", "portability smoke: auth surface exercised, no defect",
    )
    run("reindex")
    run("report", run_id)

    report_dir = runtime / "reports" / "_runs" / run_id
    assert (report_dir / "index.html").exists()
    run_json = json.loads((report_dir / "run.json").read_text(encoding="utf-8"))
    assert run_json["run_id"] == run_id
