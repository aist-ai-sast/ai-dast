"""The scaffold command writes a target skeleton without overwriting existing work."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import TEST_ORG_CONFIG, assert_engine_env_pinned, pin_engine_env

REPO_ROOT = Path(__file__).resolve().parents[2]
DAST_ENGINE = REPO_ROOT / "dast" / "engine" / "dast_engine.py"


@pytest.mark.integration
def test_scaffold_requires_completion_and_refuses_overwrite(tmp_path):
    (tmp_path / "dast" / "targets").mkdir(parents=True)
    # `ORG_CONFIG` pinned for the reason `tests/fixtures/org.yaml`'s header states: built from
    # `os.environ.copy()`, an unpinned one is whatever the box exports — the operating organisation's
    # file, naming its live credentials store and relay. Outside the containment assertion because the
    # suite's organisation lives in the checkout rather than in this workspace.
    env = pin_engine_env(os.environ.copy(), PROJ=tmp_path, ORG_CONFIG=TEST_ORG_CONFIG)
    assert_engine_env_pinned(env, tmp_path, "PROJ")
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "dast" / "engine"), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)

    def run(*args):
        # Keep repository-relative configuration stable while DAST_PROJ selects the isolated target tree.
        return subprocess.run(
            [sys.executable, str(DAST_ENGINE), "targets", *args],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True,
        )

    scaffold = run("scaffold", "acme-api", "--component-type", "api-backend", "--scenario", "blackbox")
    assert scaffold.returncode == 0, f"{scaffold.stdout}\n{scaffold.stderr}"
    spec_file = tmp_path / "dast" / "targets" / "acme-api" / "target.yaml"
    assert spec_file.exists()

    # Security checks come from onboarding judgement, so the unfinished black-box skeleton is rejected.
    validate = run("validate", "acme-api")
    assert validate.returncode == 1
    assert "required_checks" in (validate.stdout + validate.stderr)

    # It refuses to clobber an existing spec without --force.
    again = run("scaffold", "acme-api", "--component-type", "api-backend")
    assert again.returncode == 1
    assert "already exists" in (again.stdout + again.stderr)
