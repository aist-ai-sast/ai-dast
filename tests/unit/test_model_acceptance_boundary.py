"""Acceptance of a backend behind the real session boundary, which the other acceptance cases replace."""

import argparse
import sys
from pathlib import Path

import pytest
from dastlib.cli import model_commands

from tests.conftest import needs_session_sandbox
from tests.unit.test_model_acceptance import _CLIENT, LOCAL, served_model  # noqa: F401 — a fixture of these cases


@pytest.fixture
def tmp_path(host_path):
    """Outside /tmp: a probe session has a private one, and a real instance does not live there."""
    return host_path


@needs_session_sandbox
def test_a_backend_is_accepted_by_probes_that_run_as_its_sessions_will(isolated_dast, tmp_path, monkeypatch):
    isolated_dast.own_project()
    isolated_dast.overlay_org(claude=LOCAL["claude"])
    isolated_dast.export_env(monkeypatch)
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    runtime = isolated_dast.load_runtime()
    staged = Path(runtime.layout.preparation_dir) / "staged-secret"
    staged.parent.mkdir(parents=True, exist_ok=True)
    staged.write_text("secret")
    seen = tmp_path / "seen"
    client = tmp_path / "claude"
    # The version question is asked outside any session.
    client.write_text(f"#!{sys.executable}\nimport os, sys\nif '--version' not in sys.argv: open({str(seen)!r}, 'a')"
                      f".write(f'{{os.access({str(staged)!r}, os.R_OK)}}\\n')\n{_CLIENT}")
    client.chmod(0o755)

    check = argparse.Namespace(scan_cli=str(client), onboarding=False, acceptance=True)
    assert model_commands.run_model_check(check, runtime) == 0
    assert set(seen.read_text().split()) == {"False"}
