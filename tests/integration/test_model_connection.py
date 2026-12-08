"""Deployment checks use the real installed CLI and the same backend selection as jobs."""

import json
import shutil
from pathlib import Path

import pytest
from dastlib import model_acceptance
from dastlib.domain.claude_models import MODEL_ENVIRONMENT, PROVIDER_ENVIRONMENT, ClaudeSettings


@pytest.mark.parametrize("mode", [(), ("--onboarding",)], ids=["scan", "onboarding"])
def test_model_readiness_uses_the_runner_existing_home_login(isolated_dast, tmp_path, mode):
    isolated_dast.own_project()
    isolated_dast.overlay_org(claude={"backend": "native", "backends": {"native": {}}})
    for name in (*MODEL_ENVIRONMENT, *PROVIDER_ENVIRONMENT, "DAST_CLAUDE_BACKEND", "CLAUDE_CONFIG_DIR"):
        isolated_dast.env.pop(name, None)
    home = tmp_path / "runner-home"
    home.mkdir()
    (home / "native-login").write_text("logged-in")
    isolated_dast.env["HOME"] = str(home)
    cli = tmp_path / "native-cli"
    cli.write_text(
        "#!/usr/bin/python3\nfrom pathlib import Path\nimport sys\n"
        "assert sys.argv[1:] == ['auth', 'status', '--json']\n"
        "sys.exit(0 if (Path.home() / 'native-login').is_file() else 1)\n"
    )
    cli.chmod(0o755)
    result = isolated_dast.run("model-check", "--scan-cli", str(cli), *mode)
    assert json.loads(result.stdout) == {"configuration_valid": True}
    (home / "native-login").unlink()
    refused = isolated_dast.run("model-check", "--scan-cli", str(cli), *mode, check=False)
    assert refused.returncode == 1


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("claude") is None, reason="requires the live-model container's Claude CLI")
@pytest.mark.parametrize("mode", [(), ("--onboarding",)], ids=["scan", "onboarding"])
def test_model_check_requires_native_login_only_for_the_native_backend(isolated_dast, mode):
    isolated_dast.own_project()
    for name in (*MODEL_ENVIRONMENT, *PROVIDER_ENVIRONMENT, "DAST_CLAUDE_BACKEND"):
        isolated_dast.env.pop(name, None)
    isolated_dast.env["CLAUDE_CONFIG_DIR"] = str(isolated_dast.root / "unregistered-cli")
    isolated_dast.overlay_org(claude={"backend": "native", "backends": {
        "native": {},
        "local": {
            "base_url": "http://127.0.0.1:9", "model": "installation-model",
            "auth_token_env": "INSTALLATION_MODEL_TOKEN",
        },
    }})
    native = isolated_dast.run("model-check", *mode, check=False)
    assert native.returncode == 1
    assert "Claude authentication is unavailable" in native.stderr

    isolated_dast.env["DAST_CLAUDE_BACKEND"] = "local"
    isolated_dast.env["INSTALLATION_MODEL_TOKEN"] = "private-connection-check-token"
    unaccepted = isolated_dast.run("model-check", *mode, check=False)
    assert unaccepted.returncode == 1
    assert "dast model-check --acceptance" in unaccepted.stderr
    backend = ClaudeSettings.model_validate({"backends": {"local": {
        "base_url": "http://127.0.0.1:9", "model": "installation-model", "auth_token_env": "INSTALLATION_MODEL_TOKEN",
    }}}).backends["local"]
    model_acceptance.write_record(Path(isolated_dast.env["DAST_HIST"]), model_acceptance.AcceptanceRecord(
        identity=model_acceptance.BackendIdentity.of(backend),
        probes=[model_acceptance.ProbeOutcome(probe=probe, passed=True) for probe in model_acceptance.ProbeName],
    ))
    compatible = isolated_dast.run("model-check", *mode)
    assert json.loads(compatible.stdout) == {"configuration_valid": True}
    assert "private-connection-check-token" not in compatible.stdout + compatible.stderr
    del isolated_dast.env["INSTALLATION_MODEL_TOKEN"]
    missing = isolated_dast.run("model-check", *mode, check=False)
    assert missing.returncode == 1
    assert "token environment variable is unavailable" in missing.stderr
