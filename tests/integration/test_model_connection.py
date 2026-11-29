"""Deployment checks use the real installed CLI and the same backend selection as jobs."""

import json
import shutil
from pathlib import Path

import pytest
import yaml
from dastlib.domain.claude_models import MODEL_ENVIRONMENT, PROVIDER_ENVIRONMENT


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("claude") is None, reason="requires the live-model container's Claude CLI")
@pytest.mark.parametrize("mode", [(), ("--onboarding",)], ids=["scan", "onboarding"])
def test_model_check_requires_native_login_only_for_the_native_backend(isolated_dast, mode):
    isolated_dast.own_project()
    for name in (*MODEL_ENVIRONMENT, *PROVIDER_ENVIRONMENT, "DAST_CLAUDE_BACKEND"):
        isolated_dast.env.pop(name, None)
    isolated_dast.env["CLAUDE_CONFIG_DIR"] = str(isolated_dast.root / "unregistered-cli")
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["claude"] = {"backend": "native", "backends": {
        "native": {},
        "local": {
            "base_url": "http://127.0.0.1:9", "model": "installation-model",
            "auth_token_env": "INSTALLATION_MODEL_TOKEN",
        },
    }}
    config_path = isolated_dast.root / "model-org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    native = isolated_dast.run("model-check", *mode, check=False)
    assert native.returncode == 1
    assert "Claude authentication is unavailable" in native.stderr

    isolated_dast.env["DAST_CLAUDE_BACKEND"] = "local"
    isolated_dast.env["INSTALLATION_MODEL_TOKEN"] = "private-connection-check-token"
    compatible = isolated_dast.run("model-check", *mode)
    assert json.loads(compatible.stdout) == {"configuration_valid": True}
    assert "private-connection-check-token" not in compatible.stdout + compatible.stderr
    del isolated_dast.env["INSTALLATION_MODEL_TOKEN"]
    missing = isolated_dast.run("model-check", *mode, check=False)
    assert missing.returncode == 1
    assert "token environment variable is unavailable" in missing.stderr
