"""The perimeter-assets CLI assembles a normalized asset list from collected inputs +
org.yaml perimeter.static_domains — the deterministic half of the S3 discovery pipeline."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import assert_engine_env_pinned, pin_engine_env

REPO_ROOT = Path(__file__).resolve().parents[2]
DAST_ENGINE = REPO_ROOT / "dast" / "engine" / "dast_engine.py"


@pytest.mark.integration
def test_perimeter_assets_merges_inputs_and_static_domains(tmp_path):
    org_yaml = tmp_path / "org.yaml"
    org_yaml.write_text("perimeter:\n  static_domains: [seed.example.com]\n", encoding="utf-8")

    (tmp_path / "domains.txt").write_text(
        "https://Portal.Example.com/login\napi.example.com\n*.cdn.example.com\nnot a domain\n",
        encoding="utf-8",
    )
    (tmp_path / "cluster.json").write_text(
        json.dumps({"nodes": [{"host": "relay.example.com"}, {"ip": "10.20.0.5"}]}),
        encoding="utf-8",
    )
    out = tmp_path / "assets.txt"

    env = pin_engine_env(os.environ.copy(), PROJ=tmp_path, ORG_CONFIG=org_yaml)
    assert_engine_env_pinned(env, tmp_path, "PROJ", "ORG_CONFIG")
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO_ROOT / "dast" / "engine"), env.get("PYTHONPATH", "")]
    ).rstrip(os.pathsep)
    proc = subprocess.run(
        [
            sys.executable, str(DAST_ENGINE), "perimeter-assets",
            "--domains-file", str(tmp_path / "domains.txt"),
            "--cluster-file", str(tmp_path / "cluster.json"),
            "--out", str(out),
        ],
        # The repository root, not `tmp_path`: every path this command takes is absolute, so the working
        # directory is incidental here — and coverage resolves its source roots and its data file against
        # it, so a spawn elsewhere is measured nowhere and its data lands where the merge cannot see it.
        cwd=REPO_ROOT, env=env, capture_output=True, text=True,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"

    assets = out.read_text(encoding="utf-8").split()
    assert assets == [
        "10.20.0.5",
        "api.example.com",
        "cdn.example.com",
        "portal.example.com",
        "relay.example.com",
        "seed.example.com",   # from org.yaml perimeter.static_domains
    ]
    merged = json.loads((tmp_path / "assets.json").read_text(encoding="utf-8"))
    assert merged["ips"] == ["10.20.0.5"]
    assert "seed.example.com" in merged["domains"]
