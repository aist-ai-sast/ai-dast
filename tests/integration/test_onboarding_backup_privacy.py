"""The real backup preserves published data without exporting private onboarding intake."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml
from dastlib.onboarding.runtime import publisher_for_runtime


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("restic") is None, reason="requires restic in the Kali test image")
def test_backup_excludes_private_intake_but_keeps_published_targets_and_reports(isolated_dast):
    isolated_dast.own_project()
    isolated_dast.env["DAST_OPERATOR_WORKSPACE"] = str(isolated_dast.history_dir / "operator")
    isolated_dast.run("init")
    runtime = isolated_dast.load_runtime()
    private = Path(runtime.layout.onboarding_dir)
    intake = private / "pending" / "resources" / "attachment.bin"
    intake.parent.mkdir(parents=True)
    intake.write_text("private-credential-upload-before-import")
    draft = isolated_dast.root / "draft"
    draft.mkdir()
    (draft / "target.yaml").write_text(yaml.safe_dump({
        "name": "public-api", "description": "Reviewed public API",
        "component_type": "api-backend", "product_family": "example", "scenario_type": "blackbox",
        "environments": {"default_tier": "test", "test": {
            "addresses": {"api": "https://example.test"}, "rules": "full"}},
        "assets": [{"id": "api", "required_checks": [{"id": "PUBLIC", "skill": "auth", "scope": "public endpoints"}]}],
    }))
    bundles = publisher_for_runtime(runtime).bundles
    host_state = Path(runtime.layout.onboarding_host_dir) / "preparation" / "secrets.json"
    host_state.parent.mkdir(parents=True)
    host_state.write_text("private-preparation-credentials")
    run_preparation = Path(runtime.layout.preparation_dir) / "operation" / "secrets.json"
    run_preparation.parent.mkdir(parents=True)
    run_preparation.write_text("private-run-preparation-credentials")
    manifest = bundles.prepare(draft)
    published = bundles.activate(manifest, expected_revision=None) / "target.yaml"
    report = isolated_dast.reports_dir / "onboarding" / "report.txt"
    report.parent.mkdir(parents=True)
    report.write_text("public report whose target is named onboarding")
    password = isolated_dast.root / "backup-password"
    password.write_text("local-test-repository-password")
    password.chmod(0o600)
    repository = isolated_dast.root / "backup-repository"
    isolated_dast.env.update({
        "DAST_BACKUP_REPO": str(repository),
        "DAST_BACKUP_PASSWORD_FILE": str(password),
        "DAST_BACKUP_TRANSPORT_ARGS": "",
        "DAST_BACKUP_TRANSPORT_TIMEOUT": "",
    })
    env = {**os.environ, "RESTIC_REPOSITORY": str(repository), "RESTIC_PASSWORD_FILE": str(password)}

    def restic(*args):
        return subprocess.run(["restic", *args], env=env, capture_output=True, text=True)

    initialized = restic("init")
    assert initialized.returncode == 0, initialized.stderr
    # The host runner must not require access to another writer's private intake just to back up runs.
    private.chmod(0)
    try:
        isolated_dast.run("sync")
    finally:
        private.chmod(0o700)
    for source in (published, report):
        restored = restic("dump", "latest", str(source))
        assert restored.returncode == 0, restored.stderr
        assert restored.stdout == source.read_text()
    for excluded in (intake, host_state, run_preparation):
        absent = restic("dump", "latest", str(excluded))
        assert absent.returncode != 0
        assert excluded.read_text() not in absent.stdout + absent.stderr
