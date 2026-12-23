"""Credential preparation preserves other accounts and keeps secret values out of CLI output."""

import json
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml
from dastlib import credentials_store, secret_scrub
from dastlib.credentials_store import (
    CredentialChanges,
    CredentialConflict,
    CredentialsUnavailable,
    apply_credentials,
    load_credentials_store,
)

from tests.conftest import DAST_ENGINE_SCRIPT


def test_concurrent_preparation_preserves_accounts_and_refuses_stale_rotation(tmp_path, monkeypatch):
    path = tmp_path / "credentials.json"
    held = {"existing@shared": {"password": "original"}, "_note": "retain operator metadata"}
    path.write_text(json.dumps(held))
    read = credentials_store._read_for_update

    def slow_read(path):
        payload = read(path)
        time.sleep(0.05)  # Expose the read/modify/write race while another writer is ready.
        return payload

    monkeypatch.setattr(credentials_store, "_read_for_update", slow_read)
    barrier = threading.Barrier(2)

    def write(updates, expected=None):
        barrier.wait(timeout=5)
        try:
            return apply_credentials(path, CredentialChanges(updates=updates, expected=expected or {}))
        except CredentialConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        creates = [pool.submit(write, {ref: {"password": ref}}) for ref in ("first@test", "second@test")]
        assert [future.result(timeout=5) for future in creates] == [1, 1]
        expected = {"existing@shared": held["existing@shared"]}
        rotations = [pool.submit(write, {"existing@shared": {"password": value}}, expected)
                     for value in ("rotated-a", "rotated-b")]
        assert sorted(str(future.result(timeout=5)) for future in rotations) == ["1", "conflict"]
    records = load_credentials_store(path)
    assert set(records) == {*held, "first@test", "second@test"}
    assert records["_note"] == held["_note"]
    assert records["existing@shared"]["password"] in {"rotated-a", "rotated-b"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_collision_or_invalid_store_does_not_partially_replace_credentials(tmp_path):
    path = tmp_path / "credentials.json"
    original = {"shared@test": {"password": "keep-this"}}
    path.write_text(json.dumps(original))
    with pytest.raises(CredentialConflict):
        apply_credentials(path, CredentialChanges(updates={
            "new@test": {"password": "new"}, "shared@test": {"password": "do-not-replace"},
        }))
    assert load_credentials_store(path) == original
    path.write_text('{"broken": "preserve-this-secret"')
    with pytest.raises(CredentialsUnavailable):
        apply_credentials(path, CredentialChanges(updates={"new@test": {"token": "new-token"}}))
    assert path.read_text() == '{"broken": "preserve-this-secret"'


def test_configured_symlink_remains_usable_and_identical_create_is_idempotent(tmp_path):
    actual = tmp_path / "actual.json"
    configured = tmp_path / "configured.json"
    configured.symlink_to(actual)
    changes = CredentialChanges(updates={"member@test": {"password": "synthetic-password"}})
    assert apply_credentials(configured, changes) == 1
    assert apply_credentials(configured, changes) == 0
    assert configured.is_symlink()
    assert load_credentials_store(configured) == changes.updates


def test_existing_session_redacts_created_and_rotated_credentials_before_its_next_output(tmp_path, monkeypatch):
    path = tmp_path / "credentials.json"
    monkeypatch.setattr(secret_scrub, "credential_store_path", lambda _project: str(path))
    redactor = secret_scrub.project_redactor(str(tmp_path), str(tmp_path / "absent.db"))
    assert redactor("ordinary evidence") == "ordinary evidence"
    first = {"member@test": {"password": "synthetic-original-password"}}
    apply_credentials(path, CredentialChanges(updates=first))
    assert "synthetic-original-password" not in redactor(first["member@test"]["password"])
    replacement = {"member@test": {"password": "synthetic-rotated-password"}}
    apply_credentials(path, CredentialChanges(updates=replacement, expected=first))
    output = redactor.payload({"old": first["member@test"]["password"], "new": replacement["member@test"]["password"]})
    assert "synthetic-" not in json.dumps(output)
    path.unlink()
    assert "synthetic-original-password" not in redactor(first["member@test"]["password"])
    assert redactor.status == secret_scrub.RedactionStatus.UNAVAILABLE


def test_host_cli_uses_configured_store_and_never_echoes_secret_input(isolated_dast, tmp_path):
    path = tmp_path / "credentials.json"
    org = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    org["creds_path"] = str(path)
    org_path = tmp_path / "org.yaml"
    org_path.write_text(yaml.safe_dump(org))
    env = {**isolated_dast.env, "DAST_ORG_CONFIG": str(org_path)}
    secret = 'synthetic-secret-with-"quotes"-and-\nnewline-и-юникод'

    def invoke(body):
        completed = subprocess.run(
            [sys.executable, str(DAST_ENGINE_SCRIPT), "credentials", "apply"],
            input=body, text=True, capture_output=True, env=env, check=False,
        )
        assert "synthetic-secret" not in completed.stdout + completed.stderr
        return completed

    payload = {"updates": {"member@test": {"password": secret, "mailbox_password": "synthetic-mailbox"}}}
    created = invoke(json.dumps(payload))
    assert created.returncode == 0, created.stderr
    assert json.loads(created.stdout) == {"changed": 1}
    assert load_credentials_store(path) == payload["updates"]
    conflict = invoke(json.dumps({"updates": {"member@test": {"password": "synthetic-secret-replacement"}}}))
    assert conflict.returncode == 3
    assert json.loads(conflict.stderr) == {"error": "credential_conflict"}
    assert load_credentials_store(path) == payload["updates"]
    invalid = invoke(json.dumps({"updates": {"member@test": secret}}))
    assert invalid.returncode == 2
    assert json.loads(invalid.stderr) == {"error": "invalid_credential_input"}


def test_a_removed_account_frees_its_key_once_and_its_secret_stays_redacted(tmp_path):
    """The next run provisions under the same key with a plain create, while a report still quoting the old
    secret is redacted. A close that runs again leaves the newer account alone."""
    path = tmp_path / "credentials.json"
    path.write_text(json.dumps({"viewer@test": {"email": "v@example.test", "secret": "first-secret"}}))

    assert credentials_store.retire_credentials(path, ("viewer@test", "never-stored"), run_id="run-1") == 1
    assert credentials_store.absent_credentials(["viewer@test"], path)[0] == ("viewer@test",)
    apply_credentials(path, CredentialChanges(updates={"viewer@test": {"secret": "second-secret"}}))
    assert credentials_store.retire_credentials(path, ("viewer@test",), run_id="run-1") == 0

    assert load_credentials_store(path)["viewer@test"] == {"secret": "second-secret"}
    assert {value for value, _ref in secret_scrub.load_credential_secrets(path)} == {"first-secret", "second-secret"}


@pytest.mark.parametrize(("content", "reason"), [
    ("{", "cannot be read"), (json.dumps({"other": {"secret": "s"}}), "holds no record for viewer@test"),
], ids=["unreadable-store", "absent-record"])
def test_a_missing_record_and_an_unreadable_store_are_refused_as_what_they_are(tmp_path, content, reason):
    """Told that an account is missing, a person creates it again; the fault may be the store itself."""
    path = tmp_path / "credentials.json"
    path.write_text(content)

    with pytest.raises(credentials_store.CredentialsUnavailable, match=reason):
        credentials_store.stored_records(["viewer@test"], path)


def test_a_recipe_that_needs_no_account_runs_before_the_store_exists(tmp_path):
    """The first registration is such a recipe, and saving its account is what creates the store."""
    assert credentials_store.stored_records((), tmp_path / "credentials.json") == {}
