"""Approved versions survive publication retries without crossing integration ownership."""

import json
import sqlite3
import subprocess
from pathlib import Path

import pytest
import yaml
from dastlib import kernel
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingProposal, OnboardingState, ProposedTarget
from dastlib.gateway import integrators
from dastlib.gateway.onboarding_descriptor import task_document
from dastlib.onboarding.git_descriptions import GitDescriptions
from dastlib.onboarding.publication import OnboardingPublisher
from dastlib.onboarding.store import OnboardingStore
from dastlib.registry.target_bundles import TargetBundleStore, read_bundle
from dastlib.secret_scrub import ProjectRedactor
from dastlib.store import db_schema


@pytest.fixture
def publication(tmp_path):
    database = tmp_path / "access.sqlite"
    with sqlite3.connect(database) as connection:
        db_schema.apply_schema(connection, project_root=str(Path(__file__).resolve().parents[2]))
        owner, _token, _changed = integrators.ensure(
            connection, name="aist", cidrs=["127.0.0.1/32"], targets=[], policy=integrators.merge_policy({}),
            expires_at=None, now="2026-11-27T10:00:00Z", capabilities=["targets:onboard"],
        )
    store = OnboardingStore(tmp_path / "control.sqlite", redactor=ProjectRedactor([], []))
    bundles = TargetBundleStore(tmp_path / "targets", validate=lambda payload: [])
    publisher = OnboardingPublisher(
        store, bundles, workspace=tmp_path / "private", access_connection=lambda: sqlite3.connect(database),
    )
    return publisher, owner, database


def _approve(publisher, owner, tmp_path, *, description="First", replaces=None, target="example"):
    draft = tmp_path / "draft"
    draft.mkdir(exist_ok=True)
    (draft / "target.yaml").write_text(yaml.safe_dump({"name": target, "description": description}))
    manifest = publisher.bundles.prepare(draft)
    task = publisher.store.create(str(owner["id"]), f"create-{description}-{target}", OnboardingInput(
        target_url="https://example.test", prompt="Investigate authentication and explain floor checks",
    ))
    task = publisher.store.finish(publisher.store.claim(lease_seconds=30), message="Ready", proposal=OnboardingProposal(
        summary=description, review={}, targets=(ProposedTarget(target=target, revision=manifest.revision,
                                                             replaces_revision=replaces),),
    ))
    return publisher.store.approve(task.owner, task.id, f"approve-{task.id}", expected_revision=task.revision,
                                   proposal_digest=task.proposal_digest)


def _access(database, owner):
    with sqlite3.connect(database) as connection:
        return integrators.get_by_public_id(connection, owner["token_public_id"])["allowed_targets"]


def test_local_publication_activates_exact_version_and_grants_catalog_access(publication, tmp_path):
    publisher, owner, database = publication
    task = _approve(publisher, owner, tmp_path)
    assert not publisher.bundles.active.exists()
    assert _access(database, owner) == []
    published = publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert published.storage_receipt.startswith("local:")
    assert read_bundle(publisher.bundles.active / "example").revision == task.proposal.targets[0].revision
    assert _access(database, owner) == ["example"]
    assert publisher.publish(task.owner, task.id) == published
    assert publisher.pending() == []


@pytest.mark.parametrize(("category", "configuration"), [
    ("floor", {"id": "AUTHN", "skill": "auth", "scope": "session identity", "repository": "api"}),
    ("explore", {"skill": "auth", "scope": "account flows"}),
])
def test_saved_proposal_approval_survives_canonical_check_storage(publication, tmp_path, category, configuration):
    publisher, owner, _database = publication
    task = _approve(publisher, owner, tmp_path)
    legacy = task.model_dump(mode="json")
    legacy["proposal"]["checks"] = [{
        "target": "example", "category": category,
        "id": configuration.get("id", ""), "skill": configuration["skill"],
        "scope": configuration.get("scope", ""), "configuration": configuration,
    }]
    approved = kernel.canonical_digest(legacy["proposal"])
    legacy["proposal_digest"] = legacy["approved_digest"] = approved
    with sqlite3.connect(publisher.store.database) as connection:
        connection.execute("UPDATE onboarding_tasks SET document=? WHERE id=?", (json.dumps(legacy), task.id))
    published = publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert published.approved_digest == approved
    row, = task_document(published).data["checks"]
    assert row["id"] == configuration.get("id", "") and row["skill"] == configuration["skill"]
    assert row["configuration"] == {key: value for key, value in configuration.items()
                                     if key not in {"id", "skill", "scope"}}
    with sqlite3.connect(publisher.store.database) as connection:
        document, = connection.execute("SELECT document FROM onboarding_tasks WHERE id=?", (task.id,)).fetchone()
    saved, = json.loads(document)["proposal"]["checks"]
    assert saved == {"target": "example", "category": category, "configuration": configuration}


def test_failed_git_save_preserves_previous_active_version_and_recovers(publication, tmp_path):
    publisher, owner, _database = publication
    first = _approve(publisher, owner, tmp_path)
    first = publisher.publish(first.owner, first.id)
    second = _approve(publisher, owner, tmp_path, description="Second", replaces=first.proposal.targets[0].revision)

    class OfflineGit:
        def save(self, task, bundles):
            raise OSError("Git remote unavailable")

    online = publisher.persistence
    publisher.persistence = OfflineGit()
    failed = publisher.publish(second.owner, second.id)
    assert failed.state == OnboardingState.PUBLISHING
    assert failed.publication_error == "Git remote unavailable"
    assert read_bundle(publisher.bundles.active / "example").revision == first.proposal.targets[0].revision
    publisher.persistence = online
    assert publisher.publish(second.owner, second.id).state == OnboardingState.PUBLISHED
    assert read_bundle(publisher.bundles.active / "example").revision == second.proposal.targets[0].revision


def test_process_loss_after_activation_recovers_grant_and_receipt(publication, tmp_path, monkeypatch):
    publisher, owner, database = publication
    task = _approve(publisher, owner, tmp_path)
    activate = publisher.bundles.activate

    def crash_after_activation(*args, **kwargs):
        activate(*args, **kwargs)
        raise SystemExit("worker terminated before grant")

    monkeypatch.setattr(publisher.bundles, "activate", crash_after_activation)
    with pytest.raises(SystemExit):
        publisher.publish(task.owner, task.id)
    assert _access(database, owner) == []
    assert publisher.store.get(task.owner, task.id).state == OnboardingState.PUBLISHING
    monkeypatch.setattr(publisher.bundles, "activate", activate)
    restarted = OnboardingPublisher(
        publisher.store, publisher.bundles, workspace=publisher.workspace,
        access_connection=publisher.access_connection,
    )
    assert restarted.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    assert _access(database, owner) == ["example"]


def test_another_integration_cannot_adopt_or_replace_owned_target(publication, tmp_path):
    publisher, owner, database = publication
    task = _approve(publisher, owner, tmp_path)
    publisher.publish(task.owner, task.id)
    with sqlite3.connect(database) as connection:
        other, _token, _changed = integrators.ensure(
            connection, name="other", cidrs=[], targets=["example"], policy=integrators.merge_policy({}),
            expires_at=None, now="2026-11-27T10:00:00Z", capabilities=["targets:onboard"],
        )
    second = _approve(publisher, other, tmp_path, description="Replacement", replaces=task.proposal.targets[0].revision)
    refused = publisher.publish(second.owner, second.id)
    assert "another integration" in refused.publication_error
    assert refused.state == OnboardingState.FAILED
    resumed = publisher.store.add_message(refused.owner, refused.id, "change-name", expected_revision=refused.revision,
                                         body="Use a different target name owned by this integration")
    assert resumed.state == OnboardingState.QUEUED
    assert resumed.proposal is None
    assert read_bundle(publisher.bundles.active / "example").revision == task.proposal.targets[0].revision


def test_revocation_before_publication_prevents_activation(publication, tmp_path):
    publisher, owner, database = publication
    task = _approve(publisher, owner, tmp_path)
    with sqlite3.connect(database) as connection:
        integrators.update(connection, owner["token_public_id"], capabilities=[], now="2026-11-27T10:00:01Z")
    result = publisher.publish(task.owner, task.id)
    assert "not authorized" in result.publication_error
    assert not publisher.bundles.active.exists()
    assert _access(database, owner) == []

    with sqlite3.connect(database) as connection:
        integrators.update(connection, owner["token_public_id"], capabilities=["targets:onboard"],
                           now="2026-11-27T10:00:02Z")
    approved = publisher.store.approve(task.owner, task.id, "retry-approval", expected_revision=result.revision,
                                       proposal_digest=result.proposal_digest)
    assert publisher.publish(approved.owner, approved.id).state == OnboardingState.PUBLISHED


def test_identical_unowned_existing_target_requires_explicit_replacement(publication, tmp_path):
    publisher, owner, _database = publication
    task = _approve(publisher, owner, tmp_path)
    target = task.proposal.targets[0]
    publisher.bundles.activate(read_bundle(publisher.bundles.revisions / target.target / target.revision),
                               expected_revision=None)
    result = publisher.publish(task.owner, task.id)
    assert "explicit replacement" in result.publication_error


def test_git_save_pushes_approved_files_once_before_activation(publication, tmp_path):
    publisher, owner, _database = publication
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(remote)], check=True, capture_output=True)
    publisher.persistence = GitDescriptions(
        str(remote), "main", "DAST test", "dast@example.test", tmp_path / "git-work",
    )
    task = _approve(publisher, owner, tmp_path)
    first = publisher.persistence.save(task, publisher.bundles)
    assert not publisher.bundles.active.exists()
    assert publisher.persistence.save(task, publisher.bundles) == first
    published = publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert published.storage_receipt == first
    proposed = task.proposal.targets[0]
    saved = subprocess.run([
        "git", "--git-dir", str(remote), "show", f"main:target-revisions/example/{proposed.revision}/target.yaml",
    ], check=True, capture_output=True, text=True).stdout
    assert yaml.safe_load(saved)["description"] == "First"
    assert not list((tmp_path / "git-work").iterdir())
