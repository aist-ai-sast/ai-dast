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


def test_failed_description_save_withholds_the_grant_and_recovers(publication, tmp_path):
    publisher, owner, database = publication
    task = _approve(publisher, owner, tmp_path)

    class OfflineGit:
        def admit(self, directory, *, approved_in_place):
            return None

        def save(self, directory, *, approval):
            raise OSError("Git remote unavailable")

    online = publisher.persistence
    publisher.persistence = OfflineGit()
    failed = publisher.publish(task.owner, task.id)
    assert failed.state == OnboardingState.PUBLISHING
    assert failed.publication_error == "Git remote unavailable"
    assert _access(database, owner) == []
    publisher.persistence = online
    assert publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    assert _access(database, owner) == ["example"]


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


def _git(directory, *arguments):
    return subprocess.run(["git", "-C", str(directory), *arguments], check=True, capture_output=True,
                          text=True).stdout.strip()


@pytest.fixture
def instance_checkout(publication, tmp_path):
    """The instance repository: a clone of its remote on `main`, targets under dast/targets."""
    publisher, owner, database = publication
    remote = tmp_path / "remote.git"
    _git(tmp_path, "init", "--bare", "--initial-branch", "main", str(remote))
    checkout = tmp_path / "instance"
    _git(tmp_path, "clone", str(remote), str(checkout))
    _git(checkout, "config", "user.name", "Operator")
    _git(checkout, "config", "user.email", "operator@example.test")
    (checkout / "dast" / "targets" / "kept").mkdir(parents=True)
    (checkout / "dast" / "targets" / "kept" / "target.yaml").write_text("name: kept\n")
    _git(checkout, "add", ".")
    _git(checkout, "commit", "-m", "Existing targets")
    _git(checkout, "push", "-u", "origin", "main")
    publisher.bundles = TargetBundleStore(
        tmp_path / "bundles", validate=lambda payload: [], active=checkout / "dast" / "targets", materialize=True,
    )
    publisher.persistence = GitDescriptions()
    return publisher, owner, database, remote, checkout


def test_git_publication_pushes_an_ordinary_target_beside_the_others(instance_checkout, tmp_path):
    publisher, owner, database, remote, checkout = instance_checkout
    (checkout / "notes.txt").write_text("operator work in progress\n")
    task = _approve(publisher, owner, tmp_path)
    published = publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert published.storage_receipt == f"git:{_git(remote, 'rev-parse', 'main')}"
    assert _git(remote, "ls-tree", "-r", "--name-only", "main", "dast/targets/example") == (
        "dast/targets/example/target.yaml"
    )
    saved = _git(remote, "show", "main:dast/targets/example/target.yaml")
    assert yaml.safe_load(saved)["description"] == "First"
    assert _git(remote, "log", "-1", "--format=%ae", "main") == "operator@example.test"
    assert _git(checkout, "status", "--porcelain") == "?? notes.txt"
    assert not (checkout / "dast" / "targets" / "example").is_symlink()
    assert _access(database, owner) == ["example"]


def test_git_publication_refuses_a_target_path_with_uncommitted_operator_changes(instance_checkout, tmp_path):
    publisher, owner, _database, remote, checkout = instance_checkout
    first = _approve(publisher, owner, tmp_path)
    first = publisher.publish(first.owner, first.id)
    head = _git(remote, "rev-parse", "main")
    edited = checkout / "dast" / "targets" / "example" / "target.yaml"
    edited.write_text("name: example\ndescription: operator draft\n")
    second = _approve(publisher, owner, tmp_path, description="Second", replaces=first.proposal.targets[0].revision)
    refused = publisher.publish(second.owner, second.id)
    assert refused.state == OnboardingState.FAILED
    assert "uncommitted changes" in refused.publication_error
    assert edited.read_text().endswith("operator draft\n")
    assert _git(remote, "rev-parse", "main") == head


def test_git_publication_turns_a_linked_target_into_a_committed_directory(instance_checkout, tmp_path):
    publisher, owner, _database, remote, checkout = instance_checkout
    task = _approve(publisher, owner, tmp_path)
    proposed = task.proposal.targets[0]
    manifest = read_bundle(publisher.bundles.revisions / proposed.target / proposed.revision)
    linked = TargetBundleStore(publisher.bundles.root, validate=lambda payload: [], active=publisher.bundles.active)
    linked.activate(manifest, expected_revision=None)
    pointer = checkout / "dast" / "targets" / "example"
    assert pointer.is_symlink()
    assert publisher.bundles.holds(manifest, expected_revision=None)
    publisher.persistence.admit(pointer, approved_in_place=publisher.bundles.holds(manifest, expected_revision=None))
    publisher.bundles.activate(manifest, expected_revision=None)
    publisher.persistence.save(pointer, approval=task.approved_digest)
    assert not pointer.is_symlink()
    assert publisher.bundles.holds(manifest, expected_revision=None)
    assert yaml.safe_load(_git(remote, "show", "main:dast/targets/example/target.yaml"))["description"] == "First"
    assert _git(checkout, "status", "--porcelain") == ""


def test_git_publication_replaces_a_committed_target_with_the_approved_revision(instance_checkout, tmp_path):
    publisher, owner, _database, remote, checkout = instance_checkout
    first = publisher.publish(*_owner_and_id(_approve(publisher, owner, tmp_path)))
    second = _approve(publisher, owner, tmp_path, description="Second", replaces=first.proposal.targets[0].revision)
    assert publisher.publish(second.owner, second.id).state == OnboardingState.PUBLISHED
    assert yaml.safe_load(_git(remote, "show", "main:dast/targets/example/target.yaml"))["description"] == "Second"
    assert _git(checkout, "status", "--porcelain") == ""
    assert sorted(path.name for path in (checkout / "dast" / "targets").iterdir()) == ["example", "kept"]


def test_git_publication_replaces_a_target_still_linked_from_local_storage(instance_checkout, tmp_path):
    publisher, owner, _database, remote, checkout = instance_checkout
    linked = TargetBundleStore(publisher.bundles.root, validate=lambda payload: [], active=publisher.bundles.active)
    local = OnboardingPublisher(publisher.store, linked, workspace=publisher.workspace,
                                access_connection=publisher.access_connection)
    first = local.publish(*_owner_and_id(_approve(publisher, owner, tmp_path)))
    assert (checkout / "dast" / "targets" / "example").is_symlink()
    second = _approve(publisher, owner, tmp_path, description="Second", replaces=first.proposal.targets[0].revision)
    assert publisher.publish(second.owner, second.id).state == OnboardingState.PUBLISHED
    assert not (checkout / "dast" / "targets" / "example").is_symlink()
    assert yaml.safe_load(_git(remote, "show", "main:dast/targets/example/target.yaml"))["description"] == "Second"


def test_git_publication_refuses_to_carry_the_operators_unpushed_commits(instance_checkout, tmp_path):
    publisher, owner, database, remote, checkout = instance_checkout
    (checkout / "notes.txt").write_text("local only\n")
    _git(checkout, "add", "notes.txt")
    _git(checkout, "commit", "-m", "Operator work")
    head = _git(remote, "rev-parse", "main")
    refused = publisher.publish(*_owner_and_id(_approve(publisher, owner, tmp_path)))
    assert refused.state == OnboardingState.FAILED
    assert "unpushed commits" in refused.publication_error
    assert _git(remote, "rev-parse", "main") == head
    assert _access(database, owner) == []


def test_git_publication_refuses_when_the_upstream_moved_ahead(instance_checkout, tmp_path):
    publisher, owner, database, remote, checkout = instance_checkout
    other = tmp_path / "other"
    _git(tmp_path, "clone", str(remote), str(other))
    _git(other, "-c", "user.name=Other", "-c", "user.email=other@example.test",
         "commit", "--allow-empty", "-m", "Ahead")
    _git(other, "push", "origin", "main")
    refused = publisher.publish(*_owner_and_id(_approve(publisher, owner, tmp_path)))
    assert refused.state == OnboardingState.FAILED
    assert "behind its upstream" in refused.publication_error
    assert _access(database, owner) == []


def test_an_interrupted_push_is_retried_without_a_second_commit(instance_checkout, tmp_path, monkeypatch):
    publisher, owner, database, remote, checkout = instance_checkout
    task = _approve(publisher, owner, tmp_path)
    git = GitDescriptions._git

    def offline_push(self, directory, *arguments):
        if arguments[0] == "push":
            raise OSError("description Git operation 'push' failed")
        return git(self, directory, *arguments)

    monkeypatch.setattr(GitDescriptions, "_git", offline_push)
    assert publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHING
    assert _access(database, owner) == []
    local_commit = _git(checkout, "rev-parse", "HEAD")
    monkeypatch.setattr(GitDescriptions, "_git", git)
    assert publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    assert _git(remote, "rev-parse", "main") == local_commit
    assert _access(database, owner) == ["example"]


def test_an_unpushed_publication_delays_the_next_one_instead_of_failing_it(instance_checkout, tmp_path, monkeypatch):
    publisher, owner, _database, remote, _checkout = instance_checkout
    first = _approve(publisher, owner, tmp_path, target="first")
    second = _approve(publisher, owner, tmp_path, target="second")
    git = GitDescriptions._git

    def offline_push(self, directory, *arguments):
        if arguments[0] == "push":
            raise OSError("description Git operation 'push' failed")
        return git(self, directory, *arguments)

    monkeypatch.setattr(GitDescriptions, "_git", offline_push)
    assert publisher.publish(first.owner, first.id).state == OnboardingState.PUBLISHING
    monkeypatch.setattr(GitDescriptions, "_git", git)
    waiting = publisher.publish(second.owner, second.id)
    assert waiting.state == OnboardingState.PUBLISHING
    assert "another target's unpushed publication" in waiting.publication_error
    assert publisher.publish(first.owner, first.id).state == OnboardingState.PUBLISHED
    assert publisher.publish(second.owner, second.id).state == OnboardingState.PUBLISHED
    assert _git(remote, "ls-tree", "--name-only", "main", "dast/targets/").split() == [
        "dast/targets/first", "dast/targets/kept", "dast/targets/second",
    ]


def _owner_and_id(task):
    return task.owner, task.id
