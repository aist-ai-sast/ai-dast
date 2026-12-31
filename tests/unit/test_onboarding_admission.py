"""One judgement of a draft: its session hears every refusal, and it replaces only what it was made from."""

import io
import json
import os
import shutil
import sqlite3
import zipfile
from pathlib import Path

import pytest
import yaml
from dastlib import kernel
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState, TargetKind
from dastlib.domain.onboarding_resources import ResourceUploadCommand, ResourceUploadInput
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.research_models import parse_research_result
from dastlib.onboarding.research_session import CLAIM_ENVIRONMENT, REFUSAL_FILE
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.store import turn_workspace
from dastlib.registry.target_bundles import BundleInvalid
from dastlib.workflow.agent_result_models import AgentResultInvalid

from tests.helpers.git_targets import git, push_all, track
from tests.helpers.onboarding_targets import (
    onboarding_document,
    onboarding_integrator,
    public_api_target,
    write_proposal_text,
)


def _hand_in(**draft):
    return {"result": {
        "decision": "propose", "message": "Review the public surface",
        "drafts": [{"target": "shop", "binding": {"parameters": {}}, **draft}],
    }}


class Research:
    """One integrator's claimed task and the drafts it writes."""

    def __init__(
        self, isolated_dast, *, name="research", targets=("shop",), provenance="", request_id="create", **request,
    ):
        self.workspace = isolated_dast
        runtime = isolated_dast.load_runtime()
        self.admission = ProposalAdmission(runtime, publisher_for_runtime(runtime))
        self.store = self.admission.store
        owner = onboarding_integrator(runtime, name=name, targets=targets)
        self.task = self.store.create(owner, request_id, OnboardingInput(target_url="https://example.test", **request))
        self.draft = self.admission.drafts_directory(self.task) / "shop"
        write_proposal_text(self.draft.parent)
        if provenance:
            content = io.BytesIO()
            with zipfile.ZipFile(content, "w") as archive:
                archive.writestr("app.py", "TITLE = 'Shop'\n")
            content.seek(0)
            self.archive, _task = ResourceStore(self.store).attach(owner, self.task.id, ResourceUploadCommand(
                request_id="source", expected_revision=self.task.revision,
                values=ResourceUploadInput(name="app.zip", kind="source", provenance=provenance)), content)
        self.resume()

    def resume(self):
        self.claim = self.store.claim(lease_seconds=600)
        self.task = self.store.held_task(self.claim)
        turn_workspace(self.admission.runtime.layout, self.task, self.claim).mkdir(parents=True)

    def write(self, target, **files):
        self.draft.mkdir(exist_ok=True)
        (self.draft / "target.yaml").write_text(yaml.safe_dump(target))
        for name, content in files.items():
            (self.draft / name).write_bytes(content)
        write_proposal_text(self.draft.parent)

    def admit(self, *, redact=lambda text: text, **draft):
        result = parse_research_result(_hand_in(**draft), create_binding=True)
        return self.admission.admit(self.claim, result, redact=redact)

    def publish(self, proposal):
        ready = self.store.finish(self.claim, message="Review", proposal=proposal)
        self.store.approve(ready.owner, ready.id, f"approve-{ready.revision}", expected_revision=ready.revision,
                           proposal_digest=ready.proposal_digest)
        return publisher_for_runtime(self.admission.runtime).publish(ready.owner, ready.id)

    def run(self, *command, stdin=None):
        self.workspace.env[CLAIM_ENVIRONMENT] = self.claim.model_dump_json()
        answer = self.workspace.run("onboarding", *command, stdin=stdin, check=False)
        if command[0] == "start-draft":
            write_proposal_text(self.draft.parent)
        return answer

    def hook(self):
        answer = self.run("check-hand-in", stdin=json.dumps({
            "hook_event_name": "PreToolUse", "tool_name": "StructuredOutput", "tool_input": _hand_in(),
        }))
        assert answer.returncode == 0, answer.stderr
        return json.loads(answer.stdout)["hookSpecificOutput"] if answer.stdout.strip() else {}


@pytest.fixture
def research(isolated_dast):
    isolated_dast.own_project()
    return Research(isolated_dast)


@pytest.fixture
def git_storage(isolated_dast):
    """The instance keeps its targets in a repository and publishes by committing and pushing them."""
    targets = isolated_dast.own_project()
    track(targets, isolated_dast.root / "remote.git")
    isolated_dast.overlay_org(target_publication={"storage": "git"})
    return targets


def test_the_hand_in_hears_every_refusal_at_once_and_passes_after_the_files_are_edited(research):
    broken = public_api_target(
        "shop",
        tracker={"queries": [{"id": "q", "purposes": ["dedup"], "jql": "project = X", "require_asset_match": False}]},
        auth={"accounts": [{"ref": "buyer", "role": "customer", "required": True, "credential_ref": "nobody"}]},
    )
    broken["assets"][0]["required_checks"][0]["skill"] = "no-such-check"
    research.write(broken, **{"diagram.md": b"\xff\xfe"})

    refusal = research.hook()

    assert refusal["permissionDecision"] == "deny"
    for refused in ("no-such-check", "tracker", "credential_ref", "diagram.md is not UTF-8", "/drafts"):
        assert refused in refusal["permissionDecisionReason"]
    assert "declared at target level" not in refusal["permissionDecisionReason"], "an unknown check has no place"
    workspace = turn_workspace(research.admission.runtime.layout, research.task, research.claim)
    assert "no-such-check" in (workspace / REFUSAL_FILE).read_text()
    (research.draft / "diagram.md").unlink()
    research.write(public_api_target("shop"))
    assert research.hook() == {}
    assert not (workspace / REFUSAL_FILE).exists()
    assert research.admit().targets[0].target == "shop"


def test_an_unreadable_repository_and_a_missing_account_are_reported_together(research):
    research.write(public_api_target(
        "shop", repos={"app": "absent/app"},
        auth={"accounts": [{"ref": "buyer", "role": "customer", "required": True, "credential_ref": "nobody"}]},
    ))
    with pytest.raises(AgentResultInvalid) as refused:
        research.admit()
    assert "credential_ref" in str(refused.value) and "'app'" in str(refused.value)


def test_a_credential_value_is_refused_in_a_draft_file_and_in_an_attachments_provenance(isolated_dast):
    isolated_dast.own_project()
    secret = "hunter2-synthetic"
    research = Research(isolated_dast, target_kind=TargetKind.SOURCE, provenance=f"https://ci:{secret}@host/app.zip")
    research.write(public_api_target("shop", scenario_type="source-driven", sources=[
        {"artifact": "app", "path": ".", "role": "application source"},
    ]), **{"setup.md": f"log in with {secret}".encode()})
    with pytest.raises(AgentResultInvalid) as refused:
        research.admit(redact=lambda text: text.replace(secret, "[redacted]"),
                       source_archives={"app": research.archive.id})
    assert "setup.md contains a credential value" in str(refused.value)
    assert "provenance, contain a credential value" in str(refused.value)


@pytest.mark.parametrize("storage", ["local", "git"])
def test_a_draft_replaces_only_the_version_it_was_made_from(isolated_dast, storage, request):
    if storage == "git":
        checkout = request.getfixturevalue("git_storage")
    existing = isolated_dast.add_target("shop", public_api_target("shop", description="Written by hand"))
    if storage == "git":
        push_all(checkout, "By hand")
    research = Research(isolated_dast)
    (existing / "target.yaml").write_text(yaml.safe_dump(public_api_target("shop", description="Edited on the host")))

    research.write(public_api_target("shop"))
    with pytest.raises(AgentResultInvalid, match="start-draft shop"):
        research.admit()
    assert "already exists" in research.run("start-draft", "shop").stderr
    research.draft.rename(research.draft.parents[1] / "aside")
    assert Path(research.run("start-draft", "shop").stdout.strip()) == research.draft
    draft = yaml.safe_load((research.draft / "target.yaml").read_text())
    assert draft["description"] == "Edited on the host", "the operator's edit is carried into the draft"

    research.write({**draft, "product_family": "researched"})
    proposal = research.admit()
    ready = research.publish(proposal)
    assert ready.state == OnboardingState.PUBLISHED, ready.publication_error
    assert onboarding_document(research.admission.runtime, ready)["data"]["target-shop"]["items"][0]["value"] == (
        "Replaces the existing target")
    published = yaml.safe_load((existing / "target.yaml").read_text())
    assert (published["description"], published["product_family"]) == ("Edited on the host", "researched")

    # The same conversation goes on from its own publication without starting again.
    research.store.add_message(ready.owner, ready.id, "more", expected_revision=ready.revision, body="Rename it")
    research.resume()
    research.write({**draft, "description": "Second version"})
    second = research.publish(research.admit())
    assert second.state == OnboardingState.PUBLISHED, second.publication_error
    assert yaml.safe_load((existing / "target.yaml").read_text())["description"] == "Second version"


def test_a_publication_that_stopped_halfway_is_continued_from_the_conversation(isolated_dast, git_storage):
    research = Research(isolated_dast, targets=())
    research.write(public_api_target("shop"))
    upstream = isolated_dast.root / "colleague"
    git(isolated_dast.root, "clone", str(isolated_dast.root / "remote.git"), str(upstream))
    git(upstream, "-c", "user.name=Other", "-c", "user.email=other@example.test",
        "commit", "--allow-empty", "-m", "Meanwhile")
    git(upstream, "push", "origin", "main")

    stopped = research.publish(research.admit())
    assert stopped.state == OnboardingState.FAILED and "behind its upstream" in stopped.publication_error
    assert not stopped.published_targets

    git(git_storage, "pull", "--ff-only", "origin", "main")
    research.store.add_message(stopped.owner, stopped.id, "more", expected_revision=stopped.revision, body="Rename it")
    research.resume()
    research.draft.rename(research.draft.parents[1] / "aside")
    assert research.run("start-draft", "shop").returncode == 0
    research.write(public_api_target("shop", description="Second version"))
    published = research.publish(research.admit())
    assert published.state == OnboardingState.PUBLISHED, published.publication_error
    assert "Second version" in git(isolated_dast.root / "remote.git", "show", "main:shop/target.yaml")


def test_an_existing_target_is_changed_without_asking_again_for_its_approved_accounts(isolated_dast, research):
    accounts = [{"ref": "buyer", "role": "customer"}, {"ref": "admin", "role": "administrator"}]
    isolated_dast.add_target("shop", public_api_target("shop", auth={"accounts": accounts}))
    research.run("start-draft", "shop")
    research.write(public_api_target("shop", description="Renamed", auth={"accounts": accounts}))
    assert research.admit().descriptions[0].description == "Renamed"

    research.write(public_api_target("shop", auth={"accounts": [*accounts, {"ref": "guest", "role": "visitor"}]}))
    with pytest.raises(AgentResultInvalid) as refused:
        research.admit()
    assert "auth.accounts[2]: required" in str(refused.value) and "(guest) require auth.setup" in str(refused.value)
    assert "accounts[0]" not in str(refused.value)

    guest = {"ref": "guest", "role": "visitor", "required": False}
    research.write(public_api_target("shop", auth={"accounts": [*accounts, guest], "setup": "accounts.md"}),
                   **{"accounts.md": b"Register the guest on the sign-up page and sign in once."})
    assert research.admit().targets[0].target == "shop"


def test_an_edit_made_after_the_draft_was_started_is_never_overwritten(isolated_dast, git_storage):
    existing = isolated_dast.add_target("shop", public_api_target("shop"))
    push_all(git_storage, "By hand")
    research = Research(isolated_dast)
    research.run("start-draft", "shop")
    proposal = research.admit()
    edited = yaml.safe_dump(public_api_target("shop", description="Edited meanwhile"))
    (existing / "target.yaml").write_text(edited)

    with pytest.raises(AgentResultInvalid, match="start-draft shop"):
        research.admit()
    refused = research.publish(proposal)
    assert refused.state == OnboardingState.FAILED and "uncommitted changes" in refused.publication_error
    assert (existing / "target.yaml").read_text() == edited


def test_a_replacement_keeps_the_source_archive_its_target_was_approved_with(isolated_dast):
    isolated_dast.own_project()
    first = Research(isolated_dast, target_kind=TargetKind.SOURCE, provenance="Release 1")
    first.write(public_api_target("shop", scenario_type="source-driven", sources=[
        {"artifact": "app", "path": ".", "role": "application source"},
    ]))
    published = first.publish(first.admit(source_archives={"app": first.archive.id}))
    assert published.state == OnboardingState.PUBLISHED, published.publication_error

    second = Research(isolated_dast, request_id="second", target_kind=TargetKind.SOURCE)
    assert second.run("start-draft", "shop").returncode == 0
    copied = {path.name for path in second.draft.iterdir()}
    assert copied == {"target.yaml"}, "the engine's own snapshots are not part of a draft"
    assert second.admit().targets[0].replaces_revision == published.published_targets[0].revision

    forged = yaml.safe_load((second.draft / "target.yaml").read_text())
    forged["sources"][0]["archive"]["sha256"] = "0" * 64
    second.write(forged)
    with pytest.raises(AgentResultInvalid, match="assigned by the engine"):
        second.admit()


def test_a_name_the_integrator_may_not_publish_is_refused_before_approval(isolated_dast):
    isolated_dast.own_project()
    owner = Research(isolated_dast)
    owner.write(public_api_target("shop"))
    assert owner.publish(owner.admit()).state == OnboardingState.PUBLISHED

    other = Research(isolated_dast, name="another", targets=("shop",))
    other.write(public_api_target("shop"))
    with pytest.raises(AgentResultInvalid, match="belongs to another integration"):
        other.admit()


def test_an_existing_target_the_integrator_has_no_access_to_is_refused_before_approval(isolated_dast):
    isolated_dast.add_target("shop", public_api_target("shop"))
    research = Research(isolated_dast, targets=())
    research.write(public_api_target("shop"))
    with pytest.raises(AgentResultInvalid, match="cannot replace this target"):
        research.admit()
    assert "cannot replace this target" in research.run("start-draft", "shop").stderr


def test_an_existing_directory_that_is_no_target_is_the_operators_to_settle(isolated_dast, research):
    directory = isolated_dast.add_target("shop", public_api_target("shop"))
    (directory / "launch.md").symlink_to("/nowhere")
    refusal = research.run("start-draft", "shop").stderr
    assert "only the operator can settle" in refusal and os.fspath(directory) in refusal


def test_the_operator_reads_what_changed_and_the_last_proposal_stays_while_it_is_reworked(isolated_dast):
    isolated_dast.own_project()
    accounts = {"accounts": [{"ref": "buyer", "role": "customer", "required": True}, {"ref": "viewer"}]}
    existing = isolated_dast.add_target("shop", public_api_target(
        "shop", auth=accounts, exclude=["old.example.test"],
        depends_on=[
            {"target": "db", "why": "orders", "on_unavailable": "pause"},
            {"target": "mail", "why": "receipts"},
        ]))
    (existing / "setup.md").write_text("Start the shop\n")
    research = Research(isolated_dast)
    research.run("start-draft", "shop")
    (research.draft / "setup.md").write_text("Start the shop and its database\n")
    (research.draft / "fixtures.md").write_text("Create two orders\n")
    write_proposal_text(research.draft.parent, ["Refunds are not covered"])
    runtime = research.admission.runtime
    ready = research.store.finish(research.claim, message="Review", proposal=research.admit())

    document = onboarding_document(runtime, ready)

    data = document["data"]
    assert {row["name"]: (row["change"], row["before"], row["after"]) for row in data["files"]
            if row["name"] != "target.yaml"} == {
        "setup.md": ("changed", "Start the shop\n", "Start the shop and its database\n"),
        "fixtures.md": ("added", None, "Create two orders\n"),
    }
    facts = {fact["icon"]: (fact["value"], fact["detail"]) for fact in data["target-shop"]["items"]}
    assert facts["accounts"] == ("buyer, viewer", "Required: buyer")
    assert facts["exclusions"] == ("1 host", "old.example.test")
    assert facts["dependencies"] == (
        "db, mail", "The run goes on when it cannot bring back mail; "
        "The run waits for an operator when it cannot bring back db")
    assert facts["checks"] == ("1 check", "1 required, 0 exploration")
    assert data["target-shop"]["description"] == "A shop people buy from"
    assert data["components-shop"] == [{"asset": "api", "purpose": "Why api matters", "checks": 1}]
    assert [check["purpose"] for check in data["checks"]] == ["Why AUTHN runs"]
    assert all(check["title"] for check in data["checks"]), "each check is named in the words of the library"
    assert [item["title"] for item in data["limitations"]] == ["Refunds are not covered"]
    assert next(action for action in document["actions"] if action["id"] == "approve")["prominent"]

    reworked = research.store.add_message(ready.owner, ready.id, "more", expected_revision=ready.revision,
                                          body="Cover refunds too")
    document = onboarding_document(runtime, reworked)
    assert document["data"]["files"] == data["files"]
    assert "reworked" in document["data"]
    assert "approve" not in {action["id"] for action in document["actions"]}


def test_an_old_file_with_a_stored_secret_is_never_sent_to_the_operator(isolated_dast):
    isolated_dast.own_project()
    existing = isolated_dast.add_target("shop", public_api_target("shop"))
    (existing / "setup.md").write_text("Log in with stored-password\n")
    (existing / "notes.md").write_text("Port 8080\n")
    research = Research(isolated_dast)
    research.run("start-draft", "shop")
    (research.draft / "setup.md").write_text("Log in with the saved account\n")
    (research.draft / "notes.md").write_text("Port 8081\n")
    proposal = research.admit(redact=lambda text: text.replace("stored-password", "<redacted>"))
    ready = research.store.finish(research.claim, message="Review", proposal=proposal)

    # The gateway has no credential store, so it cannot recognise the value itself.
    document = onboarding_document(research.admission.runtime, ready)

    assert "stored-password" not in json.dumps(document)
    before = {row["name"]: row["before"] for row in document["data"]["files"]}
    assert "not shown" in before["setup.md"] and before["notes.md"] == "Port 8080\n"


def test_earlier_files_nobody_could_judge_are_withheld(isolated_dast, monkeypatch):
    isolated_dast.own_project()
    store = isolated_dast.root / "accounts.json"
    store.write_text("{}")
    monkeypatch.setenv("DAST_ORG_CONFIG", str(isolated_dast.overlay_org(creds_path=str(store))))
    existing = isolated_dast.add_target("shop", public_api_target("shop"))
    (existing / "setup.md").write_text("Log in with an unknown password\n")
    research = Research(isolated_dast)
    research.run("start-draft", "shop")
    (research.draft / "setup.md").write_text("Log in with the saved account\n")
    store.write_text("damaged")
    proposal = research.admit(redact=research.store.redactor)
    ready = research.store.finish(research.claim, message="Review", proposal=proposal)

    document = onboarding_document(research.admission.runtime, ready)

    assert "unknown password" not in json.dumps(document)


def test_a_proposal_saved_by_an_earlier_version_is_read_and_published_as_approved(isolated_dast):
    isolated_dast.own_project()
    research = Research(isolated_dast)
    research.write(public_api_target("shop"))
    ready = research.store.finish(research.claim, message="Review", proposal=research.admit())
    saved = ready.model_dump(mode="json")
    saved["proposal"].update(review={"evidence": "The API was reachable"}, limitations=["Refunds are not covered"])
    for target in saved["proposal"]["targets"]:
        target.pop("withheld_files", None)
    for item in (*saved["proposal"]["descriptions"], *saved["proposal"]["checks"]):
        for added in ("summary", "components", "purpose"):
            item.pop(added, None)
    saved["proposal_digest"] = kernel.canonical_digest(saved["proposal"])
    with sqlite3.connect(research.store.database) as connection:
        connection.execute("UPDATE onboarding_tasks SET document=? WHERE id=?", (json.dumps(saved), ready.id))

    document = onboarding_document(research.admission.runtime, ready)

    assert document["data"]["target-shop"]["description"] == saved["proposal"]["descriptions"][0]["description"]
    assert [item["title"] for item in document["data"]["limitations"]] == ["Refunds are not covered"]
    approval = next(action for action in document["actions"] if action["id"] == "approve")
    research.store.approve(ready.owner, ready.id, "approve", expected_revision=ready.revision,
                           proposal_digest=approval["context"]["proposal_digest"])
    published = publisher_for_runtime(research.admission.runtime).publish(ready.owner, ready.id)
    assert published.state == OnboardingState.PUBLISHED, published.publication_error


@pytest.mark.parametrize(("error", "retry", "following"), [
    (OSError("remote unavailable"), False, "keeps retrying"),
    (ValueError("unsaved checkout"), True, "retry"),
    (BundleInvalid("changed content"), False, "prepare the proposal again"),
])
def test_a_failed_publication_says_what_to_do_next(isolated_dast, error, retry, following):
    isolated_dast.own_project()
    research = Research(isolated_dast)
    research.write(public_api_target("shop"))
    ready = research.store.finish(research.claim, message="Review", proposal=research.admit())
    approved = research.store.approve(ready.owner, ready.id, "approve", expected_revision=ready.revision,
                                      proposal_digest=ready.proposal_digest)
    publisher = publisher_for_runtime(research.admission.runtime)

    class Refusing:
        def admit(self, directory, *, approved_in_place):
            raise error

    publisher.persistence = Refusing()
    publisher.publish(ready.owner, ready.id)

    document = onboarding_document(research.admission.runtime, approved)
    notice = document["data"]["publication_error"]
    assert notice["reason"] == str(error) and following in notice["next"]
    assert ("approve" in {action["id"] for action in document["actions"]}) is retry


def test_a_failed_investigation_says_why_and_offers_the_chat(research):
    failed = research.store.fail(research.claim, error="The model is unavailable")
    document = onboarding_document(research.admission.runtime, failed)
    assert document["data"]["research_error"]["reason"] == "The model is unavailable"
    assert "message" in {action["id"] for action in document["actions"]}


def test_a_stopped_task_promises_nothing(isolated_dast):
    isolated_dast.own_project()
    research = Research(isolated_dast)
    research.write(public_api_target("shop"))
    ready = research.store.finish(research.claim, message="Review", proposal=research.admit())
    runtime = research.admission.runtime
    assert "approve" in {action["id"] for action in onboarding_document(runtime, ready)["actions"]}

    cancelled = research.store.cancel(ready.owner, ready.id, "cancel", expected_revision=ready.revision)

    document = onboarding_document(runtime, cancelled)
    assert not [block["id"] for block in document["blocks"] if block["kind"] == "notice"]
    assert "approve" not in {action["id"] for action in document["actions"]}


def test_a_proposal_whose_files_are_gone_cannot_be_approved(isolated_dast):
    isolated_dast.own_project()
    research = Research(isolated_dast)
    research.write(public_api_target("shop"))
    proposal = research.admit()
    ready = research.store.finish(research.claim, message="Review", proposal=proposal)
    shutil.rmtree(research.admission.bundles.revisions / "shop" / proposal.targets[0].revision)

    document = onboarding_document(research.admission.runtime, ready)

    notice = document["data"]["unreadable-shop"]
    assert notice["level"] == "error" and notice["reason"]
    assert str(research.admission.bundles.revisions) not in notice["reason"]
    assert "approve" not in {action["id"] for action in document["actions"]}


def test_a_proposal_explains_exactly_what_its_target_declares(research):
    research.write(public_api_target("shop"))
    text = research.draft.parent / "proposal.yaml"
    written = text.read_text()
    text.write_text(written.replace("AUTHN", "RETIRED"))
    refusal = research.hook()["permissionDecisionReason"]
    assert "does not explain AUTHN" in refusal and "explains RETIRED" in refusal
    text.write_text("targets: {}\nlimitations: []\n")
    assert "does not explain this target" in research.hook()["permissionDecisionReason"]
    text.write_text(written)
    assert research.hook() == {}


def test_a_proposal_is_refused_until_its_limitations_can_be_read(research):
    research.write(public_api_target("shop"))
    (research.draft.parent / "proposal.yaml").write_text(
        "targets: {}\nlimitations:\n- title: Refunds are not covered\n")
    refusal = research.hook()["permissionDecisionReason"]
    assert "limitations/0/detail" in refusal and "limitations/0/importance" in refusal
    write_proposal_text(research.draft.parent, ["Refunds are not covered"])
    assert research.hook() == {}
