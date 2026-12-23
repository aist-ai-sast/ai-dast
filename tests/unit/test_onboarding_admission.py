"""One judgement of a draft: its session hears every refusal, and it replaces only what it was made from."""

import io
import json
import os
import zipfile
from pathlib import Path

import pytest
import yaml
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState, TargetKind
from dastlib.domain.onboarding_resources import ResourceInput, ResourceUploadCommand
from dastlib.gateway.onboarding_descriptor import task_document
from dastlib.onboarding.admission import ProposalAdmission
from dastlib.onboarding.research_models import parse_research_result
from dastlib.onboarding.research_session import CLAIM_ENVIRONMENT, REFUSAL_FILE
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.onboarding.store import turn_workspace
from dastlib.workflow.agent_result_models import AgentResultInvalid

from tests.helpers.git_targets import git, push_all, track
from tests.helpers.onboarding_targets import onboarding_integrator, public_api_target


def _hand_in(**draft):
    return {"result": {
        "decision": "propose", "message": "Review the public surface", "notes": "", "review": {}, "limitations": [],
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
        if provenance:
            content = io.BytesIO()
            with zipfile.ZipFile(content, "w") as archive:
                archive.writestr("app.py", "TITLE = 'Shop'\n")
            content.seek(0)
            self.archive, _task = ResourceStore(self.store).attach(owner, self.task.id, ResourceUploadCommand(
                request_id="source", expected_revision=self.task.revision,
                values=ResourceInput(name="app.zip", kind="source", provenance=provenance)), content)
        self.resume()

    def resume(self):
        self.claim = self.store.claim(lease_seconds=600)
        self.task = self.store.current_claim(self.claim)
        turn_workspace(self.admission.runtime.layout, self.task, self.claim).mkdir(parents=True)

    def write(self, target, **files):
        self.draft.mkdir(exist_ok=True)
        (self.draft / "target.yaml").write_text(yaml.safe_dump(target))
        for name, content in files.items():
            (self.draft / name).write_bytes(content)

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
        return self.workspace.run("onboarding", *command, stdin=stdin, check=False)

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
    assert task_document(ready).data["descriptions"][0]["publication"] == "Replaces the existing target"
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
