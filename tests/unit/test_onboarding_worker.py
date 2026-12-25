"""Research decisions flow through normal validation, approval and activation owners."""

import io
import json
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import zipfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml
from dastlib import claude_backend, model_acceptance
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.onboarding_models import (
    OnboardingClaim,
    OnboardingInput,
    OnboardingState,
    OnboardingTask,
    TargetKind,
)
from dastlib.domain.onboarding_resources import ResourceInput, ResourceUploadCommand
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.gateway import integrators
from dastlib.onboarding import research_session as research_session_mod
from dastlib.onboarding.research_models import NOTES_FILE, parse_research_result
from dastlib.onboarding.research_session import (
    REFUSAL_FILE,
    ResearchSession,
    ResearchSessionError,
    ResearchSessionSettings,
    ResearchTurn,
)
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.store import task_storage_key
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.executor import operation_directory
from dastlib.preparation.models import PreparationReceipt, PreparationRequest, PreparationSettings
from dastlib.scenarios import registry as scenarios
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import agent_input_context, agent_input_projection, facts
from dastlib.workflow.agent_result_models import AgentResultInvalid
from git import Actor, Repo

from tests.helpers.onboarding_targets import (
    onboarding_document,
    onboarding_integrator,
    public_api_target,
    write_proposal_text,
)


@pytest.fixture
def tmp_path():
    """Outside /tmp: a research session gets a private /tmp, so what it must reach lives where host paths live."""
    directory = Path(tempfile.mkdtemp(prefix="dast-onboarding-", dir="/var/tmp"))
    yield directory
    shutil.rmtree(directory, ignore_errors=True)


class Researcher:
    """A session that writes its drafts to disk and hands in an answer the way the real one does."""

    def __init__(self, result, during=None):
        self.result = result
        self.during = during
        self.packets = []

    def hand_in(self, task, drafts, accept):
        answer = dict(self.result)
        if "notes" in answer:
            (drafts / NOTES_FILE).write_text(answer.pop("notes"))
        for draft in answer.get("drafts", ()):
            directory = drafts / draft["target"]["name"]
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "target.yaml").write_text(yaml.safe_dump(draft["target"], sort_keys=False))
            for name, content in draft.get("files", {}).items():
                (directory / name).write_text(content)
        if "drafts" in answer:
            write_proposal_text(drafts, answer.pop("limitations", ()))
            answer |= {"drafts": [
                {**{key: value for key, value in draft.items() if key != "files"}, "target": draft["target"]["name"]}
                for draft in answer["drafts"]
            ]}
        return accept(
            parse_research_result({"result": answer}, create_binding=task.request.create_binding), lambda text: text,
        )

    def investigate(self, turn):
        turn.guard()
        self.packets.append(turn.task)
        self.notes = (turn.drafts / NOTES_FILE).read_text()
        if self.during:
            self.during(turn.task)
        turn.guard()
        return self.hand_in(turn.task, turn.drafts, turn.accept)


def test_deletion_retries_unsettled_build_cleanup_before_erasing_evidence(isolated_dast):
    worker, task, _owner = _task(isolated_dast, Researcher({
        "decision": "question", "message": "Choose an account", "notes": "Investigated",
    }))
    executor = worker.preparation.executor
    executor.settings = PreparationSettings.model_validate({"profiles": {"build": {
        "description": "Build application", "image": "python:test", "builder": "test-builder",
    }}})
    executor.containers = MagicMock()
    request = PreparationRequest(
        key="build", purpose="build", description="Compile application", profile="build",
        argv=("true",), files={"Dockerfile": "FROM scratch"},
        build={"context": "/recipe", "dockerfile": "Dockerfile"},
    )
    namespace = task_storage_key(task)
    executor.prepare(namespace, request, inputs=[], guard=lambda: None)
    claim = worker.store.claim(lease_seconds=60)
    worker.store.request_preparation(claim, request)
    receipt = PreparationReceipt(
        key=request.key, digest="build-digest", purpose="build", description="Compile application",
        profile="build", image_id="", container="owned-container", state="uncertain",
    )
    worker.store.record_preparation(claim, receipt)
    task = worker.store.finish(claim, message="Choose an account")
    resources = ResourceStore(worker.store)
    resource, task = resources.attach(task.owner, task.id, ResourceUploadCommand(
        request_id="notes", expected_revision=task.revision,
        values=ResourceInput(name="notes.txt", kind="document"),
    ), io.BytesIO(b"Application notes"))
    directory = operation_directory(executor.root, namespace, request.key)
    (directory / "evidence.log").write_text("Build output")
    executor.containers.command.side_effect = RuntimeError("Build history is not complete")
    worker.store.request_delete(task.owner, task.id, "delete", expected_revision=task.revision)
    worker.run_once()
    assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETING
    assert (directory / "evidence.log").exists()
    assert (resources.root / resource.id).exists()
    executor.containers.command.side_effect = None
    executor.containers.command.return_value = ""
    intake = resources.root.with_name("original-intake")
    protected = resources.root.with_name("unrelated-files")
    protected.mkdir()
    protected_file = protected / resource.id
    protected_file.write_text("Preserve unrelated host input")
    resources.root.rename(intake)
    resources.root.symlink_to(protected, target_is_directory=True)
    worker.run_once()
    assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETING
    assert protected_file.read_text() == "Preserve unrelated host input"
    resources.root.unlink()
    intake.rename(resources.root)
    worker.run_once()
    assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETED
    assert not directory.exists()
    assert not (resources.root / resource.id).exists()


def test_container_timeout_keeps_deletion_retryable_and_other_research_running(isolated_dast, tmp_path):
    worker, task, _owner = _task(isolated_dast, Researcher({
        "decision": "question", "message": "Which role?", "notes": "Observed",
    }))
    claim = worker.store.claim(lease_seconds=60)
    receipt = PreparationReceipt(key="build", digest="intent", purpose="build", description="Build", profile="build",
                                 image_id="image", container="owned", state="uncertain")
    request = PreparationRequest(key="build", purpose="build", description="Build", profile="build", argv=("true",))
    worker.store.request_preparation(claim, request)
    worker.store.record_preparation(claim, receipt)
    task = worker.store.finish(claim, message="Ready")
    executor = worker.preparation.executor
    directory = operation_directory(executor.root, task_storage_key(task), request.key)
    directory.mkdir(parents=True)
    evidence = directory / "evidence.log"
    evidence.write_text("Keep until cleanup completes")
    executable = tmp_path / "container-control"
    executable.write_text("#!/usr/bin/python3\nimport time\nprint('private-diagnostic', flush=True)\ntime.sleep(10)\n")
    executable.chmod(0o755)
    executor.containers = ContainerExecutor(PreparationSettings(
        executable=str(executable), control_timeout_seconds=.05,
    ))
    with pytest.raises(RuntimeError, match="timed out") as failure:
        executor.containers.command("container", "ls")
    assert "private-diagnostic" not in str(failure.value)
    worker.store.request_delete(task.owner, task.id, "delete", expected_revision=task.revision)
    other = worker.store.create(task.owner, "other", OnboardingInput(prompt="Another application"))
    assert worker.run_once().id == other.id
    assert worker.store.get(other.owner, other.id).state == OnboardingState.WAITING
    assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETING
    assert evidence.exists() and not worker.stopping.is_set()
    executable.write_text("#!/usr/bin/python3\n")
    worker.run_once()
    assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETED
    assert not directory.exists()


def test_delete_waits_for_active_turn_and_preserves_published_targets(isolated_dast):
    session = Researcher({"decision": "propose", "message": "Ready", "notes": "Observed", "drafts": [_draft()]})
    worker, task, _owner = _task(isolated_dast, session)
    ready = worker.run_once()
    worker.store.approve(task.owner, task.id, "approve", expected_revision=ready.revision,
                         proposal_digest=ready.proposal_digest)
    published = worker.publisher.publish(task.owner, task.id)
    worker.store.add_message(task.owner, task.id, "continue", expected_revision=published.revision,
                             body="Research more details")
    second = OnboardingWorker(worker.runtime, session=session)

    def delete_during_research(current):
        worker.store.request_delete(task.owner, task.id, "delete", expected_revision=current.revision)
        second.run_once()
        assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETING

    session.during = delete_during_research
    assert worker.run_once().state == OnboardingState.DELETING
    second.run_once()
    deleted = worker.store.get(task.owner, task.id)
    assert deleted.state == OnboardingState.DELETED
    assert not deleted.messages
    assert worker.runtime.load_valid_spec("researched").bundle.revision == published.published_targets[0].revision


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
def test_deleting_running_research_stops_detached_children_before_removing_task(isolated_dast, tmp_path, monkeypatch):
    worker, task, _owner = _task(isolated_dast, Researcher({
        "decision": "question", "message": "Unused", "notes": "Unused",
    }))
    marker = tmp_path / "child-heartbeat"
    monkeypatch.setenv("RESEARCH_TEST_HEARTBEAT", str(marker))
    executable = tmp_path / "research-transport"
    child = "import os,time; f=open(os.environ['RESEARCH_TEST_HEARTBEAT'],'a'); " \
            "exec('while True:\\n f.write(\"alive\\\\n\"); f.flush(); time.sleep(.05)')"
    executable.write_text("#!/usr/bin/python3\n" + textwrap.dedent(f"""
        import json, subprocess, sys, time
        json.load(sys.stdin)
        subprocess.Popen([sys.executable, '-c', {child!r}], start_new_session=True,
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        blocks = [{{'type':'text','text':'Inspecting existing targets'}},
                  {{'type':'tool_use','name':'Bash','input':{{'command':'ls','description':'List the targets'}}}},
                  {{'type':'tool_use','name':'StructuredOutput','input':{{}}}}]
        print(json.dumps({{'type':'assistant','message':{{'content':blocks}}}}), flush=True)
        time.sleep(120)
    """))
    executable.chmod(0o755)
    worker.session = ResearchSession(
        ResearchSessionSettings.model_validate({
            "scan_cli": str(executable), "poll_seconds": .05, "stop_grace_seconds": .1,
            "runtime_mounts": ["/obsolete/allowlist"],
        }),
        corpus=Path(worker.runtime.skills_dir), project_root=worker.runtime.layout.project_root,
        history_dir=worker.runtime.layout.history_dir, redactor=worker.store.redactor,
    )
    results = []
    thread = threading.Thread(target=lambda: results.append(worker.run_once()))
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while thread.is_alive() and time.monotonic() < deadline:
            current = worker.store.get(task.owner, task.id)
            messages = onboarding_document(worker.runtime, current)["data"]["messages"]
            if marker.exists() and any(
                step["actions"] for step in messages[-1].get("progress", {}).get("steps", ())
            ):
                break
            time.sleep(.05)
        assert marker.exists(), results
        assert thread.is_alive()
        progress = messages[-1]
        step, = progress["progress"]["steps"]
        assert (step["text"], step["actions"], step["latest_action"]) == (
            "Inspecting existing targets", 1, "List the targets")
        assert not progress["progress"]["completed_at"]
        current = worker.store.get(task.owner, task.id)
        worker.store.request_delete(task.owner, task.id, "delete", expected_revision=current.revision)
        thread.join(timeout=10)
        assert not thread.is_alive()
        settled = onboarding_document(worker.runtime, task)["data"]["messages"][-1]
        assert settled["id"] == progress["id"]
        assert settled["progress"]["steps"] == progress["progress"]["steps"]
        second = OnboardingWorker(worker.runtime)
        second.run_once()
        size = marker.stat().st_size
        second.run_once()
        assert worker.store.get(task.owner, task.id).state == OnboardingState.DELETED
        time.sleep(.2)
        assert marker.stat().st_size == size
    finally:
        worker.stopping.set()
        thread.join(timeout=10)


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
def test_a_research_session_cannot_read_what_the_host_keeps_for_preparing_runs(isolated_dast, tmp_path):
    """That state holds other runs' service sockets and staged secrets, beside this session's own workspace."""
    worker, task, _owner = _task(isolated_dast, None)
    layout = worker.runtime.layout
    held = Path(layout.preparation_dir, "services", "another-run", "socket")
    neighbour = Path(layout.operator_workspace_dir, "neighbour")
    for path in (held, neighbour):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("kept by the host")
    transport = tmp_path / "transport"
    transport.write_text("#!/usr/bin/python3\n" + textwrap.dedent(f"""
        import json, os, sys
        sys.stdin.read()
        seen = [os.path.exists(path) for path in ({str(neighbour)!r}, {str(held)!r})]
        print(json.dumps({{'type': 'result', 'subtype': 'success', 'structured_output': {{'result': {{
            'decision': 'question', 'message': json.dumps(seen)}}}}}}), flush=True)
    """))
    transport.chmod(0o755)
    worker.runtime.settings.org["onboarding_worker"] = {"scan_cli": str(transport)}

    OnboardingWorker(worker.runtime).run_once()

    assert worker.store.get(task.owner, task.id).messages[-1].body == "[true, false]"


def _task(isolated_dast, session):
    isolated_dast.own_project()
    runtime = isolated_dast.load_runtime()
    owner = onboarding_integrator(runtime)
    worker = OnboardingWorker(runtime, session=session)
    task = worker.store.create(
        owner,
        "create",
        OnboardingInput(
            prompt="Investigate the example application",
            target_url="https://example.test",
        ),
    )
    return worker, task, owner


def _claim(task):
    return OnboardingClaim(task_id=task.id, owner=task.owner, token="turn", input_revision=task.input_revision)


def _draft():
    return {"target": public_api_target("researched"), "binding": {"parameters": {}}}


def test_research_continues_after_restart_and_only_exact_approval_activates(isolated_dast):
    session = Researcher({"decision": "continue", "message": "Found the login endpoint", "notes": "Check session role"})
    worker, task, _owner = _task(isolated_dast, session)
    progress = worker.run_once()
    assert progress.state == OnboardingState.QUEUED
    assert progress.research_turns == 1
    next_session = Researcher(
        {
            "decision": "question",
            "message": "Which test role is available?",
            "notes": "Login found; role access missing",
        }
    )
    restarted = OnboardingWorker(worker.runtime, session=next_session)
    question = restarted.run_once()
    assert next_session.notes == "Check session role"
    assert question.state == OnboardingState.WAITING
    restarted.store.add_message(
        task.owner,
        task.id,
        "reply",
        expected_revision=question.revision,
        body="Propose public-only coverage with the missing role explicit",
    )
    proposal_session = Researcher(
        {
            "decision": "propose",
            "message": "Review public coverage",
            "notes": "Reviewed",
            "drafts": [_draft()],
            "limitations": ["Authenticated role not verified"],
        }
    )
    ready = OnboardingWorker(worker.runtime, session=proposal_session).run_once()
    assert ready.state == OnboardingState.PROPOSED, ready.messages[-1].body
    assert ready.proposal.targets[0].binding.capability_revision
    assert ready.proposal.descriptions[0].description == "A researched target"
    assert [(check.id, check.skill, check.category) for check in ready.proposal.checks] == [("AUTHN", "auth", "floor")]
    assert worker.runtime.load_spec("researched") is None
    approved = worker.store.approve(
        task.owner, task.id, "approve", expected_revision=ready.revision, proposal_digest=ready.proposal_digest
    )
    published = worker.publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    assert worker.runtime.load_valid_spec("researched").bundle.revision == approved.proposal.targets[0].revision


@pytest.mark.parametrize("repository_names", [("application",), ("application", "library")])
def test_onboarding_reuses_host_source_checkouts_and_publishes_existing_locations(
    isolated_dast, repository_names,
):
    draft = _draft()
    locations = {name: f"shared/{name}" for name in repository_names}
    draft["target"].update(
        scenario_type="source-driven", repos=locations.copy(),
        sources=[{"repo": name, "path": ".", "role": name} for name in repository_names],
    )
    draft["target"]["integration"]["repository_keys"] = list(repository_names)
    draft["binding"]["source_repo_key"] = "application"

    class SourceResearcher(Researcher):
        def hand_in(self, task, drafts, accept):
            target = self.result["drafts"][0]["target"]
            for name in repository_names:
                checkout = Path(worker.runtime.layout.target_sources_dir) / locations[name]
                assert (checkout / ".git").is_dir()
                assert (checkout / "app.py").read_text() == "print('local changes')\n"
            target["repos"]["application"] = "unrelated/application"
            with pytest.raises(AgentResultInvalid, match="application"):
                super().hand_in(task, drafts, accept)
            target["repos"]["application"] = "shared/application"
            target["source_pin"] = [{
                "repo": "application", "resolve_from": {"repo": "other-target", "file": "revision.txt"},
                "resolve_pattern": "(.*)",
            }]
            with pytest.raises(AgentResultInvalid, match="other-target"):
                super().hand_in(task, drafts, accept)
            del target["source_pin"]
            return super().hand_in(task, drafts, accept)

    session = SourceResearcher({"decision": "propose", "message": "Review source coverage", "notes": "Source inspected",
                                "drafts": [draft]})
    worker, task, _owner = _task(isolated_dast, session)
    commits = {}
    for name, location in locations.items():
        checkout = Path(worker.runtime.layout.target_sources_dir) / location
        with Repo.init(checkout) as repository:
            (checkout / "app.py").write_text(f"print('committed {name}')\n")
            repository.index.add(["app.py"])
            actor = Actor("Acceptance", "acceptance@example.test")
            commits[name] = repository.index.commit("source", author=actor, committer=actor).hexsha
        (checkout / "app.py").write_text("print('local changes')\n")
        (checkout / "local-password.txt").write_text("synthetic local-only password")
    task = worker.store.configure(task.owner, task.id, "source-mode", expected_revision=task.revision,
                                 request=task.request.model_copy(update={"target_kind": TargetKind.SOURCE}))
    ready = worker.run_once()
    assert ready.state == OnboardingState.PROPOSED, ready.research_error or ready.messages[-1].body
    worker.store.approve(task.owner, task.id, "approve", expected_revision=ready.revision,
                         proposal_digest=ready.proposal_digest)
    published = worker.publisher.publish(task.owner, task.id)
    assert published.state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec("researched")
    assert spec.repos == locations
    assert (checkout / "app.py").read_text() == "print('local changes')\n"
    assert not (Path(spec.bundle.directory) / "app.py").exists()
    # A fresh ordinary run resolves the published mapping after research scratch is gone.
    run_id = "published-source-handoff"
    isolated_dast.bootstrap(run_id, "researched")
    run_directory = isolated_dast.arm(run_id, "researched", tier="test", env_rules="full")
    assert isolated_dast.read_json(run_directory / "snapshot/source-heads.json") == commits


def test_archive_publication_survives_intake_removal_and_feeds_a_fresh_source_run(isolated_dast):
    draft = _draft()
    draft["target"].update(scenario_type="source-driven", sources=[{
        "artifact": "application", "path": ".", "role": "application source",
    }])
    session = Researcher({"decision": "propose", "message": "Review archive-based coverage",
                          "notes": "Snapshot inspected; deployed correspondence unverified", "drafts": [draft]})
    worker, task, _owner = _task(isolated_dast, session)
    task = worker.store.configure(task.owner, task.id, "source-mode", expected_revision=task.revision,
                                 request=task.request.model_copy(update={"target_kind": TargetKind.SOURCE}))
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        archive.writestr("__main__.py", "print('approved archive')\n")
    content.seek(0)
    resources = ResourceStore(worker.store)
    attachment, task = resources.attach(task.owner, task.id, ResourceUploadCommand(
        request_id="archive", expected_revision=task.revision,
        values=ResourceInput(name="application.zip", kind="source", provenance="Operator supplied release snapshot"),
    ), content)
    draft["source_archives"] = {"application": attachment.id}
    ready = worker.run_once()
    assert ready.state == OnboardingState.PROPOSED, ready.research_error
    worker.store.approve(task.owner, task.id, "approve", expected_revision=ready.revision,
                         proposal_digest=ready.proposal_digest)
    assert worker.publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    resources.resolve(task.owner, task.id, attachment.id)[1].unlink()
    spec = worker.runtime.load_valid_spec("researched")
    assert spec.source_archives()["application"].sha256 == attachment.digest
    assert not scenarios.launch_requirements_for(spec.to_dict()).requires_repository()
    run_id = "published-archive-handoff"
    isolated_dast.bootstrap(run_id, "researched")
    run = isolated_dast.arm(run_id, "researched", tier="test", env_rules="full")
    context = isolated_dast.read_json(run / "snapshot/target-context.json")
    assert context["sources"][0]["archive"]["sha256"] == attachment.digest
    assert not context["sources"][0]["commit"]
    projection = agent_input_context._Projection(
        runs_dir=worker.runtime.layout.runs_dir, run_id=run_id, instance_root=worker.runtime.layout.instance_root,
        project_root=worker.runtime.layout.project_root, reports_dir="", boundary=(), target_spec=spec,
    )
    checkouts = agent_input_context._readable_source_checkouts(projection, job_id="source-check")
    program = Path(checkouts["application"]) / "__main__.py"
    assert subprocess.check_output([sys.executable, program], text=True).strip() == "approved archive"
    program.write_text("raise RuntimeError('modified by a check')\n")
    fresh = agent_input_context._readable_source_checkouts(projection, job_id="another-source-check")
    assert subprocess.check_output([sys.executable, Path(fresh["application"]) / "__main__.py"],
                                   text=True).strip() == "approved archive"
    projection.boundary = (worker.runtime.layout.target_sources_dir,)
    assert agent_input_context._readable_source_checkouts(projection, job_id="blackbox") == {"application": ""}


def test_published_dependency_setup_and_helpers_survive_changes_to_the_existing_target(isolated_dast):
    draft = _draft()
    draft["target"]["depends_on"] = [{
        "target": "service", "optional": True, "why": "Populate connected service data",
        "setup": "../service/setup.md",
    }]
    researcher = Researcher({"decision": "propose", "message": "Review dependency setup", "notes": "Reuse service",
                            "drafts": [draft]})
    worker, task, owner = _task(isolated_dast, researcher)
    dependency = isolated_dast.add_target("service", {**_draft()["target"], "name": "service"})
    (dependency / "setup.md").write_text("# Service setup\nRun scripts/probe.py to verify the service.\n")
    scripts = dependency / "scripts"
    scripts.mkdir()
    (scripts / "value.txt").write_text("approved dependency")
    (scripts / "probe.py").write_text(
        "from pathlib import Path\nprint(Path(__file__).with_name('value.txt').read_text())\n"
    )
    ready = worker.run_once()
    assert ready.state == OnboardingState.PROPOSED, ready.research_error
    worker.store.approve(task.owner, task.id, "approve", expected_revision=ready.revision,
                         proposal_digest=ready.proposal_digest)
    assert worker.publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec("researched")
    manifest = spec.bundle.verify()
    assert "service" in manifest.dependencies
    (dependency / "setup.md").write_text("Changed instructions after publication")
    (scripts / "value.txt").write_text("new dependency version")
    run_id = "published-dependency-handoff"
    isolated_dast.bootstrap(run_id, "researched")
    isolated_dast.arm(run_id, "researched", tier="test", env_rules="full")
    projection = agent_input_context._Projection(
        runs_dir=worker.runtime.layout.runs_dir, run_id=run_id,
        project_root=worker.runtime.layout.project_root, reports_dir="", boundary=(), target_spec=spec,
    )
    environment = agent_input_projection.project_environment(
        projection, WorkflowJob(job_id="environment", agent_contract="environment-preparation"),
    ).context
    assert facts.needs_environment_preparation(worker.runtime.layout.runs_dir, run_id)
    assert environment.unmet_dependencies[0].target == "service"
    assert environment.unmet_dependencies[0].optional is True
    documents = [Path(worker.runtime.layout.project_root) / path
                 for path in environment.setup_fixture_instructions.documents]
    setup = next(path for path in documents if path.name == "setup.md")
    assert "Run scripts/probe.py" in setup.read_text()
    result = subprocess.run([sys.executable, str(setup.parent / "scripts/probe.py")],
                            check=True, capture_output=True, text=True)
    assert result.stdout.strip() == "approved dependency"
    assert spec.bundle.verify() == manifest


@pytest.mark.parametrize("change", ["message", "settings", "cancel", "revoke"])
def test_operator_change_or_revocation_stops_the_old_research_turn(isolated_dast, change):
    session = Researcher({"decision": "propose", "message": "Review", "notes": "done", "drafts": [_draft()]})
    worker, task, owner = _task(isolated_dast, session)

    def during(current):
        if change == "message":
            worker.store.add_message(
                task.owner, task.id, "new-input", expected_revision=current.revision, body="The target address changed"
            )
        elif change == "settings":
            worker.store.configure(
                task.owner, task.id, "new-settings", expected_revision=current.revision,
                request=current.request.model_copy(update={"auto_register": False, "create_binding": False}),
            )
        elif change == "cancel":
            worker.store.cancel(task.owner, task.id, "cancel", expected_revision=current.revision)
        else:
            with worker.runtime.open_connection() as connection:
                owner = integrators.get_by_name(connection, "research")
                integrators.update(connection, owner["token_public_id"], capabilities=[], now=worker.runtime.now())

    session.during = during
    result = worker.run_once()
    assert (
        result.state
        == {"message": OnboardingState.QUEUED, "settings": OnboardingState.QUEUED,
            "cancel": OnboardingState.CANCELLED, "revoke": OnboardingState.FAILED}[
            change
        ]
    )
    assert result.proposal is None
    assert worker.runtime.load_spec("researched") is None


@pytest.mark.parametrize("defect", [
    "absent-check", "tracker", "integration.enabled", "binding", "credential_ref", "auth.setup",
])
def test_unaccepted_draft_fails_without_activation(isolated_dast, defect):
    draft = _draft()
    if defect == "tracker":
        draft["target"]["tracker"] = {"queries": [{
            "id": "unconfigured", "purposes": ["dedup"],
            "jql": "project = 'TEST'", "require_asset_match": False,
        }]}
    elif defect == "integration.enabled":
        draft["target"]["integration"]["enabled"] = False
    elif defect == "binding":
        draft.pop("binding")
    elif defect == "credential_ref":
        draft["target"]["auth"] = {"accounts": [{"ref": "customer", "role": "customer", "required": True,
                                                "credential_ref": "other-task"}]}
    elif defect == "auth.setup":
        draft["target"]["auth"] = {"accounts": [{"ref": "customer", "role": "customer", "required": True}]}
    else:
        draft["target"]["assets"][0]["required_checks"][0]["skill"] = defect
    worker, _task_value, _owner = _task(
        isolated_dast,
        Researcher(
            {
                "decision": "propose",
                "message": "Review",
                "notes": "Keep the observed login",
                "drafts": [draft],
            }
        ),
    )
    result = worker.run_once()
    assert result.state == OnboardingState.FAILED
    assert defect in result.research_error
    assert result.proposal is None
    assert worker.runtime.load_spec("researched") is None


def test_a_completed_preparation_hands_research_its_output_and_its_log_as_what_each_is(isolated_dast):
    """Research reads what a recipe built as a mounted file. The output must arrive as an artifact and the
    log as a document, each under the digest of the bytes the recipe left: an output mounted as a document
    is read as notes, and a digest of anything else lets research cite a file that is not the one it read.
    """
    import hashlib

    from dastlib.domain.onboarding_resources import ResourceKind
    from dastlib.onboarding.store import task_storage_key
    from dastlib.preparation.executor import operation_directory

    worker, task, _owner = _task(isolated_dast, Researcher({"decision": "continue", "message": "m", "notes": "n"}))
    built, log = b"prepared application bundle\n", b"build finished\n"
    receipt = PreparationReceipt(
        key="build-app", digest="request-digest", purpose="build", description="Build the application",
        profile="python", image_id="image-1", container="container-1", state="completed", exit_code=0,
        artifacts={"app.tar": hashlib.sha256(built).hexdigest()},
    )
    directory = operation_directory(worker.preparation.executor.root, task_storage_key(task), receipt.key)
    (directory / "output").mkdir(parents=True)
    (directory / "output" / "app.tar").write_bytes(built)
    (directory / "evidence.log").write_bytes(log)

    mounts = worker.preparation.evidence_mounts(task.model_copy(update={"preparation": [receipt]}))

    by_name = {mount.resource.name: mount for mount in mounts}
    assert sorted(by_name) == ["app.tar", "evidence.log"]
    output, evidence = by_name["app.tar"], by_name["evidence.log"]
    assert (output.resource.kind, output.resource.digest) == (ResourceKind.ARTIFACT, hashlib.sha256(built).hexdigest())
    assert (evidence.resource.kind, evidence.resource.digest) == (
        ResourceKind.DOCUMENT, hashlib.sha256(log).hexdigest())
    assert output.source == directory / "output" / "app.tar"
    assert output.destination.startswith("/resources/") and output.destination.endswith("/app.tar")
    assert output.resource.size == len(built)


def test_deferred_account_contract_reaches_phase_one_without_inventing_credentials(isolated_dast):
    from dastlib.domain.workflow_models import WorkflowJob
    from dastlib.workflow.agent_input_context import _Projection
    from dastlib.workflow.agent_input_projection import project_account

    draft = _draft()
    procedure = "Register a separate customer tenant through the approved invitation flow; verify login and tenant ID."
    draft["target"]["auth"] = {
        "setup": "accounts.md",
        "accounts": [{"ref": "secondary", "role": "customer in a second tenant", "tier": "test",
                      "privilege": "low", "required": True, "provisioning": "self-service"}],
    }
    draft["files"] = {"accounts.md": procedure}
    worker, task, _owner = _task(isolated_dast, Researcher({
        "decision": "propose", "message": "Register the agreed second tenant during Phase 1",
        "notes": "Operator agreed the customer role and tenant boundary", "drafts": [draft],
        "limitations": ["The second account will be registered and its login verified in Phase 1"],
    }))
    proposed = worker.run_once()
    assert proposed.state == OnboardingState.PROPOSED
    worker.store.approve(task.owner, task.id, "approve", expected_revision=proposed.revision,
                         proposal_digest=proposed.proposal_digest)
    assert worker.publisher.publish(task.owner, task.id).state == OnboardingState.PUBLISHED
    spec = worker.runtime.load_valid_spec("researched")
    isolated_dast.bootstrap("account-handoff", "researched")
    projection = _Projection(
        runs_dir=worker.runtime.layout.runs_dir, run_id="account-handoff",
        project_root=worker.runtime.layout.project_root, reports_dir="", boundary=(), target_spec=spec,
    )
    context = project_account(projection, WorkflowJob(agent_contract="account-provision")).context
    assert context.missing_account_refs == ("secondary@test",)
    assert context.provisioning_instructions.records["secondary@test"]["role"] == "customer in a second tenant"
    from pathlib import Path

    assert procedure in [
        (Path(worker.runtime.layout.project_root) / document).read_text()
        for document in context.provisioning_instructions.documents
    ]
    assert not load_credentials_store(worker.preparation.creds_path)


def _scripted_session(tmp_path, monkeypatch, script):
    """A research session whose model client is `script`."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(workspace))
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "onboarding-research.md").write_text("Investigate the assigned target.")
    executable = tmp_path / "model-transport"
    executable.write_text("#!/usr/bin/python3\n" + textwrap.dedent(script))
    executable.chmod(0o755)
    settings = ResearchSessionSettings(scan_cli=str(executable), stop_grace_seconds=0.05, poll_seconds=0.01)
    return ResearchSession(settings, corpus=corpus, redactor=ProjectRedactor([], []),
                           history_dir=tmp_path / "history"), workspace


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
def test_a_session_that_ends_on_a_refused_hand_in_reports_the_refusal(tmp_path, monkeypatch):
    session, workspace = _scripted_session(tmp_path, monkeypatch, """
        import json, sys
        sys.stdin.read()
        print(json.dumps({'type': 'result', 'subtype': 'error_max_structured_output_retries'}), flush=True)
    """)
    (workspace / REFUSAL_FILE).write_text("shop: target belongs to another integration")
    task = OnboardingTask(id="refused", owner="1", updated_at=1, request=OnboardingInput(prompt="Inspect target"))
    with pytest.raises(ResearchSessionError, match="belongs to another integration"):
        session.investigate(ResearchTurn(_claim(task), task, workspace, tmp_path, lambda: None))


def test_a_wait_for_the_model_is_told_once_until_the_model_answers(tmp_path, monkeypatch):
    session, workspace = _scripted_session(tmp_path, monkeypatch, "")
    refused = {"type": "system", "subtype": "api_retry", "error": "rate_limit", "error_status": 429}
    answered = {"type": "assistant", "message": {"content": [{"type": "text", "text": "Reading the documents"}]}}
    server_error = {**refused, "error": "server_error", "error_status": 500}

    def stream(*_args, record, **_services):
        for frame in (server_error, refused, refused, answered, refused):
            record(json.dumps(frame))

    monkeypatch.setattr(research_session_mod, "invoke_process", stream)
    task = OnboardingTask(id="waiting", owner="1", updated_at=1, request=OnboardingInput(prompt="Inspect target"))
    told = []
    turn = ResearchTurn(_claim(task), task, workspace, tmp_path, lambda: None,
                        progress=lambda **step: told.append(step))

    session._invoke(turn, ["model"], None, "packet")

    waits = {"said": research_session_mod.WAITS_FOR_MODEL}
    assert told == [waits, {"said": "Reading the documents"}, waits]


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
@pytest.mark.parametrize("corrected", [True, False])
@pytest.mark.parametrize("linger", [False, True], ids=["natural-exit", "post-result-notification"])
def test_research_repairs_output_in_the_same_session_without_repeating_research(
    tmp_path, corrected, linger, monkeypatch,
):
    session, workspace = _scripted_session(tmp_path, monkeypatch, f"""
        import json, os, sys, time
        from pathlib import Path
        instruction = sys.stdin.read()
        state = Path(os.environ['HOME']) / 'session.json'
        result = {{'decision': 'question'}}
        if '--resume' in sys.argv:
            assert sys.argv[sys.argv.index('--resume') + 1] == json.loads(state.read_text())['id']
            assert 'message' in instruction and {str(tmp_path / 'drafts')!r} in instruction
            assert '--session-id' not in sys.argv
            if {corrected!r}:
                result['message'] = 'Which deployment address?'
        else:
            assert not state.exists(), 'research was repeated instead of resumed'
            json.loads(instruction)
            state.write_text(json.dumps({{'id': sys.argv[sys.argv.index('--session-id') + 1]}}))
        frame = {{'type': 'result', 'subtype': 'success', 'structured_output': {{'result': result}}}}
        print(json.dumps(frame), flush=True)
        if {linger!r}:
            print(json.dumps({{'type': 'user', 'message': 'background task completed'}}), flush=True)
            time.sleep(60)
    """)
    task = OnboardingTask(id="correction", owner="1", updated_at=1, request=OnboardingInput(prompt="Inspect target"))
    accepted = []

    (tmp_path / "drafts").mkdir()

    def accept(result, _redact):
        accepted.append(result)
        return result

    turn = ResearchTurn(_claim(task), task, workspace, tmp_path / "drafts", lambda: None, accept=accept)
    if corrected:
        result = session.investigate(turn)
        assert result.message == "Which deployment address?"
        assert accepted == [result]
    else:
        with pytest.raises(AgentResultInvalid, match="then after correction.*message"):
            session.investigate(turn)
        assert accepted == []


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
@pytest.mark.parametrize("compatible", [False, True], ids=["native", "configured-backend"])
def test_research_transport_reuses_host_access_and_keeps_secrets_out_of_output(
    tmp_path, monkeypatch, compatible, isolated_dast, model_url,
):
    secret = "synthetic-model-token"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "private-native-subscription")
    monkeypatch.setenv("UNRELATED_PRIVATE_VALUE", "another-task")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("HOME", str(workspace))
    corpus = Path(isolated_dast.env["DAST_PROJ"]) / ".claude" / "commands"
    credentials = tmp_path / "credentials.json"
    backend_secret = "private-alternative-backend-token"
    credentials.write_text(json.dumps({"model": {"token": backend_secret}}))
    org = {
        "creds_path": str(credentials),
        "claude": {"backend": "local", "backends": {"local": {
            "base_url": model_url, "model": "local-model", "auth_token_ref": "model",
        }}},
    } if compatible else {}
    executable = tmp_path / "model-transport"
    executable.write_text(
        "#!/usr/bin/python3\n"
        + "\n".join(
            [
                "import json, os, sys",
                "packet = json.load(sys.stdin)",
                "assert json.loads(os.environ['DAST_ONBOARDING_CLAIM'])['task_id'] == 'synthetic'",
                "assert 'assets' in json.load(open(packet['target_schema']))['properties']",
                "open(packet['drafts_directory'] + '/written', 'w').close()",
                "assert os.environ['UNRELATED_PRIVATE_VALUE'] == 'another-task'",
                "assert '--restricted' not in sys.argv and '--tools' not in sys.argv",
                "assert 'Bash' in sys.argv[sys.argv.index('--allowedTools') + 1]",
                *([
                    "assert not os.environ.get('ANTHROPIC_API_KEY')",
                    "assert 'CLAUDE_CODE_OAUTH_TOKEN' not in os.environ",
                    f"assert os.environ['ANTHROPIC_BASE_URL'] == {model_url!r}",
                    "assert os.environ['ANTHROPIC_MODEL'] == 'local-model'",
                    f"assert os.environ['ANTHROPIC_AUTH_TOKEN'] == {backend_secret!r}",
                    f"assert {backend_secret!r} not in ' '.join(sys.argv)",
                ] if compatible else ["assert os.environ['ANTHROPIC_API_KEY'] == 'synthetic-model-token'"]),
                f"assert open({str(tmp_path / 'private')!r}).read() == 'foreign secret'",
                "prompt_path = sys.argv[sys.argv.index('--append-system-prompt-file') + 1]",
                "assert open(prompt_path).read(), 'research prompt must be readable inside the sandbox'",
                f"assert open({str(corpus / 'onboard-target.md')!r}).read(), 'onboarding contract must be readable'",
                "print(json.dumps({'type': 'result', 'subtype': 'success', 'structured_output': "
                "{'result': {'decision': 'question', 'message': 'Provide the archive; my key is ' + "
                "os.environ.get('ANTHROPIC_AUTH_TOKEN', os.environ.get('ANTHROPIC_API_KEY'))}}}))",
            ]
        )
    )
    executable.chmod(0o755)
    (tmp_path / "private").write_text("foreign secret")
    if compatible:
        # A compatible backend researches only once it has passed acceptance.
        model_acceptance.write_record(tmp_path / "history", model_acceptance.AcceptanceRecord(
            identity=model_acceptance.BackendIdentity.of(claude_backend.selected_backend(org, {})[1]),
            probes=[model_acceptance.ProbeOutcome(probe=probe, passed=True) for probe in model_acceptance.ProbeName],
        ))
    session = ResearchSession(
        ResearchSessionSettings(scan_cli=str(executable)),
        corpus=corpus,
        redactor=ProjectRedactor([(secret, "model")], []),
        org=org,
        history_dir=tmp_path / "history",
    )
    task = OnboardingTask(
        id="synthetic",
        owner="1",
        updated_at=1,
        request=OnboardingInput(prompt="Inspect archive"),
    )
    checks = threading.Event()
    result = session.investigate(ResearchTurn(_claim(task), task, workspace, tmp_path, checks.set))
    assert checks.is_set()
    assert result.decision == "question"
    assert secret not in result.model_dump_json()
    assert backend_secret not in result.model_dump_json()
    assert not list(workspace.rglob("connection-*.json"))


def test_recipe_uses_existing_store_reference_without_a_task_grant(isolated_dast, tmp_path, monkeypatch):
    session = Researcher(
        {
            "decision": "execute",
            "message": "Verify the member identity",
            "notes": "Login probe",
            "operation": {
                "key": "identity",
                "profile": "probe",
                "purpose": "probe",
                "description": "Read the current identity",
                "argv": ["python3", "/recipe/probe.py"],
                "credential_refs": ["member"],
            },
        }
    )
    worker, task, _owner = _task(isolated_dast, session)
    credentials = tmp_path / "credentials.json"
    credentials.write_text(
        json.dumps(
            {"member": {"password": "synthetic-member-password"}, "foreign": {"token": "synthetic-foreign-token"}}
        )
    )
    worker.runtime.settings.org.update(
        creds_path=str(credentials),
        preparation={
            "profiles": {
                "probe": {"image": "configured-probe-image", "description": "Identity probe"},
            }
        },
    )
    worker = OnboardingWorker(worker.runtime, session=session)
    delivered = []

    def execute(namespace, request, *, inputs, credentials, guard):
        guard()
        delivered.append(credentials)
        return PreparationReceipt(
            key=request.key,
            digest="synthetic-receipt",
            purpose=request.purpose,
            description=request.description,
            profile=request.profile,
            image_id="synthetic-image",
            container="synthetic-container",
            state="completed",
            exit_code=0,
        )

    monkeypatch.setattr(worker.preparation.executor, "execute", execute)
    result = worker.run_once()
    assert delivered == [{"member": {"password": "synthetic-member-password"}}]
    assert result.input_revision == task.input_revision
    assert result.preparation[0].key == "identity"
    assert result.pending_preparation is None
    assert "synthetic-member-password" not in result.model_dump_json()


def test_optional_aws_uses_host_profile_and_unavailable_session_leaves_research_running(isolated_dast, monkeypatch):
    worker, _task_value, _owner = _task(
        isolated_dast,
        Researcher(
            {
                "decision": "discover-aws",
                "message": "Check the deployment identity",
                "notes": "HTTP surface remains available",
                "aws": {"profile": "host-session", "stand": "test", "regions": ["test-region"]},
            }
        ),
    )

    from dastlib.domain.target_context_models import AwsDeploymentContext

    called = []
    def unavailable(stand, discovery, tier, *, guard):
        called.append(tier.aws_profile)
        return tier.aws_profile, AwsDeploymentContext()

    monkeypatch.setattr("dastlib.onboarding.aws_research.aws_context_for_target", unavailable)
    result = worker.run_once()
    assert result.state == OnboardingState.QUEUED
    assert called == ["host-session"]
    notes = worker.admission.prepare_notes(result).read_text()
    assert "unavailable" in notes and "HTTP surface remains available" in notes


def test_cleanup_failure_does_not_stop_unrelated_onboarding(isolated_dast, monkeypatch):
    worker, task, _owner = _task(
        isolated_dast,
        Researcher(
            {
                "decision": "question",
                "message": "Which fixture should be populated?",
                "notes": "Inspect access",
            }
        ),
    )
    claim = worker.store.claim(lease_seconds=60)
    pending = worker.store.request_preparation(
        claim,
        PreparationRequest(
            key="stopped",
            purpose="provision",
            description="Create fixture",
            profile="installed",
            argv=("python3", "/recipe/fixture.py"),
        ),
    )
    worker.store.cancel(task.owner, task.id, "cancel", expected_revision=pending.revision)
    second = worker.store.create(task.owner, "next", OnboardingInput(prompt="Inspect another application"))

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("daemon unavailable")

    monkeypatch.setattr(worker.preparation.executor, "interrupt", unavailable)
    result = worker.run_once()
    assert result.id == second.id
    assert result.state == OnboardingState.WAITING
    assert worker.store.get(task.owner, task.id).pending_preparation is not None


def test_private_access_attachment_is_consumed_into_task_owned_secret_references(isolated_dast, tmp_path):
    session = Researcher(
        {"decision": "question", "message": "Which sample records should be created?", "notes": "Inspect fixtures"}
    )
    worker, task, _owner = _task(isolated_dast, session)
    credentials = tmp_path / "credentials.json"
    worker.runtime.settings.org["creds_path"] = str(credentials)
    worker = OnboardingWorker(worker.runtime, session=session)
    resources = ResourceStore(worker.store)
    secret = "synthetic-uploaded-password"
    resource, attached = resources.attach(
        task.owner,
        task.id,
        ResourceUploadCommand(
            request_id="private-access",
            expected_revision=task.revision,
            values=ResourceInput(name="access.json", kind="credentials"),
        ),
        io.BytesIO(json.dumps({"member": {"password": secret, "_role": "member"}}).encode()),
    )
    _resource, temporary = resources.resolve(task.owner, task.id, resource.id)
    result = worker.run_once()
    assert result.state == OnboardingState.WAITING
    assert not temporary.exists()
    imported = worker.store.resource(task.owner, task.id, resource.id)
    assert imported.consumed
    assert len(imported.credential_refs) == 1
    assert load_credentials_store(credentials)[imported.credential_refs[0]]["password"] == secret
    assert secret not in result.model_dump_json()
    assert resources.materialize(result, tmp_path / "visible-inputs") == ()
    worker.store.add_message(task.owner, task.id, "reply", expected_revision=result.revision, body="Create two tenants")
    resumed = worker.run_once()
    assert resumed.state == OnboardingState.WAITING
    assert len(load_credentials_store(credentials)) == 1
    assert resumed.input_revision == attached.input_revision + 1
    replacement, revised = resources.attach(
        task.owner, task.id,
        ResourceUploadCommand(
            request_id="replace-access", expected_revision=resumed.revision,
            values=ResourceInput(name="new-access.json", kind="credentials", replaces=resource.id),
        ),
        io.BytesIO(json.dumps({"member": {"password": "replacement-test-password"}}).encode()),
    )
    replaced = worker.run_once()
    assert replaced.state == OnboardingState.WAITING
    current = worker.store.resource(task.owner, task.id, replacement.id)
    assert set(imported.credential_refs).isdisjoint(current.credential_refs)
    assert load_credentials_store(credentials)[current.credential_refs[0]]["password"] == "replacement-test-password"
    assert replaced.input_revision == revised.input_revision
