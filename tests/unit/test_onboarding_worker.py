"""Research decisions flow through normal validation, approval and activation owners."""

import io
import json
import shutil
import subprocess
import sys
import textwrap
import threading
import zipfile
from pathlib import Path

import pytest
from dastlib.credentials_store import load_credentials_store
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingState, OnboardingTask, TargetKind, TaskAccess
from dastlib.domain.onboarding_resources import ResourceInput, ResourceUploadCommand
from dastlib.domain.source_models import SourceOrigin
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.gateway import integrators
from dastlib.onboarding.research_models import ResearchResult
from dastlib.onboarding.research_session import ResearchResultInvalid, ResearchSession, ResearchSessionSettings
from dastlib.onboarding.resources import ResourceStore
from dastlib.onboarding.worker import OnboardingWorker
from dastlib.preparation.models import PreparationReceipt, PreparationRequest
from dastlib.registry.spec_models import SourcePin
from dastlib.scenarios import registry as scenarios
from dastlib.scenarios.source_driven.spec_models import SourceDrivenTargetSpec
from dastlib.secret_scrub import ProjectRedactor
from dastlib.workflow import agent_input_context, agent_input_projection, facts
from git import Actor, Repo


class Researcher:
    def __init__(self, result, during=None, result_model=ResearchResult):
        self.result = result_model.model_validate(result)
        self.during = during
        self.packets = []

    def investigate(self, task, workspace, *, guard, resources=(), accept=None):
        guard()
        self.packets.append(task)
        if self.during:
            self.during(task)
        guard()
        return accept(self.result) if accept else self.result


def _task(isolated_dast, session):
    isolated_dast.own_project()
    runtime = isolated_dast.load_runtime()
    with runtime.open_connection() as connection:
        owner, _token, _changed = integrators.ensure(
            connection,
            name="research-worker",
            cidrs=[],
            targets=[],
            policy=integrators.merge_policy({}),
            expires_at=None,
            now=runtime.now(),
            capabilities=["targets:onboard"],
        )
    worker = OnboardingWorker(runtime, session=session)
    task = worker.store.create(
        str(owner["id"]),
        "create",
        OnboardingInput(
            prompt="Investigate the example application",
            target_url="https://example.test",
        ),
    )
    return worker, task, owner


def _draft():
    return {
        "target": {
            "name": "researched",
            "description": "A researched target",
            "component_type": "api-backend",
            "product_family": "synthetic",
            "scenario_type": "blackbox",
            "environments": {
                "default_tier": "test",
                "test": {"host_template": "https://example.test", "rules": "full"},
            },
            "required_checks": [{"id": "AUTHN", "skill": "auth", "scope": "session identity"}],
            "integration": {
                "enabled": True,
                "scenarios": ["autonomous"],
                "autonomous": {"enabled": False},
                "parameters": {
                    "schema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {},
                    },
                    "defaults": {},
                },
            },
        },
        "binding": {"parameters": {}},
    }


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
    assert next_session.packets[0].research_notes == "Check session role"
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
@pytest.mark.parametrize("acquire", [False, True], ids=["existing", "acquired"])
def test_onboarding_reuses_granted_source_checkouts_and_publishes_existing_locations(
    isolated_dast, repository_names, acquire,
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
        def investigate(self, task, workspace, *, guard, resources=(), accept=None):
            assert len(resources) == len(repository_names)
            self.observed = tuple(source.source for source in resources)
            assert {source.resource.digest for source in resources} == set(commits.values())
            for name, source in zip(repository_names, resources, strict=True):
                assert (source.source / "app.py").read_text() == f"print('committed {name}')\n"
                assert not (source.source / ".git").exists()
                assert not (source.source / "local-password.txt").exists()
            # The common acceptance/correction seam rejects a different, ungranted host checkout.
            self.result.drafts[0].target.repos["application"] = "unrelated/application"
            with pytest.raises(ResearchResultInvalid, match="not granted"):
                accept(self.result)
            self.result.drafts[0].target.repos["application"] = "shared/application"
            original = self.result.drafts[0].target
            self.result.drafts[0].target = original.model_copy(update={"source_pin": [SourcePin.model_validate({
                "repo": "application", "resolve_from": {"repo": "other-target", "file": "revision.txt"},
                "resolve_pattern": "(.*)",
            })]})
            with pytest.raises(ResearchResultInvalid, match="other-target.*not granted"):
                accept(self.result)
            self.result.drafts[0].target = original
            return super().investigate(task, workspace, guard=guard, resources=resources, accept=accept)

    session = SourceResearcher({"decision": "propose", "message": "Review source coverage", "notes": "Source inspected",
                                "drafts": [draft]}, result_model=ResearchResult[SourceDrivenTargetSpec])
    worker, task, _owner = _task(isolated_dast, session)
    commits = {}
    origins = {}
    for name, location in locations.items():
        checkout = Path(worker.runtime.layout.target_sources_dir) / (f"upstream/{name}" if acquire else location)
        with Repo.init(checkout) as repository:
            (checkout / "app.py").write_text(f"print('committed {name}')\n")
            repository.index.add(["app.py"])
            actor = Actor("Acceptance", "acceptance@example.test")
            commits[name] = repository.index.commit("source", author=actor, committer=actor).hexsha
            if acquire:
                origins[name] = SourceOrigin(remote=str(checkout), initial_ref=commits[name])
        (checkout / "app.py").write_text("print('local changes')\n")
        (checkout / "local-password.txt").write_text("synthetic local-only password")
    task = worker.store.configure(task.owner, task.id, "source-mode", expected_revision=task.revision,
                                 request=task.request.model_copy(update={"target_kind": TargetKind.SOURCE}))
    worker.store.grant_access(task.owner, task.id, "source-grant", expected_revision=task.revision,
                             access=TaskAccess(source_repositories=locations, source_origins=origins))
    ready = worker.run_once()
    assert ready.state == OnboardingState.PROPOSED, ready.research_error or ready.messages[-1].body
    assert all(not path.exists() for path in session.observed), "research source exports must remain temporary"
    if acquire:
        # Another run may already have local work in the acquired checkout by the next dialogue turn.
        installed = Path(worker.runtime.layout.target_sources_dir) / locations["application"]
        (installed / "app.py").write_text("print('work owned by another run')\n")
        worker.store.add_message(task.owner, task.id, "continue-sources", expected_revision=ready.revision,
                                 body="Keep the same sources and review the proposal again")
        ready = worker.run_once()
        assert ready.state == OnboardingState.PROPOSED, ready.research_error
        assert (installed / "app.py").read_text() == "print('work owned by another run')\n"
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
                          "notes": "Snapshot inspected; deployed correspondence unverified", "drafts": [draft]},
                         result_model=ResearchResult[SourceDrivenTargetSpec])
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
    session.result.drafts[0].source_archives = {"application": attachment.id}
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
    denied = worker.run_once()
    assert denied.state == OnboardingState.FAILED
    assert "not granted" in denied.research_error
    with worker.runtime.open_connection() as connection:
        integrators.update(connection, owner["token_public_id"], targets=["service"], now=worker.runtime.now())
    worker.store.add_message(task.owner, task.id, "resume", expected_revision=denied.revision,
                             body="Service access is available; reuse its existing setup procedure.")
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
        draft["target"]["auth"] = {"accounts": [{"ref": "customer", "credential_ref": "other-task"}]}
    elif defect == "auth.setup":
        draft["target"]["auth"] = {"accounts": [{"ref": "customer", "role": "customer", "required": True}]}
    else:
        draft["target"]["required_checks"][0]["skill"] = defect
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
    from dastlib.onboarding.access import task_storage_key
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


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
@pytest.mark.parametrize("corrected", [True, False])
def test_research_repairs_output_in_the_same_session_without_repeating_research(tmp_path, corrected):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "onboarding-research.md").write_text("Investigate the assigned target.")
    executable = tmp_path / "model-transport"
    executable.write_text("#!/usr/bin/python3\n" + textwrap.dedent(f"""
        import json, os, sys
        from pathlib import Path
        instruction = sys.stdin.read()
        state = Path(os.environ['HOME']) / 'session.json'
        result = {{'decision': 'question', 'message': 'Which deployment address?'}}
        if '--resume' in sys.argv:
            assert sys.argv[sys.argv.index('--resume') + 1] == json.loads(state.read_text())['id']
            assert 'notes' in instruction and 'Do not run commands' in instruction
            assert '--session-id' not in sys.argv
            if {corrected!r}:
                result['notes'] = 'Previously researched evidence retained'
        else:
            assert not state.exists(), 'research was repeated instead of resumed'
            json.loads(instruction)
            state.write_text(json.dumps({{'id': sys.argv[sys.argv.index('--session-id') + 1]}}))
        print(json.dumps({{'type': 'result', 'subtype': 'success', 'structured_output': {{'result': result}}}}))
    """))
    executable.chmod(0o755)
    session = ResearchSession(ResearchSessionSettings(scan_cli=str(executable)), corpus=corpus,
                              redactor=ProjectRedactor([], []))
    task = OnboardingTask(id="correction", owner="1", updated_at=1, request=OnboardingInput(prompt="Inspect target"))
    accepted = []

    def accept(result):
        accepted.append(result)
        return result

    if corrected:
        result = session.investigate(task, workspace, guard=lambda: None, accept=accept)
        assert result.notes == "Previously researched evidence retained"
        assert accepted == [result]
    else:
        with pytest.raises(ResearchResultInvalid, match="then after correction.*notes"):
            session.investigate(task, workspace, guard=lambda: None, accept=accept)
        assert accepted == []


@pytest.mark.skipif(shutil.which("bwrap") is None, reason="requires a Linux namespace")
@pytest.mark.parametrize("compatible", [False, True], ids=["native", "configured-backend"])
def test_research_transport_runs_confined_without_host_credentials_or_secret_argv(
    tmp_path, monkeypatch, compatible, isolated_dast,
):
    secret = "synthetic-model-token"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "private-native-subscription")
    monkeypatch.setenv("UNRELATED_PRIVATE_VALUE", "another-task")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    corpus = Path(isolated_dast.env["DAST_PROJ"]) / ".claude" / "commands"
    credentials = tmp_path / "credentials.json"
    backend_secret = "private-alternative-backend-token"
    credentials.write_text(json.dumps({"model": {"token": backend_secret}}))
    org = {
        "creds_path": str(credentials),
        "claude": {"backend": "local", "backends": {"local": {
            "base_url": "http://localhost:11434", "model": "local-model", "auth_token_ref": "model",
        }}},
    } if compatible else {}
    executable = tmp_path / "model-transport"
    executable.write_text(
        "#!/usr/bin/python3\n"
        + "\n".join(
            [
                "import json, os, sys",
                "packet = json.load(sys.stdin)",
                "assert 'UNRELATED_PRIVATE_VALUE' not in os.environ",
                *([
                    "assert not os.environ.get('ANTHROPIC_API_KEY')",
                    "assert 'CLAUDE_CODE_OAUTH_TOKEN' not in os.environ",
                    "assert os.environ['ANTHROPIC_BASE_URL'] == 'http://localhost:11434'",
                    "assert os.environ['ANTHROPIC_MODEL'] == 'local-model'",
                    f"assert os.environ['ANTHROPIC_AUTH_TOKEN'] == {backend_secret!r}",
                    f"assert {backend_secret!r} not in ' '.join(sys.argv)",
                ] if compatible else ["assert os.environ['ANTHROPIC_API_KEY'] == 'synthetic-model-token'"]),
                f"assert not os.path.exists({str(tmp_path / 'private')!r})",
                "prompt_path = sys.argv[sys.argv.index('--append-system-prompt-file') + 1]",
                "assert open(prompt_path).read(), 'research prompt must be readable inside the sandbox'",
                "assert open('/corpus/onboard-target.md').read(), 'onboarding contract must be readable'",
                "print(json.dumps({'type': 'result', 'subtype': 'success', 'structured_output': "
                "{'result': {'decision': 'question', 'message': 'Please provide the source archive', "
                "'notes': packet['research_notes'], 'review': {'diagnostic': "
                "os.environ.get('ANTHROPIC_AUTH_TOKEN', os.environ.get('ANTHROPIC_API_KEY'))}}}}))",
            ]
        )
    )
    executable.chmod(0o755)
    (tmp_path / "private").write_text("foreign secret")
    session = ResearchSession(
        ResearchSessionSettings(scan_cli=str(executable)),
        corpus=corpus,
        redactor=ProjectRedactor([(secret, "model")], []),
        org=org,
    )
    task = OnboardingTask(
        id="synthetic",
        owner="1",
        updated_at=1,
        request=OnboardingInput(prompt="Inspect archive"),
        research_notes="Prior research survives",
    )
    checks = threading.Event()
    result = session.investigate(task, workspace, guard=checks.set)
    assert result.notes == task.research_notes
    assert checks.is_set()
    assert result.decision == "question"
    assert secret not in result.model_dump_json()
    assert backend_secret not in result.model_dump_json()
    assert not list(workspace.rglob("connection-*.json"))


def test_prompt_reference_requires_host_grant_before_recipe_receives_a_secret(isolated_dast, tmp_path, monkeypatch):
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
    refused = worker.run_once()
    assert "not granted" in refused.messages[-1].body
    assert refused.pending_preparation is None
    granted = worker.store.grant_access(
        task.owner, task.id, "grant", expected_revision=refused.revision, access=TaskAccess(credential_refs=("member",))
    )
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
    assert result.input_revision == granted.input_revision
    assert result.preparation[0].key == "identity"
    assert result.pending_preparation is None
    assert "synthetic-member-password" not in result.model_dump_json()


def test_optional_aws_does_not_stop_independent_research_or_call_an_ungranted_profile(isolated_dast, monkeypatch):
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

    def forbidden(*_args, **_kwargs):
        raise AssertionError("an ungranted AWS profile was used")

    monkeypatch.setattr("dastlib.onboarding.aws_research.aws_context_for_target", forbidden)
    result = worker.run_once()
    assert result.state == OnboardingState.QUEUED
    assert "not granted" in result.research_notes
    assert "HTTP surface remains available" in result.research_notes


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
    assert imported.credential_refs == result.access.credential_refs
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
    assert replaced.access.credential_refs == current.credential_refs
    assert set(imported.credential_refs).isdisjoint(replaced.access.credential_refs)
    assert load_credentials_store(credentials)[current.credential_refs[0]]["password"] == "replacement-test-password"
    assert replaced.input_revision == revised.input_revision
