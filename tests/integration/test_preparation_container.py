"""Real OCI acceptance; the engine has daemon access, its untrusted recipe does not."""

import hashlib
import io
import json
import os
import shutil
import uuid
import zipfile
from pathlib import Path

import pytest
import yaml
from dastlib import run_folder
from dastlib.credentials_store import CredentialChanges, apply_credentials, load_credentials_store
from dastlib.domain.operation_models import OperationState
from dastlib.domain.workflow_models import WorkflowJob
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.executor import PreparationExecutor, operation_directory
from dastlib.preparation.models import PreparationReceipt, PreparationRequest, PreparationSettings
from dastlib.run import runner_operation
from dastlib.secret_scrub import ProjectRedactor
from dastlib.source_archives import SourceArchive, retain_source_archive
from dastlib.workflow import operations
from dastlib.workflow.store import WorkflowStore
from git import Actor, Repo

IMAGE = os.environ.get("DAST_PREPARATION_TEST_IMAGE", "")
pytestmark = pytest.mark.skipif(
    not IMAGE or not shutil.which("docker"), reason="requires the isolated OCI acceptance lane"
)


def test_run_builds_and_executes_approved_archive_without_a_git_checkout(isolated_dast, monkeypatch):
    isolated_dast.own_project()
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["preparation"] = {"profiles": {"python": {"description": "Isolated source build", "image": IMAGE}}}
    config_path = isolated_dast.root / "org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    for name, value in isolated_dast.env.items():
        if name.startswith("DAST_"):
            monkeypatch.setenv(name, value)
    runtime = isolated_dast.load_runtime()
    content = io.BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        archive.writestr("__main__.py", "print('approved archive build')\n")
    content.seek(0)
    identity = SourceArchive(sha256=hashlib.sha256(content.getvalue()).hexdigest(), provenance="Release snapshot")
    retain_source_archive(runtime.layout.instance_root, content, identity)
    isolated_dast.add_target("archive-build", {
        "name": "archive-build", "description": "Archive build acceptance", "product_family": "acceptance",
        "component_type": "api-backend", "scenario_type": "source-driven",
        "sources": [{"artifact": "application", "archive": identity.model_dump(), "path": ".", "role": "source"}],
        "environments": {"default_tier": "test", "test": {"host": "https://application.example.test", "rules": "full"}},
        "required_checks": [{"id": "SOURCE", "skill": "auth", "scope": "application"}],
    })
    run_id = "archive-source-build"
    isolated_dast.run("workflow-bootstrap", run_id, "--target", "archive-build", "--mode", "attended",
                      "--connection", "direct", "--stand", "test", "--tier", "test", "--type", "deep",
                      "--env-rules", "full")
    isolated_dast.arm(run_id, "archive-build", tier="test", env_rules="full")
    store = WorkflowStore(runtime.layout.runs_dir, layout=runtime.layout, load_spec=runtime.load_spec,
                          project_root=runtime.layout.project_root, redactor=ProjectRedactor([], []))
    store.add_job(run_id, WorkflowJob(job_id="build", agent_contract="environment-preparation", phase="3",
                                     agent_execution_version=1, launch_mode="attended", env_rules="full"))
    held = store.claim(run_id, "acceptance", job_id="build")
    request = PreparationRequest(
        key="build", purpose="build", description="Build and execute approved archive", profile="python",
        resource_refs=("source:application",), argv=("python3", "/recipe/build.py"), files={"build.py":
            "from pathlib import Path\nimport subprocess, zipapp\n"
            "assert not Path('/sources/application/.git').exists()\n"
            "zipapp.create_archive('/sources/application', '/output/application.pyz')\n"
            "result = subprocess.check_output(['python3', '/output/application.pyz'], text=True)\n"
            "assert result.strip() == 'approved archive build', result\n"
            "Path('/output/result.txt').write_text(result)\n"},
    )
    store.wait_for_operation(run_id, "build", held.claim_token, attempt=held.attempt, request=request)
    assert operations.next_action(store, run_id).job_id == "build"
    runner_operation.execute(store, run_id, "build", held.claim_token, attempt=held.attempt, layout=runtime.layout)
    operation = next(row for row in store.ledger(run_id).jobs if row.job_id == "build").operations[-1]
    assert operation.state == "completed", operation.detail
    output = Path(run_folder.run_dir(runtime.layout.runs_dir, run_id)) / "artifacts/operations" / operation.operation_id
    assert (output / "output/result.txt").read_text().strip() == "approved archive build"


def test_run_builds_pinned_repositories_and_submodule_instead_of_changed_working_copies(isolated_dast, monkeypatch):
    isolated_dast.own_project()
    config = yaml.safe_load(Path(isolated_dast.env["DAST_ORG_CONFIG"]).read_text())
    config["preparation"] = {"profiles": {"python": {"description": "Isolated source build", "image": IMAGE}}}
    config_path = isolated_dast.root / "org.yaml"
    config_path.write_text(yaml.safe_dump(config))
    isolated_dast.env["DAST_ORG_CONFIG"] = str(config_path)
    for name, value in isolated_dast.env.items():
        if name.startswith("DAST_"):
            monkeypatch.setenv(name, value)
    runtime = isolated_dast.load_runtime()
    source = Path(runtime.layout.target_sources_dir) / "application"
    library = Path(runtime.layout.target_sources_dir) / "library"
    author = Actor("Acceptance", "acceptance@example.test")
    with Repo.init(library) as repository:
        (library / "shared.py").write_text("SHARED = 'pinned library'\n")
        repository.index.add(["shared.py"])
        library_commit = repository.index.commit("library", author=author, committer=author).hexsha
    with Repo.init(source) as repository, Repo.init(isolated_dast.root / "dependency") as dependency:
        dependency_path = Path(dependency.working_tree_dir) / "value.py"
        dependency_path.write_text("VALUE = 'pinned dependency'\n")
        dependency.index.add(["value.py"])
        dependency.index.commit("dependency", author=author, committer=author)
        (source / "__main__.py").write_text(
            "from dependency.value import VALUE\nfrom shared import SHARED\nprint(VALUE + ' / ' + SHARED)\n"
        )
        repository.create_submodule("dependency", "dependency", url=dependency.working_tree_dir,
                                    env={"GIT_ALLOW_PROTOCOL": "file"})
        repository.index.add(["__main__.py", ".gitmodules"])
        pinned = repository.index.commit("application", author=author, committer=author).hexsha
    isolated_dast.add_target("source-build", {
        "name": "source-build", "description": "Local source build acceptance", "product_family": "acceptance",
        "component_type": "api-backend", "scenario_type": "source-driven",
        "repos": {"application": "application", "library": "library"},
        "sources": [{"repo": "application", "path": ".", "role": "application"},
                    {"repo": "library", "path": ".", "role": "shared library"}],
        "environments": {"default_tier": "test", "test": {"host": "https://application.example.test", "rules": "full"}},
        "auth": {"methods": [], "accounts": []}, "schema_urls": {},
        "required_checks": [{"id": "SOURCE", "skill": "auth", "scope": "application"}],
    })
    run_id = "pinned-source-build"
    isolated_dast.run("workflow-bootstrap", run_id, "--target", "source-build", "--mode", "attended",
                      "--connection", "direct", "--stand", "test", "--tier", "test", "--type", "deep",
                      "--env-rules", "full")
    isolated_dast.arm(run_id, "source-build", tier="test", env_rules="full")
    with Repo(library) as repository:
        (library / "shared.py").write_text("SHARED = 'new library'\n")
        repository.index.add(["shared.py"])
        repository.index.commit("new library", author=author, committer=author)
    (library / "shared.py").write_text("SHARED = 'dirty library'\n")
    # Both tracked dirty files and an untracked credential must be absent from the build input.
    (source / "__main__.py").write_text("raise RuntimeError('unreviewed working copy')\n")
    (source / "dependency/value.py").write_text("VALUE = 'unreviewed dependency'\n")
    with Repo(source / "dependency") as dependency, Repo(source) as repository:
        dependency.index.add(["value.py"])
        dependency.index.commit("new dependency", author=author, committer=author)
        repository.git.add("--", "__main__.py", "dependency")
        repository.index.commit("new application", author=author, committer=author)
    (source / "__main__.py").write_text("raise RuntimeError('unreviewed working copy, dirty')\n")
    (source / "dependency/value.py").write_text("VALUE = 'unreviewed dependency, dirty'\n")
    (source / "local-secret.txt").write_text("synthetic-workspace-secret")
    store = WorkflowStore(runtime.layout.runs_dir, layout=runtime.layout, load_spec=runtime.load_spec,
                          project_root=runtime.layout.project_root, redactor=ProjectRedactor([], []))
    store.add_job(run_id, WorkflowJob(job_id="build", agent_contract="environment-preparation", phase="3",
                                     agent_execution_version=1, launch_mode="attended", env_rules="full"))
    held = store.claim(run_id, "acceptance", job_id="build")
    request = PreparationRequest(
        key="build", purpose="build", description="Build and execute the pinned source", profile="python",
        resource_refs=("source:application", "source:library"), argv=("python3", "/recipe/build.py"), files={"build.py":
            "from pathlib import Path\nimport shutil, subprocess, zipapp\n"
            "assert not Path('/sources/application/.git').exists()\n"
            "assert not Path('/sources/library/.git').exists()\n"
            "assert not Path('/sources/application/local-secret.txt').exists()\n"
            "shutil.copytree('/sources/application', '/work/application')\n"
            "shutil.copy('/sources/library/shared.py', '/work/application/shared.py')\n"
            "zipapp.create_archive('/work/application', '/output/application.pyz')\n"
            "result = subprocess.check_output(['python3', '/output/application.pyz'], text=True)\n"
            "assert result.strip() == 'pinned dependency / pinned library', result\n"
            "Path('/output/result.txt').write_text(result)\n"},
    )
    store.wait_for_operation(run_id, "build", held.claim_token, attempt=held.attempt, request=request)
    assert operations.next_action(store, run_id).job_id == "build"
    runner_operation.execute(store, run_id, "build", held.claim_token, attempt=held.attempt, layout=runtime.layout)
    operation = next(row for row in store.ledger(run_id).jobs if row.job_id == "build").operations[-1]
    assert operation.state == "completed", operation.detail
    output = Path(run_folder.run_dir(runtime.layout.runs_dir, run_id)) / "artifacts/operations" / operation.operation_id
    assert (output / "output/result.txt").read_text().strip() == "pinned dependency / pinned library"
    intent = json.loads((operation_directory(Path(runtime.layout.preparation_dir),
                        f"run:{run_id}:job:build", "build") / "intent.json").read_text())
    assert intent["inputs"]["/sources/application"] == pinned
    assert intent["inputs"]["/sources/library"] == library_commit
    assert "unreviewed working copy" in (source / "__main__.py").read_text()


def test_cleanup_refuses_a_running_container_that_does_not_belong_to_its_receipt():
    transport = ContainerExecutor(PreparationSettings())
    name = "dast-ownership-test-" + uuid.uuid4().hex
    transport.command(
        "run", "--detach", "--name", name, "--network", "none", "--cap-drop", "ALL", "--read-only", IMAGE, "sleep", "60"
    )
    try:
        receipt = PreparationReceipt(
            key="operation",
            digest="different-operation",
            purpose="probe",
            description="A stale receipt",
            profile="test",
            image_id=IMAGE,
            container=name,
            state="running",
        )
        with pytest.raises(RuntimeError, match="identity"):
            transport.stop(receipt)
        with pytest.raises(RuntimeError, match="identity"):
            transport.retire(receipt)
        assert transport.inspect(name).state.running
    finally:
        transport.command("rm", "--force", name)


@pytest.mark.parametrize("buildkit", [False, True], ids=["installed-toolchain", "dockerfile-toolchain"])
def test_real_build_credential_capture_and_restart_do_not_repeat_external_writes(tmp_path, buildkit, request):
    builder = os.environ.get("DAST_PREPARATION_TEST_BUILDER", "")
    if buildkit and not builder:
        pytest.skip("requires an explicitly selected test BuildKit builder")
    namespace = str(tmp_path)
    credentials = tmp_path / "credentials.json"
    package_access = {"package": {"password": "synthetic-private-package-password"}} if buildkit else {}
    if package_access:
        apply_credentials(credentials, CredentialChanges(updates=package_access))
    redactor = ProjectRedactor([], [], credential_path=str(credentials))
    settings = PreparationSettings.model_validate(
        {
            "poll_seconds": 0.1,
            "profiles": {
                "python": {
                    "description": "Synthetic application build and access probe",
                    "image": IMAGE,
                    "builder": builder,
                },
            },
        }
    )
    source = tmp_path / "source"
    source.mkdir()
    (source / "__main__.py").write_text("print('built application')\n")
    executor = PreparationExecutor(tmp_path / "operations", settings, creds_path=credentials, redactor=redactor)
    build_identity = uuid.uuid4().hex

    def cleanup():
        for key in ("build", "provision", "failed-build"):
            receipt_path = operation_directory(executor.root, namespace, key) / "receipt.json"
            if receipt_path.exists():
                name = json.loads(receipt_path.read_text())["container"]
                if executor.containers.inspect(name) is not None:
                    executor.containers.command("rm", "--force", name)
                if (
                    key == "build"
                    and buildkit
                    and executor.containers.command(
                        "image", "ls", "--quiet", "--filter", f"reference={name}:build"
                    ).strip()
                ):
                    executor.containers.command("image", "rm", name + ":build")

    request.addfinalizer(cleanup)
    build = PreparationRequest.model_validate(
        {
            "key": "build",
            "purpose": "build",
            "description": "Build the supplied Python application",
            "profile": "python",
            "argv": ["python3", "/recipe/build.py"],
            "files": {
                "build.py": "\n".join(
                    [
                        "import pathlib, subprocess",
                        "assert pathlib.Path('/application/__main__.py').exists()" if buildkit else "pass",
                        "assert not pathlib.Path('/var/run/docker.sock').exists()",
                        "assert not pathlib.Path('/workspace/dast/engine').exists()",
                        "for forbidden in ['/etc/host-modification', '/resources/source/__main__.py']:",
                        "    try: pathlib.Path(forbidden).write_text('bad')",
                        "    except OSError: pass",
                        "    else: raise AssertionError('host or source was writable')",
                        "subprocess.run(['python3', '-m', 'zipapp', '/resources/source', "
                        "'-o', '/output/app.pyz'], check=True)",
                    ]
                ),
                **(
                    {
                        "Dockerfile": f"FROM {IMAGE}\nCOPY . /application\nARG APPLICATION_BUILD\n"
                        'RUN --mount=type=secret,id=credentials python3 -c "import json, os; '
                        "print(os.environ['APPLICATION_BUILD']); "
                        "print(json.load(open('/run/secrets/credentials'))['package']['password'])\"\n"
                    }
                    if buildkit
                    else {}
                ),
            },
            "credential_refs": list(package_access),
            **(
                {
                    "build": {
                        "context": "/resources/source",
                        "dockerfile": "Dockerfile",
                        "arguments": {"APPLICATION_BUILD": build_identity},
                    }
                }
                if buildkit
                else {}
            ),
        }
    )

    class LostBuildCompletion(ContainerExecutor):
        builds = 0

        def logged_command(self, arguments, *args, **kwargs):
            status = super().logged_command(arguments, *args, **kwargs)
            if arguments[0] == "buildx":
                self.builds += 1
                raise RuntimeError("build response lost after image export")
            return status

    if buildkit:
        transport = LostBuildCompletion(settings)
        executor = PreparationExecutor(
            executor.root, settings, creds_path=credentials, redactor=redactor, containers=transport
        )
        with pytest.raises(RuntimeError, match="build response lost"):
            executor.execute(
                namespace,
                build,
                inputs=[(source, "/resources/source", "synthetic-source-v1")],
                credentials=package_access,
                guard=lambda: None,
            )
    built = executor.execute(
        namespace,
        build,
        inputs=[(source, "/resources/source", "synthetic-source-v1")],
        credentials=package_access,
        guard=lambda: None,
    )
    assert built.state == OperationState.COMPLETED
    assert executor.containers.inspect(built.container) is None
    assert not (operation_directory(executor.root, namespace, "build") / "secrets/credentials.json").exists()
    if buildkit:
        assert transport.builds == 1
        build_log = operation_directory(executor.root, namespace, "build") / "build.log"
        assert package_access["package"]["password"] not in build_log.read_text()
        assert "redacted" in build_log.read_text()
        assert build_identity in build_log.read_text()
        history = transport.command("buildx", "history", "ls", "--builder", builder, "--format", "{{json .}}")
        metadata = json.loads((build_log.parent / "build-metadata.json").read_text())
        assert not any(json.loads(line)["ref"] == metadata["buildx.build.ref"] for line in history.splitlines())
    assert set(built.artifacts) == {"app.pyz"}
    artifact = operation_directory(executor.root, namespace, "build") / "output/app.pyz"

    class LostCompletion(ContainerExecutor):
        def wait(self, *args, **kwargs):
            super().wait(*args, **kwargs)
            raise RuntimeError("worker lost completion before recording the receipt")

    class LostRetirement(ContainerExecutor):
        def retire(self, receipt):
            super().retire(receipt)
            raise RuntimeError("worker lost retirement after recording the receipt")

    provision = PreparationRequest.model_validate(
        {
            "key": "provision",
            "purpose": "provision",
            "description": "Create and verify a synthetic account and fixture",
            "profile": "python",
            "argv": ["python3", "/recipe/provision.py"],
            "files": {
                "provision.py": "\n".join(
                    [
                        "import json, pathlib, secrets, sqlite3, subprocess",
                        "subprocess.run(['python3', '/resources/app.pyz'], check=True)",
                        "db = sqlite3.connect('/work/accounts.sqlite')",
                        "db.execute('CREATE TABLE IF NOT EXISTS accounts (name TEXT, password TEXT, role TEXT)')",
                        "password = secrets.token_urlsafe(32)",
                        "db.execute('INSERT INTO accounts VALUES (?, ?, ?)', ('operator', password, 'member'))",
                        "db.commit()",
                        "assert db.execute('SELECT COUNT(*) FROM accounts').fetchone()[0] == 1",
                        "role = db.execute('SELECT role FROM accounts WHERE name=? AND password=?', "
                        "('operator', password)).fetchone()[0]",
                        "assert role == 'member'",
                        "pathlib.Path('/output/credentials.json').write_text("
                        "json.dumps({'member': {'password': password}}))",
                        "pathlib.Path('/output/identity.json').write_text("
                        "json.dumps({'identity': 'operator', 'role': role}))",
                        "print('saved credential', password)",
                    ]
                )
            },
        }
    )
    inputs = [(artifact, "/resources/app.pyz", built.artifacts["app.pyz"])]
    executor.prepare(namespace, provision, inputs=inputs, guard=lambda: None)
    changed_settings = settings.model_copy(update={"profiles": {
        "python": settings.profiles["python"].model_copy(update={"image": "unavailable-replacement-image"}),
    }})
    lost = PreparationExecutor(
        executor.root, changed_settings, creds_path=credentials, redactor=redactor,
        containers=LostCompletion(changed_settings),
    )
    with pytest.raises(RuntimeError, match="lost completion"):
        lost.execute(namespace, provision, inputs=inputs, credentials={}, guard=lambda: None)
    removed_profile = PreparationSettings(profiles={})
    retirement = PreparationExecutor(
        executor.root, removed_profile, creds_path=credentials, redactor=redactor,
        containers=LostRetirement(removed_profile),
    )
    with pytest.raises(RuntimeError, match="lost retirement"):
        retirement.execute(namespace, provision, inputs=inputs, credentials={}, guard=lambda: None)
    executor = PreparationExecutor(executor.root, removed_profile, creds_path=credentials, redactor=redactor)
    recovered = executor.execute(namespace, provision, inputs=inputs, credentials={}, guard=lambda: None)
    assert recovered.state == OperationState.COMPLETED
    assert executor.containers.inspect(recovered.container) is None
    assert len(recovered.credential_refs) == 1
    records = load_credentials_store(credentials)
    password = records[recovered.credential_refs[0]]["password"]
    directory = operation_directory(executor.root, namespace, "provision")
    assert password not in (directory / "evidence.log").read_text()
    assert "redacted" in (directory / "evidence.log").read_text()
    assert "credentials.json" not in recovered.artifacts
    assert not (directory / "output/credentials.json").exists()
    assert not (directory / "secrets/credentials.json").exists()
    assert not (directory / "work").exists()
    assert json.loads((directory / "output/identity.json").read_text())["role"] == "member"
    repeated = executor.execute(namespace, provision, inputs=inputs, credentials={}, guard=lambda: None)
    assert repeated == recovered
    with pytest.raises(ValueError, match="different recipe or input"):
        executor.execute(namespace, provision, inputs=[(artifact, "/resources/app.pyz", "changed-artifact")],
                         credentials={}, guard=lambda: None)
    with pytest.raises(ValueError, match="profile is not installed"):
        executor.execute(namespace, provision.model_copy(update={"key": "new-operation"}), inputs=inputs,
                         credentials={}, guard=lambda: None)
    assert (source / "__main__.py").read_text() == "print('built application')\n"
    if buildkit:
        executor = PreparationExecutor(executor.root, settings, creds_path=credentials, redactor=redactor)
        failed_build = build.model_copy(update={
            "key": "failed-build",
            "files": {**build.files, "Dockerfile": build.files["Dockerfile"] + "RUN false\n"},
            "build": build.build.model_copy(update={"arguments": {"APPLICATION_BUILD": uuid.uuid4().hex}}),
        })
        failed = executor.execute(
            namespace, failed_build, inputs=[(source, "/resources/source", "synthetic-source-v1")],
            credentials=package_access, guard=lambda: None,
        )
        assert failed.state == OperationState.FAILED
        failed_log = operation_directory(executor.root, namespace, "failed-build") / "build.log"
        assert package_access["package"]["password"] not in failed_log.read_text()
        assert "redacted" in failed_log.read_text()
        history = transport.command("buildx", "history", "ls", "--builder", builder, "--format", "{{json .}}")
        assert not any(json.loads(line)["name"].startswith(failed.container + "@") for line in history.splitlines())
