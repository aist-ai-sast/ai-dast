"""A running gateway sees instance publications through its real read-only Docker mounts."""

import json
import os
import shutil
import socket
import time
import uuid
from dataclasses import asdict
from pathlib import Path

import pytest
import yaml
from dastlib.domain.onboarding_models import OnboardingInput, OnboardingProposal, ProposedTarget
from dastlib.gateway import integrators
from dastlib.onboarding.runtime import publisher_for_runtime
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.models import PreparationSettings

from deployment.gateway.deployment_admin import instance_paths

IMAGE = os.environ.get("DAST_PREPARATION_TEST_IMAGE", "")
pytestmark = pytest.mark.skipif(not IMAGE or not shutil.which("docker"), reason="requires the OCI acceptance lane")


def test_running_gateway_discovers_and_refreshes_approved_instance_targets(isolated_dast, request):
    isolated_dast.own_project()
    isolated_dast.env["DAST_INSTANCE_ROOT"] = str(isolated_dast.root / "separate-instance")
    isolated_dast.run("init")
    runtime = isolated_dast.load_runtime()
    paths = instance_paths(
        project_root=Path(runtime.layout.project_root), instance_root=Path(runtime.layout.instance_root),
        history_root=isolated_dast.history_dir, container_history=Path("/var/lib/dast"),
    )
    transport = ContainerExecutor(PreparationSettings())
    enclosing = json.loads(transport.command("inspect", socket.gethostname()))[0]
    checkout = next(mount["Source"] for mount in enclosing["Mounts"] if mount["Destination"] == "/workspace")
    provisioning = isolated_dast.root / "provision-storage.yaml"
    provisioning.write_text(yaml.safe_dump([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {
            "dast_runner_user": str(os.getuid()), "dast_gateway_spool_gid": str(os.getgid()),
            "dast_gateway_instance_paths": asdict(paths),
        },
        "tasks": [
            {"name": "Create a root-owned empty instance", "ansible.builtin.file": {
                "path": runtime.layout.instance_root, "state": "directory", "owner": "0", "mode": "0755",
            }},
            {"ansible.builtin.include_tasks":
             "/workspace/deployment/roles/dast_gateway/tasks/instance_storage.yml"},
        ],
    }]))
    transport.command(
        "run", "--rm", "--user", "0:0", "--network", "none",
        "--mount", f"type=bind,src={checkout},dst=/workspace,readonly",
        "--mount", f"type=bind,src={isolated_dast.root},dst={isolated_dast.root}",
        IMAGE, "ansible-playbook", "-i", "localhost,", str(provisioning),
    )
    request.addfinalizer(lambda: transport.command(
        "run", "--rm", "--user", "0:0", "--network", "none",
        "--mount", f"type=bind,src={isolated_dast.root},dst={isolated_dast.root}",
        IMAGE, "chown", f"{os.getuid()}:{os.getgid()}", runtime.layout.instance_root,
    ))
    for path in (paths.sources, paths.private):
        # These writes run as the worker UID, while the assembly root stays root-owned.
        (Path(path) / "host-only.txt").write_text("Host-only source and preparation data")
    publisher = publisher_for_runtime(runtime)
    with runtime.open_connection() as connection:
        owner, token, _changed = integrators.ensure(
            connection, name="mount-acceptance", cidrs=["127.0.0.1/32"], targets=[],
            policy=integrators.merge_policy({}), expires_at=None, now=runtime.now(), capabilities=["targets:onboard"],
        )
    name = "dast-mount-acceptance-" + uuid.uuid4().hex
    arguments = [
        "run", "--detach", "--name", name, "--network", "none", "--cap-drop", "ALL", "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,nodev", "--mount", f"type=bind,src={checkout},dst=/workspace,readonly",
        "--mount", f"type=bind,src={runtime.layout.history_dir},dst=/var/lib/dast",
        "--env", "PYTHONPATH=/workspace/dast/engine", "--env", "DAST_PROJ=/workspace",
        "--env", f"DAST_INSTANCE_ROOT={runtime.layout.instance_root}",
        "--env", "DAST_HIST=/var/lib/dast", "--env", "DAST_DB=/var/lib/dast/history.db",
        "--env", "DAST_ORG_CONFIG=/tmp/no-org.yaml", "--env", f"DAST_TARGETS_ROOT={paths.targets}",
        "--env", f"TEST_TOKEN={token}",
    ]
    for mount in paths.target_mounts:
        arguments.extend(("--mount", f"type=bind,src={mount.source},dst={mount.target},readonly"))
    transport.command(
        *arguments, IMAGE, "gunicorn", "--chdir", "/workspace/dast/engine", "--bind", "127.0.0.1:8080",
        "--workers", "1", "--threads", "2", "integration_gateway:app",
    )

    def catalog():
        return json.loads(transport.command(
            "exec", name, "python3", "-c",
            "import os, urllib.request; "
            "r=urllib.request.Request('http://127.0.0.1:8080/integrations/v2/targets', "
            "headers={'Authorization': 'Bearer '+os.environ['TEST_TOKEN']}); "
            "print(urllib.request.urlopen(r).read().decode())",
        ))["targets"]

    try:
        deadline = time.monotonic() + 30
        while True:
            try:
                assert catalog() == []
                break
            except RuntimeError:
                if time.monotonic() >= deadline:
                    pytest.fail(transport.command("logs", name))
                time.sleep(0.2)
        started = transport.inspect(name).state.started_at
        revision = None
        previous_catalog = []
        for description in ("First reviewed application", "Updated reviewed application"):
            task = publisher.store.create(str(owner["id"]), description, OnboardingInput(prompt=description))
            draft = isolated_dast.root / task.id
            draft.mkdir()
            (draft / "target.yaml").write_text(yaml.safe_dump({
                "name": "application", "description": description, "scenario_type": "blackbox",
                "component_type": "api-backend", "product_family": "example",
                "environments": {"default_tier": "test", "test": {
                    "addresses": {"application": "https://example.test"}, "rules": "full"}},
                "assets": [{"id": "application",
                            "required_checks": [{"id": "PUBLIC", "skill": "auth", "scope": "public endpoints"}]}],
                "integration": {
                    "enabled": True, "scenarios": ["autonomous"], "autonomous": {"enabled": False},
                    "parameters": {
                        "schema": {
                            "$schema": "https://json-schema.org/draft/2020-12/schema",
                            "type": "object", "properties": {}, "additionalProperties": False,
                        },
                        "defaults": {},
                    },
                },
            }))
            manifest = publisher.bundles.prepare(draft)
            proposal = OnboardingProposal(summary=description, review={"coverage": "Public endpoints only"},
                                           targets=(ProposedTarget(
                target=manifest.target, revision=manifest.revision, replaces_revision=revision,
            ),))
            ready = publisher.store.finish(
                publisher.store.claim(lease_seconds=60), message=description, proposal=proposal,
            )
            assert catalog() == previous_catalog
            publisher.store.approve(task.owner, task.id, "approve-" + task.id,
                                    expected_revision=ready.revision, proposal_digest=ready.proposal_digest)
            published = publisher.publish(task.owner, task.id)
            assert published.state == "published", published.publication_error
            previous_catalog = catalog()
            assert len(previous_catalog) == 1
            assert previous_catalog[0]["display_name"] == description
            assert transport.inspect(name).state.started_at == started
            revision = manifest.revision
        # Both views of the bundles must be read-only, including the one below shared history.
        for mount in paths.target_mounts:
            with pytest.raises(RuntimeError):
                transport.command("exec", name, "touch", mount.target + "/unauthorized-write")
        for path in (paths.sources, paths.private):
            transport.command(
                "exec", name, "python3", "-c",
                "import pathlib, sys; assert not (pathlib.Path(sys.argv[1]) / 'host-only.txt').exists()", path,
            )
    finally:
        transport.command("rm", "--force", name)
