"""Snapshots retain service coverage and distinguish observed deployment from repository pushes."""

import json
import subprocess

import pytest
from dastlib.registry.spec_models import AwsDiscovery, EnvironmentTier
from dastlib.run import snapshot_aws, snapshot_runtime


def test_service_inventory_does_not_lose_late_services_or_shared_task_definitions(monkeypatch):
    definitions = {f"service-{index:02d}": f"task-{index:02d}" for index in range(35)}
    definitions["version-service"] = "task-00"
    described = []

    def aws(command, **_kwargs):
        operation = command[2]
        parameters = json.loads(command[command.index("--cli-input-json") + 1])
        if operation == "list-services":
            result = list(definitions)
        elif operation == "describe-services":
            assert len(parameters["services"]) <= snapshot_aws.SERVICE_BATCH_SIZE
            result = {
                "services": [
                    {"name": service, "task_definition": definitions[service]} for service in parameters["services"]
                ],
                "failures": [],
            }
        elif operation == "describe-task-definition":
            definition = parameters["taskDefinition"]
            described.append(definition)
            result = {
                "registered_at": "2026-11-27T10:00:00Z",
                "images": [f"registry.example/{definition}:{container}" for container in ("app", "sidecar")],
            }
        else:
            raise AssertionError(f"unexpected AWS operation {operation}")
        return subprocess.CompletedProcess(command, 0, json.dumps(result), "")

    monkeypatch.setattr(snapshot_aws.subprocess, "run", aws)
    inventory = snapshot_aws.AWSInventory("profile")
    images = inventory.service_images(inventory.services("cluster", "region"), "region")
    assert [(row.service, row.image) for row in images] == [
        (service, f"registry.example/{definition}:{container}")
        for service, definition in definitions.items()
        for container in ("app", "sidecar")
    ]
    assert len(described) == len(set(definitions.values()))
    assert all(row.registered_at == "2026-11-27T10:00:00Z" for row in images)


@pytest.mark.parametrize("mode", ["rolling", "denied", "stable"])
def test_snapshot_never_mistakes_ecr_latest_or_task_definition_for_running_version(monkeypatch, mode):
    calls = []

    def aws(command, **_kwargs):
        operation = command[2]
        calls.append(operation)
        parameters = json.loads(command[command.index("--cli-input-json") + 1]) if "--cli-input-json" in command else {}
        results = {
            "get-caller-identity": "123456789012",
            "list-clusters": ["arn:aws:ecs:eu-west-1:123456789012:cluster/app__test"],
            "describe-images": {
                "tags": ["newest-unreleased"],
                "digest": "sha256:unreleased",
                "pushed_at": "2026-11-28",
            },
            "list-services": ["application"],
            "describe-services": {"services": [{"name": "application", "task_definition": "next-definition"}]},
            "describe-task-definition": {
                "images": ["registry.example/application:next"],
                "registered_at": "2026-10-01",
            },
            "list-tasks": [f"task-{index}" for index in range(105)],
        }
        if operation == "describe-tasks":
            assert len(parameters["tasks"]) <= snapshot_aws.TASK_BATCH_SIZE
            if mode == "denied":
                return subprocess.CompletedProcess(command, 254, "", "AccessDenied: synthetic private diagnostic")
            results[operation] = {
                "tasks": [
                    {
                        "task": task,
                        "status": "RUNNING",
                        "started_at": "2026-11-27T10:00:00Z",
                        "containers": [
                            {
                                "name": "app",
                                "status": "RUNNING",
                                "image": "registry.example/application:mutable",
                                "digest": "sha256:old" if mode == "rolling" and task == "task-0" else "sha256:current",
                            }
                        ],
                    }
                    for task in parameters["tasks"]
                ]
            }
        assert "--max-items" not in command and "--no-paginate" not in command
        return subprocess.CompletedProcess(command, 0, json.dumps(results[operation]), "")

    monkeypatch.setattr(snapshot_aws.subprocess, "run", aws)
    _, context = snapshot_runtime.aws_context_for_target(
        "test",
        AwsDiscovery(
            regions=["eu-west-1"], cluster_glob="app*", image_repo="application", version_service="application",
        ),
        EnvironmentTier(aws_profile="host-profile"),
    )
    assert context.repository_image.tags == ["newest-unreleased"]
    assert calls.count("describe-tasks") == 2
    if mode == "stable":
        assert context.version == "sha256:current"
        assert context.started_at == "2026-11-27T10:00:00Z"
    else:
        assert context.version == context.started_at == ""
    assert len(context.running_images) == (0 if mode == "denied" else 105)
    if mode == "denied":
        assert context.limitations
        assert "private diagnostic" not in context.model_dump_json()


def test_revoked_research_authority_prevents_the_next_cloud_request(monkeypatch):
    allowed = True
    calls = []

    def guard():
        if not allowed:
            raise PermissionError("grant revoked")

    def aws(command, **_kwargs):
        nonlocal allowed
        calls.append(command)
        allowed = False
        return subprocess.CompletedProcess(command, 0, '"123456789012"', "")

    monkeypatch.setattr(snapshot_aws.subprocess, "run", aws)
    with pytest.raises(PermissionError, match="grant revoked"):
        snapshot_runtime.aws_context_for_target(
            "test", AwsDiscovery(), EnvironmentTier(aws_profile="host-profile"), guard=guard,
        )
    assert len(calls) == 1
