"""Host AWS inventory shared by scan snapshots and optional onboarding research."""

from __future__ import annotations

import fnmatch
import json
import subprocess

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel
from dastlib.domain.domain_base import Rows, Text, Texts
from dastlib.domain.target_context_models import AwsImageContext, AwsRepositoryImageContext, AwsRunningImageContext

# AWS DescribeServices and DescribeTasks request limits, not inventory truncation.
SERVICE_BATCH_SIZE = 10
TASK_BATCH_SIZE = 100


class ECSService(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)

    name: str
    task_definition: str


class ECSTaskDefinition(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)

    registered_at: Text = ""
    images: Texts = Field(default_factory=list)


class ECSTask(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, hide_input_in_errors=True)

    task: str
    status: str
    started_at: Text = ""
    containers: Rows[AwsRunningImageContext] = Field(default_factory=list)


class AWSInventory:
    """The engine's one way of calling the AWS CLI under a declared profile.

    `run` and `timeout` exist for the callers that need them — a preflight answers in seconds rather
    than at the hang backstop, and a test substitutes the CLI — so every caller shares the flags that
    keep the CLI from waiting on a pager or a prompt.
    """

    def __init__(self, profile, *, guard=None, run=None, timeout=kernel.HANG_BACKSTOP_SECONDS):
        self.profile = profile
        self.guard = guard
        self.run = run
        self.timeout = timeout
        self.limitations = []
        #: The CLI's own reason the last call failed — an expired login, an unknown profile, a denied role.
        self.last_failure = ""

    def _cli(self, *args):
        """One `aws` command for this profile, or `None` when it did not complete."""
        if self.guard:
            self.guard()
        command = ["aws", *args, "--profile", self.profile, "--no-cli-pager", "--no-cli-auto-prompt"]
        try:
            # Resolved at the call rather than bound as a default, so a substituted `subprocess.run` is
            # the one that runs.
            completed = (self.run or subprocess.run)(
                command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=self.timeout, check=False,
            )
        except (OSError, subprocess.SubprocessError) as error:
            self.last_failure = f"the AWS CLI did not complete: {error}"
            return None
        finally:
            if self.guard:
                self.guard()
        if completed.returncode:
            self.last_failure = kernel.one_line(completed.stderr or f"exit {completed.returncode}", 200)
        return completed

    def query(self, service, operation, *, region="", parameters=None, projection="@"):
        """Let AWS CLI own authentication and pagination; never interpret its text table."""
        arguments = [service, operation, "--output", "json", "--query", projection]
        if region:
            arguments.extend(("--region", region))
        if parameters:
            arguments.extend(("--cli-input-json", json.dumps(parameters)))
        response = self._cli(*arguments)
        if response is not None and response.returncode:
            self.limitations.append(f"{service}.{operation} unavailable in {region or 'default region'}")
            return None
        try:
            return json.loads(response.stdout) if response is not None else self._unusable(service, operation)
        except json.JSONDecodeError:
            self.last_failure = f"{service}.{operation} answered with something other than JSON"
            return self._unusable(service, operation)

    def _unusable(self, service, operation):
        self.limitations.append(f"{service}.{operation} returned no usable observation")

    def account_id(self):
        return self.query("sts", "get-caller-identity", projection="Account") or ""

    def configured(self, key):
        """One setting of this profile's own configuration; needs no session."""
        completed = self._cli("configure", "get", key)
        return completed.stdout.strip() if completed is not None and not completed.returncode else ""

    def cluster_for_stand(self, stand, regions, cluster_glob):
        for region in regions:
            arns = self.query("ecs", "list-clusters", region=region, projection="clusterArns") or []
            for arn in arns:
                # ECS resource is cluster/<name>; the stand suffix is the instance's naming convention.
                name = arn.rsplit("/", 1)[-1]
                if name.rsplit("__", 1)[-1] == stand and fnmatch.fnmatchcase(name, cluster_glob or "*"):
                    return name, region
        return "", ""

    def repository_image(self, repository, region) -> AwsRepositoryImageContext:
        image = self.query(
            "ecr",
            "describe-images",
            region=region,
            parameters={"repositoryName": repository},
            projection="reverse(sort_by(imageDetails,&imagePushedAt))[0].{tags:imageTags,digest:imageDigest,pushed_at:imagePushedAt}",
        )
        return AwsRepositoryImageContext(image_repo=repository, **(image or {}))

    def services(self, cluster, region) -> list[ECSService]:
        arns = (
            self.query("ecs", "list-services", region=region, parameters={"cluster": cluster}, projection="serviceArns")
            or []
        )
        services = []
        for start in range(0, len(arns), SERVICE_BATCH_SIZE):
            response = (
                self.query(
                    "ecs",
                    "describe-services",
                    region=region,
                    parameters={"cluster": cluster, "services": arns[start : start + SERVICE_BATCH_SIZE]},
                    projection="{services:services[].{name:serviceName,task_definition:taskDefinition},failures:failures}",
                )
                or {}
            )
            services.extend(ECSService.model_validate(row) for row in response.get("services") or [])
            if response.get("failures"):
                self.limitations.append("Some ECS services could not be described")
        return services

    def service_images(self, services: list[ECSService], region) -> list[AwsImageContext]:
        definitions: dict[str, ECSTaskDefinition] = {}
        rows = []
        for service in services:
            definition = service.task_definition
            if definition not in definitions:
                definitions[definition] = ECSTaskDefinition.model_validate(
                    self.query(
                        "ecs",
                        "describe-task-definition",
                        region=region,
                        parameters={"taskDefinition": definition},
                        projection="taskDefinition.{registered_at:registeredAt,images:containerDefinitions[].image}",
                    )
                    or {}
                )
            observed = definitions[definition]
            rows.extend(
                AwsImageContext(
                    service=service.name,
                    image=image,
                    task_definition=definition,
                    registered_at=observed.registered_at,
                )
                for image in observed.images
            )
        return rows

    def running_images(self, cluster, services: list[ECSService], region) -> list[AwsRunningImageContext]:
        rows = []
        for service in services:
            tasks = (
                self.query(
                    "ecs",
                    "list-tasks",
                    region=region,
                    parameters={"cluster": cluster, "serviceName": service.name, "desiredStatus": "RUNNING"},
                    projection="taskArns",
                )
                or []
            )
            for start in range(0, len(tasks), TASK_BATCH_SIZE):
                response = (
                    self.query(
                        "ecs",
                        "describe-tasks",
                        region=region,
                        parameters={"cluster": cluster, "tasks": tasks[start : start + TASK_BATCH_SIZE]},
                        projection="{tasks:tasks[].{task:taskArn,status:lastStatus,started_at:startedAt,containers:containers[].{name:name,status:lastStatus,image:image,digest:imageDigest}},failures:failures}",
                    )
                    or {}
                )
                if response.get("failures"):
                    self.limitations.append("Some ECS tasks could not be described")
                for payload in response.get("tasks") or []:
                    task = ECSTask.model_validate(payload)
                    if task.status != "RUNNING":
                        continue
                    rows.extend(
                        AwsRunningImageContext(
                            service=service.name,
                            task=task.task,
                            started_at=task.started_at,
                            name=container.name,
                            status=container.status,
                            image=container.image,
                            digest=container.digest,
                        )
                        for container in task.containers
                        if container.status == "RUNNING"
                    )
        return rows


def discover_aws_account_id(aws_profile):
    return AWSInventory(aws_profile).account_id()


def observed_version(images: list[AwsRunningImageContext], version_service: str) -> tuple[str, str]:
    """A rolling deployment has several versions; never silently choose the first task."""
    if not version_service:
        return "", ""
    matched = [
        row
        for row in images
        if version_service.lower() in row.service.lower() or version_service.lower() in row.image.lower()
    ]
    digests = {row.digest for row in matched}
    if len(digests) != 1 or not all(digests):
        return "", ""
    started = [row.started_at for row in matched if row.started_at]
    return next(iter(digests)), max(started, default="")
