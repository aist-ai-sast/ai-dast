"""Standard Dockerfile builds through an installation-owned BuildKit builder."""

import json
import time
from pathlib import PurePosixPath

from dastlib.domain.operation_models import OperationState
from dastlib.preparation.container import OperationDeadlineReached, cgroup_placement


class BuildKit:
    def __init__(self, containers, redactor, *, directory, inputs):
        self.containers = containers
        self.redactor = redactor
        self.directory = directory
        self.inputs = inputs

    @staticmethod
    def _history_name(receipt):
        return f"{receipt.container}@{receipt.digest}"

    def retire(self, receipt, profile):
        """Remove only this completed operation's build history; raw builder logs may contain secrets."""
        records = self.containers.command(
            "buildx", "history", "ls", "--builder", profile.builder, "--no-trunc", "--format", "{{json .}}",
        )
        for line in records.splitlines():
            record = json.loads(line)
            if record["name"] != self._history_name(receipt):
                continue
            if not record.get("completed_at"):
                raise RuntimeError("build history is not complete; retry retirement after the builder settles")
            reference = PurePosixPath(record["ref"]).name
            self.containers.command("buildx", "history", "rm", "--builder", profile.builder, reference)

    def _image(self, receipt):
        tag = receipt.container + ":build"
        present = self.containers.command("image", "ls", "--quiet", "--filter", f"reference={tag}")
        if not present.strip():
            return ""
        image = self.containers.image(tag)
        if image.preparation_digest != receipt.digest:
            raise ValueError("built image identity does not match the recorded preparation")
        return image.id

    def prepare(self, receipt, intent, *, guard, save):
        request, profile = intent.request, intent.profile
        image_id = self._image(receipt)
        if not image_id and receipt.state == OperationState.QUEUED:
            # Check the builder's retirement API before a build can leave raw secret-bearing logs.
            self.containers.command("buildx", "history", "ls", "--builder", profile.builder, "--format", "json")
            receipt = receipt.model_copy(update={"state": OperationState.ISSUED, "started_at": time.time()})
            arguments = self._arguments(receipt, request, profile)
            save(receipt)
            try:
                status = self.containers.logged_command(
                    arguments,
                    self.directory / "build.log",
                    redact=self.redactor,
                    guard=guard,
                    deadline=None if intent.longest_seconds is None else receipt.started_at + intent.longest_seconds,
                )
            except OperationDeadlineReached:
                # The builder may still finish what its client was stopped waiting for.
                status = 0
            image_id = self._image(receipt)
            if status and not image_id:
                return receipt.model_copy(
                    update={
                        "state": OperationState.FAILED,
                        "exit_code": status,
                        "detail": "BuildKit failed; inspect build evidence before changing the recipe.",
                    }
                )
        if not image_id:
            return receipt.model_copy(
                update={
                    "state": OperationState.UNCERTAIN,
                    "detail": "Build completion is unknown; no second build was issued. Reconcile before new work.",
                }
            )
        return receipt.model_copy(update={"image_id": image_id, "state": OperationState.QUEUED})

    def _arguments(self, receipt, request, profile):
        contexts = {granted.destination: granted.source for granted in self.inputs}
        contexts["/recipe"] = self.directory / "recipe"
        context = contexts.get(request.build.context)
        if context is None or not context.is_dir():
            raise ValueError("build context must be a granted source directory or /recipe")
        arguments = [
            "buildx",
            "build",
            "--builder",
            profile.builder,
            "--load",
            "--progress",
            "plain",
            "--file",
            str(self.directory / "recipe" / request.build.dockerfile),
            "--tag",
            receipt.container + ":build",
            "--label",
            f"dast.preparation={receipt.digest}",
            "--network",
            profile.build_network,
            "--metadata-file",
            str(self.directory / "build-metadata.json"),
            "--provenance=mode=max",
            # A builder that is a container of its own is placed where the operator created it.
            *cgroup_placement(),
        ]
        if profile.platform:
            arguments.extend(("--platform", profile.platform))
        if request.build.target:
            arguments.extend(("--target", request.build.target))
        for key, value in request.build.arguments.items():
            arguments.extend(("--build-arg", f"{key}={value}"))
        # BuildKit owns caching; writable cache mounts are scoped to this exact operation.
        arguments.extend(("--build-arg", f"BUILDKIT_CACHE_MOUNT_NS={receipt.container}"))
        arguments.extend(("--build-arg", f"BUILDKIT_BUILD_NAME={self._history_name(receipt)}"))
        if request.credential_refs:
            secret = self.directory / "secrets" / "credentials.json"
            if any(character in str(secret) for character in (",", "\n", "\r")):
                raise ValueError("BuildKit secret mount path contains an unsupported delimiter")
            arguments.extend(("--secret", f"id=credentials,src={secret}"))
        arguments.append(str(context))
        return arguments
