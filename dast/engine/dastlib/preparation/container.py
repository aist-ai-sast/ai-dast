"""OCI process mechanics. Recipes never receive the engine's Docker socket or host home."""

import os
import subprocess
import threading
import time
from pathlib import Path

from pydantic import ConfigDict, TypeAdapter

from dastlib.domain.operation_models import OperationState
from dastlib.preparation.container_models import (
    ENDED_STATUSES,
    ContainerInspection,
    ContainerStatus,
    ObjectInspection,
)
from dastlib.preparation.models import PreparationReceipt, PreparationSettings
from dastlib.run import memory_kills, session_processes


class OperationDeadlineReached(TimeoutError):
    """The host stopped waiting for a container command, whose outcome it then does not know."""

_IMAGE_INSPECTION = TypeAdapter(tuple[ObjectInspection], config=ConfigDict(hide_input_in_errors=True))
_CONTAINER_INSPECTION = TypeAdapter(tuple[ContainerInspection], config=ConfigDict(hide_input_in_errors=True))


#: Names the control group a deployment runs its DAST work in.
CGROUP_PARENT_VARIABLE = "DAST_CONTAINER_CGROUP_PARENT"


def cgroup_placement() -> tuple[str, ...]:
    """The option that puts a container or a build into the deployment's control group, empty where it names none.

    Both are the daemon's children rather than the caller's, so they join the group only by being created there.
    """
    parent = os.environ.get(CGROUP_PARENT_VARIABLE, "")
    return ("--cgroup-parent", parent) if parent else ()


class ContainerExecutor:
    def __init__(self, settings: PreparationSettings):
        self.settings = settings

    def command(self, *arguments):
        try:
            completed = subprocess.run(
                [self.settings.executable, *map(str, arguments)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.settings.control_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"container control operation {arguments[0]} timed out") from None
        if completed.returncode:
            # Container diagnostics may include application secrets. The receipt names the failed
            # control operation; application output is collected separately through the redactor.
            raise RuntimeError(f"container control operation {arguments[0]} failed (exit {completed.returncode})")
        return completed.stdout

    def image_id(self, profile):
        return self.image(profile.image).id

    def image(self, name: str) -> ObjectInspection:
        return _IMAGE_INSPECTION.validate_json(self.command("image", "inspect", name))[0]

    def inspect(self, name: str) -> ContainerInspection | None:
        names = self.command("container", "ls", "--all", "--filter", f"name=^/{name}$", "--format", "{{.Names}}")
        if name not in names.splitlines():
            return None
        return _CONTAINER_INSPECTION.validate_json(self.command("container", "inspect", name))[0]

    def _owned(self, receipt):
        container = self.inspect(receipt.container)
        if (
            container is not None
            and container.preparation_digest != receipt.digest
        ):
            raise RuntimeError("container identity does not match the recorded preparation")
        return container

    def create(self, receipt, request, profile, *, directory: Path, inputs):
        user = profile.user or f"{os.getuid()}:{os.getgid()}"
        arguments = [
            "create",
            "--name",
            receipt.container,
            "--label",
            f"dast.preparation={receipt.digest}",
            "--init",
            "--restart",
            "no",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--network",
            profile.network,
            "--user",
            user,
            "--workdir",
            "/work",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev",
            "--env",
            "HOME=/work",
            "--entrypoint",
            request.argv[0],
        ]
        arguments.extend(cgroup_placement())
        if profile.platform:
            arguments.extend(("--platform", profile.platform))
        if profile.memory:
            arguments.extend(("--memory", profile.memory))
        if profile.cpus is not None:
            arguments.extend(("--cpus", str(profile.cpus)))
        if profile.pids_limit is not None:
            arguments.extend(("--pids-limit", str(profile.pids_limit)))
        for device in profile.devices:
            arguments.extend(("--device", device))
        mounts = [
            (directory / "work", "/work", False),
            (directory / "output", "/output", False),
            (directory / "recipe", "/recipe", True),
            (directory / "secrets", "/run/secrets", True),
        ]
        mounts.extend((granted.source, granted.destination, True) for granted in inputs)
        for source, destination, read_only in mounts:
            # Docker's --mount is a CSV grammar, not shell text. Restrict engine paths to values
            # representable without interpretation rather than letting a file name inject flags.
            if any(character in str(source) + destination for character in (",", "\n", "\r")):
                raise ValueError("container mount path contains an unsupported delimiter")
            mount = f"type=bind,src={source},dst={destination}" + (",readonly" if read_only else "")
            arguments.extend(("--mount", mount))
        arguments.extend((receipt.image_id, *request.argv[1:]))
        self.command(*arguments)

    def wait(self, receipt: PreparationReceipt, intent, *, guard, save):
        maximum = intent.longest_seconds
        while True:
            guard()
            container = self._owned(receipt)
            if container is None:
                return receipt.model_copy(
                    update={
                        "state": OperationState.UNCERTAIN,
                        "detail": "Container disappeared; reconcile external effects before retrying.",
                    }
                )
            state = container.state
            if state.status == ContainerStatus.CREATED:
                # Persist before start: losing the start response is recovered through inspect,
                # never by creating another process for the same external operation.
                receipt = receipt.model_copy(
                    update={"state": OperationState.RUNNING, "started_at": receipt.started_at or time.time()}
                )
                save(receipt)
                guard()
                self.command("start", receipt.container)
            elif state.status in ENDED_STATUSES:
                exit_code = state.exit_code
                return receipt.model_copy(
                    update={
                        "state": OperationState.COMPLETED if exit_code == 0 else OperationState.FAILED,
                        "exit_code": exit_code,
                        "memory_killed": state.memory_killed,
                        "detail": " ".join(filter(None, (
                            "Container recipe finished; interpret its evidence before claiming readiness.",
                            memory_kills.OPERATION_NOTICE if state.memory_killed else "",
                        ))),
                    }
                )
            elif maximum is not None and time.time() - receipt.started_at >= maximum:
                self.command("kill", receipt.container)
                return receipt.model_copy(
                    update={
                        "state": OperationState.UNCERTAIN,
                        "detail": "Configured operation deadline reached; external effects need reconciliation.",
                    }
                )
            time.sleep(self.settings.poll_seconds)

    def logs(self, name, destination: Path, redact):
        status = self.logged_command(
            ("logs", name),
            destination,
            redact=redact,
            guard=lambda: None,
            deadline=time.time() + self.settings.control_timeout_seconds,
        )
        if status:
            raise RuntimeError("container evidence could not be read")

    def logged_command(self, arguments, destination: Path, *, redact, guard, deadline=None):
        """Drain CLI diagnostics through the redactor while the existing process owner enforces stop."""
        guard()
        with destination.open("w", encoding="utf-8") as output:
            process = subprocess.Popen(
                [self.settings.executable, *arguments],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                start_new_session=True,
            )
            failures = []

            def drain():
                try:
                    for line in process.stdout:
                        output.write(redact(line))
                        output.flush()
                except Exception as error:  # noqa: BLE001 — propagate recording failure to process owner
                    failures.append(error)

            reader = threading.Thread(target=drain, daemon=True)
            reader.start()
            try:
                while process.poll() is None:
                    guard()
                    if failures:
                        raise failures[0]
                    if deadline is not None and time.time() >= deadline:
                        raise OperationDeadlineReached("container operation reached its configured deadline")
                    try:
                        process.wait(timeout=self.settings.poll_seconds)
                    except subprocess.TimeoutExpired:
                        pass
                reader.join()
                if failures:
                    raise failures[0]
                guard()
                return process.returncode
            finally:
                if process.poll() is None:
                    session_processes.stop_owned_process(
                        process, grace_seconds=1, poll_seconds=self.settings.poll_seconds)
                process.wait()
                reader.join()

    def stop(self, receipt):
        existing = self._owned(receipt)
        if existing is not None and existing.state.running:
            self.command("kill", receipt.container)

    def retire(self, receipt):
        """Remove this operation's stopped container, including daemon-owned raw logs."""
        existing = self._owned(receipt)
        if existing is not None:
            if existing.state.running:
                raise RuntimeError("cannot retire a preparation container that is still running")
            self.command("rm", "--volumes", existing.id)
