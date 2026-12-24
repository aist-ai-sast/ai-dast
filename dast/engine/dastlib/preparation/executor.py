"""Durable recipe execution shared by callers without inventing a scan run for onboarding."""

import fcntl
import hashlib
import json
import os
import shutil
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from dastlib import kernel
from dastlib.credentials_store import CredentialChanges, apply_credentials
from dastlib.domain.execution_state import OperationState
from dastlib.preparation.buildkit import BuildKit
from dastlib.preparation.container import ContainerExecutor
from dastlib.preparation.models import (
    EvidenceFile,
    PreparationIntent,
    PreparationReceipt,
    PreparationRequest,
    PreparationSettings,
)


def operation_directory(root: Path, namespace: str, key: str) -> Path:
    return root / hashlib.sha256(namespace.encode()).hexdigest() / hashlib.sha256(key.encode()).hexdigest()


#: Present in an operation's directory when `PreparationReceipt.memory_killed`.
_MEMORY_KILLED = "memory-killed"


def _stored_receipt(directory: Path) -> PreparationReceipt:
    """The receipt one operation left, with the fact kept beside it."""
    receipt = PreparationReceipt.model_validate(_regular_json(directory / "receipt.json"))
    return receipt.model_copy(update={"memory_killed": (directory / _MEMORY_KILLED).exists()})


def _regular_json(path: Path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor) as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("recipe output must be a regular file")
        return json.load(source)


class PreparationExecutor:
    def __init__(self, root: Path, settings: PreparationSettings, *, creds_path, redactor, containers=None):
        self.root = root
        self.settings = settings
        self.creds_path = creds_path
        self.redactor = redactor
        self.containers = containers or ContainerExecutor(settings)

    def execute(self, namespace: str, request: PreparationRequest, *, inputs, credentials, guard,
                credential_targets=None):
        """Callers resolve resource and credential authority before passing materialized inputs."""
        with self._held_operation(namespace, request.key, guard=guard):
            return self._execute(namespace, request, inputs, credentials, guard, credential_targets)

    def prepare(self, namespace: str, request: PreparationRequest, *, inputs, guard, credential_targets=None):
        """Freeze an authorized recipe and profile before its caller records pending execution."""
        with self._held_operation(namespace, request.key, guard=guard) as directory:
            self._intent(directory, namespace, request, inputs, credential_targets)

    @contextmanager
    def _held_operation(self, namespace, key, *, guard):
        directory = operation_directory(self.root, namespace, key)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (directory / "operation.lock").open("a+b") as lock:
            while True:
                guard()
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    time.sleep(self.settings.poll_seconds)
            guard()
            yield directory

    def validate(self, request):
        if request.profile not in self.settings.profiles:
            raise ValueError("requested execution profile is not installed")
        if request.build and not self.settings.profiles[request.profile].builder:
            raise ValueError("requested execution profile has no configured BuildKit builder")
        if self.redactor.payload(request.model_dump(mode="json")) != request.model_dump(mode="json"):
            raise ValueError("recipe contains a credential value; request a credential reference")

    def _intent(self, directory, namespace, request, inputs, credential_targets):
        identities = {granted.destination: granted.identity for granted in inputs}
        path = directory / "intent.json"
        if path.exists():
            intent = PreparationIntent.model_validate(_regular_json(path))
            if (intent.namespace, intent.request, intent.inputs, intent.credential_targets) != (
                namespace, request, identities, credential_targets,
            ):
                raise ValueError("operation key already identifies a different recipe or input")
            return intent
        if (directory / "receipt.json").exists():
            raise ValueError("operation intent is missing; reconcile its recorded receipt before continuing")
        self.validate(request)
        intent = PreparationIntent(
            namespace=namespace, request=request, profile=self.settings.profiles[request.profile], inputs=identities,
            credential_targets=credential_targets,
        )
        kernel.atomic_jdump(str(path), intent.model_dump(mode="json"), mode=0o600, durable=True)
        return intent

    def evidence_files(self, namespace, receipt):
        """Only this owner resolves and verifies files described by its completion receipt."""
        directory = operation_directory(self.root, namespace, receipt.key)
        for name in ("build.log", "evidence.log"):
            evidence = directory / name
            if evidence.is_file():
                with evidence.open("rb") as source:
                    yield EvidenceFile(name, evidence, hashlib.file_digest(source, "sha256").hexdigest())
        for name, digest in receipt.artifacts.items():
            path = directory / "output" / name
            if path.is_symlink() or not path.resolve().is_relative_to(directory / "output"):
                raise ValueError("prepared artifact is no longer confined to its operation")
            with path.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                    raise ValueError("prepared artifact content changed")
            yield EvidenceFile(f"output/{name}", path, digest)

    def interrupt(self, namespace, request, *, guard):
        with self._held_operation(namespace, request.key, guard=guard) as directory:
            if (directory / "receipt.json").exists():
                receipt = _stored_receipt(directory)
                if receipt.state in {OperationState.COMPLETED, OperationState.FAILED, OperationState.UNCERTAIN}:
                    self._retire_completed(directory, receipt)
                    return receipt
                self.containers.stop(receipt)
                receipt = receipt.model_copy(
                    update={
                        "state": OperationState.UNCERTAIN,
                        "detail": "Input or authority changed; reconcile external effects before new work.",
                    }
                )
                self._save_receipt(directory, receipt)
                return receipt
            return PreparationReceipt(
                key=request.key,
                digest=kernel.canonical_digest(request.model_dump(mode="json")),
                purpose=request.purpose,
                description=request.description,
                profile=request.profile,
                image_id="",
                container="",
                state=OperationState.FAILED,
                detail="Input changed before the recipe started; no external operation was issued.",
            )

    def discard(self, namespace, receipts):
        """Remove settled operation containers and evidence when their owning task is deleted."""
        for receipt in receipts:
            self.containers.stop(receipt)
            directory = operation_directory(self.root, namespace, receipt.key)
            if (directory / "intent.json").exists():
                self._retire_operation(directory, receipt)
            else:
                self.containers.retire(receipt)
        directory = operation_directory(self.root, namespace, "").parent
        if directory.exists():
            shutil.rmtree(directory)

    def _save_receipt(self, directory, receipt):
        if receipt.memory_killed:
            (directory / _MEMORY_KILLED).touch(mode=0o600)
        kernel.atomic_jdump(str(directory / "receipt.json"), receipt.model_dump(mode="json"), mode=0o600, durable=True)
        self._retire_completed(directory, receipt)

    def _retire_completed(self, directory, receipt):
        """Keep collected evidence and external credentials after durable completion, not scratch or raw logs."""
        if receipt.state not in {OperationState.COMPLETED, OperationState.FAILED}:
            return
        self._retire_operation(directory, receipt)

    def _retire_operation(self, directory, receipt):
        self.containers.retire(receipt)
        intent = PreparationIntent.model_validate(_regular_json(directory / "intent.json"))
        if intent.request.build:
            BuildKit(self.containers, self.redactor, directory=directory, inputs=[]).retire(receipt, intent.profile)
        for path in (directory / "secrets" / "credentials.json", directory / "output" / "credentials.json"):
            path.unlink(missing_ok=True)
        scratch = directory / "work"
        if scratch.exists():
            shutil.rmtree(scratch)

    def _receipt(self, directory, intent):
        request = intent.request
        # Hash the frozen representation: newly added optional model defaults must not change old operation identities.
        digest = kernel.canonical_digest(_regular_json(directory / "intent.json"))
        if (directory / "receipt.json").exists():
            receipt = _stored_receipt(directory)
            if receipt.digest != digest:
                raise ValueError("operation key already identifies a different recipe, profile or input")
            return receipt
        receipt = PreparationReceipt(
            key=request.key,
            digest=digest,
            purpose=request.purpose,
            description=request.description,
            profile=request.profile,
            image_id="" if request.build else self.containers.image_id(intent.profile),
            state=OperationState.QUEUED,
            container="dast-prepare-" + hashlib.sha256(f"{intent.namespace}:{request.key}".encode()).hexdigest(),
        )
        self._save_receipt(directory, receipt)
        return receipt

    def _execute(self, namespace, request, inputs, credentials, guard, credential_targets):
        directory = operation_directory(self.root, namespace, request.key)
        intent = self._intent(directory, namespace, request, inputs, credential_targets)
        profile = intent.profile
        receipt = self._receipt(directory, intent)
        if receipt.state in {OperationState.COMPLETED, OperationState.FAILED} or (
            receipt.state == OperationState.UNCERTAIN and (not request.build or receipt.image_id)
        ):
            self._retire_completed(directory, receipt)
            return receipt

        def save(receipt):
            self._save_receipt(directory, receipt)

        try:
            guard()
            if receipt.state == OperationState.QUEUED:
                self._stage(directory, request, credentials)
            if request.build and not receipt.image_id:
                receipt = BuildKit(self.containers, self.redactor, directory=directory, inputs=inputs).prepare(
                    receipt,
                    intent,
                    guard=guard,
                    save=save,
                )
                save(receipt)
                if not receipt.image_id:
                    return receipt
            if receipt.state == OperationState.QUEUED:
                if self.containers.inspect(receipt.container) is None:
                    self.containers.create(
                        receipt,
                        request,
                        profile,
                        directory=directory,
                        inputs=inputs,
                    )
                receipt = receipt.model_copy(update={"state": OperationState.ISSUED})
                save(receipt)
            receipt = self.containers.wait(receipt, request, profile, guard=guard, save=save)
            guard()
            receipt = self._collect(intent, directory, receipt)
            save(receipt)
            return receipt
        except BaseException:
            # Even a stale worker must stop the operation it started. The file lock prevents a
            # successor from adopting this container until the stop attempt has settled.
            self.containers.stop(receipt)
            raise

    @staticmethod
    def _stage(directory, request, credentials):
        for name in ("work", "output", "recipe", "secrets"):
            (directory / name).mkdir(exist_ok=True, mode=0o700)
        for name, content in request.files.items():
            path = directory / "recipe" / name
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            kernel.atomic_write(str(path), content, mode=0o600, durable=True)
        secret_input = directory / "secrets" / "credentials.json"
        if secret_input.exists():
            if _regular_json(secret_input) != credentials:
                raise ValueError("operation credential input changed; reconcile before requesting another operation")
        else:
            kernel.atomic_jdump(str(secret_input), credentials, mode=0o600, durable=True)

    def _collect(self, intent, directory, receipt):
        if receipt.state == OperationState.UNCERTAIN and self.containers.inspect(receipt.container) is None:
            return receipt
        credential_output = directory / "output" / "credentials.json"
        references = ()
        if credential_output.exists() or credential_output.is_symlink():
            records = _regular_json(credential_output)
            if not isinstance(records, dict):
                raise ValueError("credential output must be a mapping of local names to records")
            if intent.credential_targets is None:
                prefix = "prepared-" + hashlib.sha256(f"{intent.namespace}:{receipt.key}".encode()).hexdigest()
                updates = {f"{prefix}.{name}": value for name, value in records.items()}
            else:
                if not records.keys() <= set(intent.credential_targets):
                    raise ValueError("credential output names an account outside the run's authorized target")
                updates = records
            if updates:
                apply_credentials(self.creds_path, CredentialChanges(updates=updates))
                references = tuple(updates)
        artifacts = {}
        for path in sorted((directory / "output").rglob("*")):
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                continue
            if not stat.S_ISREG(mode):
                raise ValueError("recipe output contains a non-regular artifact")
            if path == credential_output:
                continue
            with path.open("rb") as source:
                if self.redactor.contains_known_secret(source):
                    raise ValueError("recipe artifact contains a credential; keep secret output in credentials.json")
                source.seek(0)
                artifacts[path.relative_to(directory / "output").as_posix()] = hashlib.file_digest(
                    source, "sha256"
                ).hexdigest()
        self.containers.logs(receipt.container, directory / "evidence.log", self.redactor)
        return receipt.model_copy(update={"artifacts": artifacts, "credential_refs": references})
