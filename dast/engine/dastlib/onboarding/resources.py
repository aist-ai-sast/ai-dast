"""Task-scoped immutable inputs; resource references never resolve arbitrary host paths."""

import hashlib
import json
import logging
import os
import shutil
import stat
import tempfile
import uuid
from collections.abc import Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from dastlib.domain.onboarding_models import OnboardingInput, OnboardingTask
from dastlib.domain.onboarding_resources import (
    CreateOnboardingCommand,
    OnboardingResource,
    ResourceInput,
    ResourceKind,
    ResourceUploadCommand,
)
from dastlib.onboarding.store import OnboardingConflict, OnboardingStore
from dastlib.registry.spec_models import SourceEntry
from dastlib.shared_files import FILE_MODE, create_directory
from dastlib.source_archives import SourceArchive, SourceArchiveInvalid, extract_source, retain_source_archive

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ResourceMount:
    resource: OnboardingResource
    source: Path
    destination: str


class CredentialInputInvalid(ValueError):
    """The attached credentials cannot be stored; the message never quotes them."""


@dataclass(frozen=True)
class StagedResource:
    resource: OnboardingResource
    content: Path


class ResourceStore:
    def __init__(self, store: OnboardingStore):
        self.store = store
        self.root = store.database.parent / "resources"

    def attach(
        self,
        owner: str,
        task_id: str,
        command: ResourceUploadCommand,
        stream: BinaryIO,
    ):
        """Append an attachment and its conversation message exactly once after a durable copy."""
        self.store.get(owner, task_id)
        with self._stage(owner, task_id, command.request_id, command.values, stream,
                         replaces=command.values.replaces) as staged:
            task = self.store.attach_resource(
                owner, command, staged.resource, persist=lambda: self._retain(staged.resource, staged.content),
            )
            return staged.resource, task

    @contextmanager
    def _stage(self, owner: str, task_id: str, request_id: str, values: ResourceInput, stream: BinaryIO, *,
               replaces: str = ""):
        create_directory(self.root)
        identity = uuid.uuid5(uuid.NAMESPACE_URL, f"dast-resource:{owner}:{task_id}:{request_id}").hex
        with tempfile.TemporaryDirectory(dir=self.root, prefix=".intake-") as temporary:
            content = Path(temporary) / "content"
            with content.open("wb") as output:
                os.fchmod(output.fileno(), FILE_MODE)
                shutil.copyfileobj(stream, output)
                output.flush()
                os.fsync(output.fileno())
            with content.open("rb") as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            resource = OnboardingResource(
                id=identity,
                task_id=task_id,
                name=values.name,
                kind=values.kind,
                digest=digest,
                size=content.stat().st_size,
                provenance=values.provenance,
                replaces=replaces,
            )
            yield StagedResource(resource, content)

    def create(self, owner: str, command: CreateOnboardingCommand, streams: Sequence[BinaryIO]):
        """Admit the task only after all initial resources are durably stored in its creation transaction."""
        if len(streams) != len(command.values.attachments):
            raise ValueError("each attachment requires exactly one file")
        task_id = uuid.uuid5(uuid.NAMESPACE_URL, f"dast-onboarding:{owner}:{command.request_id}").hex
        request = OnboardingInput.model_validate(command.values.model_dump(exclude={"attachments"}))
        with ExitStack() as stack:
            staged = [
                stack.enter_context(self._stage(owner, task_id, f"{command.request_id}:{index}", values, stream))
                for index, (values, stream) in enumerate(zip(command.values.attachments, streams, strict=True))
            ]

            def persist():
                for item in staged:
                    self._retain(item.resource, item.content)

            return self.store.create(
                owner, command.request_id, request, task_id=task_id,
                resources=[item.resource for item in staged], persist=persist,
            )

    def _retain(self, resource, content):
        destination = self.root / resource.id
        if destination.exists():
            with destination.open("rb") as existing:
                if hashlib.file_digest(existing, "sha256").hexdigest() != resource.digest:
                    raise OnboardingConflict("resource request id was used for different content")
        else:
            os.replace(content, destination)
            descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def resolve(self, owner: str, task_id: str, resource_id: str) -> tuple[OnboardingResource, Path]:
        resource = self.store.resource(owner, task_id, resource_id)
        with self._open_content(resource) as source:
            self._verify(resource, source)
        return resource, self.root / resource.id

    @contextmanager
    def _directory(self):
        directory = os.open(self.store.database.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            root = os.open("resources", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                yield root
            finally:
                os.close(root)
        finally:
            os.close(directory)

    @contextmanager
    def _open_content(self, resource):
        with self._directory() as root:
            descriptor = os.open(resource.id, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
            with os.fdopen(descriptor, "rb") as source:
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise ValueError("resource content must be a regular file")
                yield source

    @staticmethod
    def _verify(resource, source):
        source.seek(0)
        if hashlib.file_digest(source, "sha256").hexdigest() != resource.digest:
            raise ValueError("resource checksum changed")
        source.seek(0)

    def credential_records(self, owner, task_id, resource_id):
        resource = self.store.resource(owner, task_id, resource_id)
        if resource.kind != ResourceKind.CREDENTIALS:
            raise ValueError("resource is not a credential input")
        with self._open_content(resource) as source:
            # Decode the same bytes that were checked, rather than reopening a shared pathname.
            content = source.read()
        if hashlib.sha256(content).hexdigest() != resource.digest:
            raise ValueError("resource checksum changed")
        try:
            records = json.loads(content)
        except ValueError as error:
            raise CredentialInputInvalid("the file is not JSON") from error
        if not isinstance(records, dict):
            raise CredentialInputInvalid("the file is not a JSON mapping of account names to records")
        return records

    def materialize(self, task, directory: Path) -> tuple[ResourceMount, ...]:
        """The task's readable attachments; a source that is no archive is given as received, with its problem."""
        mounts = []
        directory.mkdir(mode=0o700)
        for resource in self.for_task(task):
            if resource.kind == ResourceKind.CREDENTIALS:
                continue
            entry = directory / resource.id
            entry.mkdir(mode=0o700)
            source = entry / "input"
            with self._open_content(resource) as shared, source.open("w+b") as snapshot:
                os.fchmod(snapshot.fileno(), 0o600)
                shutil.copyfileobj(shared, snapshot)
                snapshot.flush()
                self._verify(resource, snapshot)
            mounts.append(self._mount(resource, source))
        return tuple(mounts)

    @staticmethod
    def _mount(resource: OnboardingResource, received: Path) -> ResourceMount:
        directory = f"/resources/{resource.id}"
        if resource.kind == ResourceKind.SOURCE:
            extracted = received.with_name("source")
            try:
                extract_source(received, extracted)
                return ResourceMount(resource, extracted, directory)
            except SourceArchiveInvalid as error:
                shutil.rmtree(extracted)
                resource = resource.model_copy(update={"problem": str(error)})
        return ResourceMount(resource, received, f"{directory}/{resource.name}")

    def for_task(self, task) -> tuple[OnboardingResource, ...]:
        """The attachments in force: neither replaced nor removed."""
        references = list(task.request.resource_refs)
        for message in task.messages:
            references.extend(message.resource_refs)
        resources = tuple(
            self.store.resource(task.owner, task.id, reference) for reference in dict.fromkeys(references)
        )
        replaced = {resource.replaces for resource in resources if resource.replaces}
        return tuple(resource for resource in resources if resource.id not in replaced and not resource.removed)

    def retain_sources(
        self, task: OnboardingTask, sources: Sequence[SourceEntry], bindings: Mapping[str, str], *, project_root: str,
        approved: Sequence[SourceArchive] = (),
    ) -> list[SourceEntry]:
        """Bind only active task attachments; research cannot invent a host source identity.

        An archive in `approved` belongs to the revision this target was started from, and stays as it is.
        """
        active = {resource.id: resource for resource in self.for_task(task) if resource.kind == ResourceKind.SOURCE}
        names = {source.artifact for source in sources if source.artifact}
        if not bindings.keys() <= names:
            raise ValueError("source archive binding must name a declared sources[].artifact")
        retained = []
        for source in sources:
            if source.archive is not None and source.archive not in approved:
                raise ValueError("source archive identities are assigned by the engine from attached resources")
            resource_id = bindings.get(source.artifact)
            if resource_id is not None:
                if resource_id not in active:
                    raise ValueError("source archive is not an active SOURCE attachment of this task")
                resource = active[resource_id]
                archive = SourceArchive(sha256=resource.digest, provenance=resource.provenance)
                with self._open_content(resource) as content:
                    retain_source_archive(project_root, content, archive)
                source = source.model_copy(update={"archive": archive})
            retained.append(source)
        return retained

    def discard_consumed(self, owner, task_id, resource_id):
        resource = self.store.resource(owner, task_id, resource_id)
        if resource.kind != ResourceKind.CREDENTIALS or not resource.consumed:
            raise ValueError("only a consumed private credential input can be discarded")
        self._discard(resource)

    def discard_task(self, task, resource_ids):
        """Remove all selected task inputs through the same guarded resource-file owner."""
        for resource_id in resource_ids:
            self._discard(self.store.resource(task.owner, task.id, resource_id))

    def discard_retired(self, *, exclusive):
        """Delete removed attachments and spent private uploads, recovering an interrupted cleanup.

        A task whose turn is reading its attachments keeps them until a later cleanup.
        """
        for resource in self.store.retired_inputs():
            if not os.path.lexists(self.root / resource.id):
                continue
            with exclusive(resource.task_id) as held:
                if not held:
                    continue
                try:
                    self._discard(resource)
                except OSError:
                    # A damaged intake entry must not stop cleanup or research for other tasks.
                    logger.warning("Attachment %s could not be removed; cleanup will retry", resource.id)

    def _discard(self, resource):
        with self._directory() as root:
            try:
                os.unlink(resource.id, dir_fd=root)
            except FileNotFoundError:
                pass


