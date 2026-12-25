"""Import task inputs and run optional research recipes through the shared executor."""

import hashlib
import logging
from pathlib import Path

from pydantic import ValidationError

from dastlib import org_config
from dastlib.credentials_store import (
    CredentialChanges,
    CredentialsUnavailable,
    apply_credentials,
    stored_records,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind
from dastlib.onboarding.resources import CredentialInputInvalid, ResourceMount, ResourceStore
from dastlib.onboarding.store import OnboardingConflict, task_storage_key
from dastlib.preparation.executor import PreparationExecutor
from dastlib.preparation.models import PreparationInput

logger = logging.getLogger(__name__)


class _OperatorStop(Exception):
    """The operator stopped the work while its recipe was running."""


class OnboardingPreparation:
    def __init__(self, runtime, store):
        self.store = store
        self.settings = org_config.preparation_settings(runtime.settings.org)
        self.creds_path = runtime.settings.org.get("creds_path")
        self.executor = PreparationExecutor(
            Path(runtime.layout.onboarding_host_dir) / "preparation",
            self.settings,
            creds_path=self.creds_path,
            redactor=store.redactor,
        )

    def settle_abandoned(self, *, exclusive):
        """Stop preparations whose task ended."""
        for task in self.store.abandoned_preparations():
            with exclusive(task.id) as held:
                if not held:
                    continue

                def guard(task=task):
                    current = self.store.get(task.owner, task.id)
                    if current.revision != task.revision:
                        raise OnboardingConflict("task changed before abandoned preparation cleanup")

                try:
                    receipt = self.executor.interrupt(task_storage_key(task), task.pending_preparation, guard=guard)
                    self.store.settle_abandoned_preparation(task, receipt)
                except OnboardingConflict:
                    continue
                except (OSError, RuntimeError, ValueError) as error:
                    logger.warning(
                        "Preparation cleanup for task %s will be retried: %s", task.id, self.store.redactor(str(error))
                    )

    def execute(self, claim, request, *, resources, guard):
        """Run a recipe, or take up the pending one.

        An operator's message waits for it, as in the turn it began in; their stop ends it.
        """
        task = self.store.held_task(claim)
        selected = [mount for mount in resources if mount.resource.id in request.resource_refs]
        if set(request.resource_refs) != {mount.resource.id for mount in selected}:
            if task.pending_preparation is None:
                raise ValueError("recipe needs a resource not attached to this task")
            receipt = self.executor.interrupt(task_storage_key(task), request, guard=guard)
            self.store.record_preparation(claim, receipt)
            return receipt
        try:
            credentials = stored_records(request.credential_refs, self.creds_path)
        except CredentialsUnavailable as unavailable:
            # The worker answers a refused recipe to the research, which then goes on without it.
            raise ValueError(str(unavailable)) from unavailable
        namespace = task_storage_key(task)
        inputs = [PreparationInput(mount.source, mount.destination, mount.resource.digest) for mount in selected]
        self.executor.prepare(namespace, request, inputs=inputs, guard=guard)
        self.store.request_preparation(claim, request)

        def unless_stopped():
            guard()
            if self.store.held_task(claim).stopped:
                raise _OperatorStop

        try:
            receipt = self.executor.execute(
                namespace,
                request,
                inputs=inputs,
                credentials=credentials,
                guard=unless_stopped,
            )
        except _OperatorStop:
            return self.stop(claim, request, guard=guard)
        self.store.record_preparation(claim, receipt)
        return receipt

    def stop(self, claim, request, *, guard):
        """End the operation the task has pending and keep its receipt."""
        receipt = self.executor.interrupt(task_storage_key(self.store.held_task(claim)), request, guard=guard)
        self.store.record_preparation(claim, receipt)
        return receipt

    def import_credentials(self, claim, task):
        """Move attached credentials into the host store; one that holds none keeps the reason instead."""
        resources = ResourceStore(self.store)
        for resource in resources.for_task(task):
            if resource.kind != ResourceKind.CREDENTIALS:
                continue
            if not resource.consumed:
                self.store.held_task(claim)
                try:
                    changes = self._credential_changes(task, resource, resources)
                except CredentialInputInvalid as error:
                    task = self.store.record_resource_problem(claim, resource.id, str(error))
                    continue
                apply_credentials(self.creds_path, changes)
                task = self.store.record_imported_credentials(claim, resource, tuple(changes.updates))
            resources.discard_consumed(task.owner, task.id, resource.id)
        return task

    @staticmethod
    def _credential_changes(task, resource, resources) -> CredentialChanges:
        records = resources.credential_records(task.owner, task.id, resource.id)
        prefix = f"onboarding-{task_storage_key(task)}-{resource.id}"
        try:
            return CredentialChanges(updates={f"{prefix}.{name}": record for name, record in records.items()})
        except ValidationError as error:
            raise CredentialInputInvalid("each account name must map to a nonempty record of its fields") from error

    def evidence_mounts(self, task):
        mounts = []
        for receipt in task.preparation:
            for evidence in self.executor.evidence_files(task_storage_key(task), receipt):
                name, path, digest = evidence.name, evidence.path, evidence.digest
                identity = receipt.container + "-" + hashlib.sha256(name.encode()).hexdigest()
                artifact = OnboardingResource(
                    id=identity,
                    task_id=task.id,
                    name=path.name,
                    kind=ResourceKind.ARTIFACT if name.startswith("output/") else ResourceKind.DOCUMENT,
                    digest=digest,
                    size=path.stat().st_size,
                    provenance=f"Preparation {receipt.key}; image {receipt.image_id}; {name}",
                )
                mounts.append(ResourceMount(artifact, path, f"/resources/{identity}/{path.name}"))
        return tuple(mounts)
