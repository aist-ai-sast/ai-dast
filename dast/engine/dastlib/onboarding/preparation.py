"""Import task inputs and run optional research recipes through the shared executor."""

import hashlib
import logging
from pathlib import Path

from dastlib.credentials_store import (
    CredentialChanges,
    CredentialsStoreState,
    CredentialsUnavailable,
    absent_credentials,
    apply_credentials,
    stored_records,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind
from dastlib.onboarding.resources import ResourceMount, ResourceStore
from dastlib.onboarding.store import OnboardingConflict, task_storage_key
from dastlib.preparation.executor import PreparationExecutor
from dastlib.preparation.models import PreparationInput, PreparationSettings
from dastlib.registry.target_spec import TargetSpec
from dastlib.run import snapshot_sources

logger = logging.getLogger(__name__)


class OnboardingPreparation:
    def __init__(self, runtime, store):
        self.store = store
        self.instance_root = runtime.layout.instance_root
        self.settings = PreparationSettings.model_validate(runtime.settings.org.get("preparation") or {})
        self.creds_path = runtime.settings.org.get("creds_path")
        self.executor = PreparationExecutor(
            Path(runtime.layout.onboarding_host_dir) / "preparation",
            self.settings,
            creds_path=self.creds_path,
            redactor=store.redactor,
        )

    def settle_abandoned(self, *, exclusive):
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
        task = self.store.current_claim(claim)
        if task.pending_preparation is not None and task.preparation_input_revision != task.input_revision:
            receipt = self.executor.interrupt(task_storage_key(task), request, guard=guard)
            self.store.record_preparation(claim, receipt)
            return receipt
        try:
            credentials = stored_records(request.credential_refs, self.creds_path)
        except CredentialsUnavailable as unavailable:
            # The worker answers a refused recipe to the research, which then goes on without it.
            raise ValueError(str(unavailable)) from unavailable
        selected = [mount for mount in resources if mount.resource.id in request.resource_refs]
        if set(request.resource_refs) != {mount.resource.id for mount in selected}:
            raise ValueError("recipe needs a resource not attached to this task")
        namespace = task_storage_key(task)
        inputs = [PreparationInput(mount.source, mount.destination, mount.resource.digest) for mount in selected]
        self.executor.prepare(namespace, request, inputs=inputs, guard=guard)
        self.store.request_preparation(claim, request)
        receipt = self.executor.execute(
            namespace,
            request,
            inputs=inputs,
            credentials=credentials,
            guard=guard,
        )
        self.store.record_preparation(claim, receipt)
        return receipt

    def import_credentials(self, claim, task):
        resources = ResourceStore(self.store)
        for resource in resources.for_task(task):
            if resource.kind != ResourceKind.CREDENTIALS:
                continue
            if not resource.consumed:
                self.store.current_claim(claim)
                records = resources.credential_records(task.owner, task.id, resource.id)
                if not isinstance(records, dict):
                    raise ValueError("credential input must map local account names to records")
                updates = {
                    f"onboarding-{task_storage_key(task)}-{resource.id}.{name}": record
                    for name, record in records.items()
                }
                apply_credentials(self.creds_path, CredentialChanges(updates=updates))
                task = self.store.record_imported_credentials(claim, resource, tuple(updates))
            resources.discard_consumed(task.owner, task.id, resource.id)
        return task

    def validate_account_references(self, task, auth):
        """Saved accounts must exist; deferred accounts need a Phase 1 procedure."""
        accounts = auth.accounts
        if any(not account.credential_ref for account in accounts) and not auth.setup:
            raise ValueError("accounts without saved credentials require auth.setup: "
                             "include the agreed account provisioning and login verification procedure")
        references = {account.credential_ref for account in accounts if account.credential_ref}
        if not references:
            return
        absent, store = absent_credentials(sorted(references), self.creds_path)
        if store == CredentialsStoreState.UNREADABLE:
            raise ValueError("the external credential store cannot be read, so no credential_ref can be checked")
        if absent:
            raise ValueError("auth.accounts credential_ref is unavailable in the external credential store")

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


    def validate_source_references(self, target):
        """Verify proposed Git references against the instance source checkouts."""
        spec = TargetSpec.from_mapping(target.model_dump(mode="json", by_alias=True, exclude_unset=True))
        repositories = set(spec.repos or {}) | set(spec.recorded_repository_names())
        repositories.update(pin.resolve_from.repo for pin in spec.source_pin_entries()
                            if pin.resolve_from and pin.resolve_from.repo)
        for repository in sorted(repositories):
            if not snapshot_sources.head_commit(self.instance_root, spec.repos, repository):
                raise ValueError(f"source repository {repository!r} has no readable Git commit")
