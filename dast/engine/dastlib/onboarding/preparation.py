"""Resolve task authority before handing a researched recipe to the shared executor."""

import hashlib
import logging
from pathlib import Path

from dastlib.credentials_store import (
    CredentialChanges,
    apply_credentials,
    has_credential_material,
    load_credentials_store,
)
from dastlib.domain.onboarding_models import TargetKind
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind
from dastlib.onboarding.access import task_storage_key
from dastlib.onboarding.resources import ResourceMount, ResourceStore
from dastlib.onboarding.store import OnboardingConflict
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

    def settle_abandoned(self):
        for task in self.store.abandoned_preparations():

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
        granted = set(task.access.credential_refs)
        if not set(request.credential_refs) <= granted:
            raise ValueError("recipe needs a credential reference not granted to this task")
        credentials = load_credentials_store(self.creds_path) or {}
        if any(ref not in credentials for ref in request.credential_refs):
            raise ValueError("a granted credential is unavailable in the DAST credential store")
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
            credentials={ref: credentials[ref] for ref in request.credential_refs},
            guard=guard,
        )
        self.store.record_preparation(claim, receipt)
        return receipt

    def import_access(self, claim, task):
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
        """Existing credentials need a grant; deferred accounts need a Phase 1 procedure."""
        accounts = auth.accounts
        if any(not account.credential_ref for account in accounts) and not auth.setup:
            raise ValueError("accounts without saved credentials require auth.setup: "
                             "include the agreed account provisioning and login verification procedure")
        references = {account.credential_ref for account in accounts if account.credential_ref}
        if not references <= set(task.access.credential_refs):
            raise ValueError("auth.accounts credential_ref is not granted to this onboarding task")
        credentials = load_credentials_store(self.creds_path) or {}
        if any(not has_credential_material(credentials.get(reference)) for reference in references):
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

    def source_mounts(self, task, directory, *, guard):
        """Use the existing source owner; research sees a committed snapshot without Git metadata."""
        if task.request.target_kind != TargetKind.SOURCE:
            return ()
        mounts = []
        for repository in task.access.source_repositories:
            if origin := task.access.source_origins.get(repository):
                snapshot_sources.acquire_source_checkout(
                    repository, origin, project_root=self.instance_root,
                    repos=task.access.source_repositories, guard=guard,
                )
            guard()
            identity = "repository-" + hashlib.sha256(repository.encode()).hexdigest()
            commit = snapshot_sources.head_commit(self.instance_root, task.access.source_repositories, repository)
            source = directory / identity
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            snapshot_sources.materialize_repository_commit(
                repository, commit, source, project_root=self.instance_root, repos=task.access.source_repositories,
            )
            resource = OnboardingResource(
                id=identity, task_id=task.id, name="source", kind=ResourceKind.SOURCE,
                digest=commit, size=sum(path.stat().st_size for path in source.rglob("*") if path.is_file()),
                provenance=f"Existing source repository {repository}; commit {commit}",
            )
            mounts.append(ResourceMount(resource, source, f"/resources/{identity}"))
            guard()
        return tuple(mounts)

    def validate_source_references(self, task, target):
        """A proposal may retain the existing host checkouts that were granted to its investigation."""
        spec = TargetSpec.from_mapping(target.model_dump(mode="json", by_alias=True, exclude_unset=True))
        repositories = set(spec.repos or {}) | set(spec.recorded_repository_names())
        repositories.update(pin.resolve_from.repo for pin in spec.source_pin_entries()
                            if pin.resolve_from and pin.resolve_from.repo)
        for repository in sorted(repositories):
            location = (spec.repos or {}).get(repository, repository)
            if task.access.source_repositories.get(repository) != location:
                raise ValueError(f"source repository {repository!r} is not granted to this investigation")
