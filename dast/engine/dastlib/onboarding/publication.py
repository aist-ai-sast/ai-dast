"""Recoverable publication of approved bundles with instance-local ownership."""

from __future__ import annotations

import fcntl
import sqlite3
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from dastlib import kernel
from dastlib.domain.onboarding_models import OnboardingState, OnboardingTask, ProposedTarget, PublishedBinding
from dastlib.gateway.integrators import check_publication_access, grant_published_target
from dastlib.host_run_spool import validate_target
from dastlib.onboarding.store import OnboardingConflict, OnboardingStore
from dastlib.registry.target_bundles import (
    ActivationConflict,
    BundleInvalid,
    BundleManifest,
    TargetBundleStore,
    read_bundle,
)

#: Refusals of the proposal itself. Any other one is about its surroundings, such as access or an unsaved checkout.
_PROPOSAL_REFUSED = (ActivationConflict, BundleInvalid, OnboardingConflict)


class DescriptionPersistence(Protocol):
    """Keeps an activated target durable; a grant follows only its receipt."""

    def admit(self, directory: Path, *, approved_in_place: bool) -> None: ...

    def save(self, directory: Path, *, approval: str) -> str: ...


class LocalDescriptions:
    """Prepared bundles are already fsynced by their store; nothing further is kept."""

    def admit(self, directory: Path, *, approved_in_place: bool) -> None:
        return None

    def save(self, directory: Path, *, approval: str) -> str:
        return f"local:{approval}"


class OnboardingPublisher:
    def __init__(
        self,
        store: OnboardingStore,
        bundles: TargetBundleStore,
        *,
        workspace: Path,
        access_connection: Callable[[], sqlite3.Connection],
        persistence: DescriptionPersistence | None = None,
        validate_publication: Callable[[ProposedTarget], None] | None = None,
    ):
        self.store = store
        self.bundles = bundles
        self.workspace = workspace
        self.access_connection = access_connection
        self.persistence = persistence if persistence is not None else LocalDescriptions()
        self.validate_publication = validate_publication

    def pending(self) -> list[OnboardingTask]:
        return self.store.pending_tasks(OnboardingState.PUBLISHING)

    @contextmanager
    def exclusive(self, task_id):
        """Serialize host execution, publication and cleanup for one task."""
        directory = self.workspace / "publication-locks"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Hash the durable id as well: this helper never accepts a caller-selected filesystem path.
        name = kernel.canonical_digest(task_id).removeprefix("sha256:")
        with (directory / name).open("a+b") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                yield False
            else:
                try:
                    yield True
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    def _manifests(self, task) -> list[BundleManifest]:
        if (
            task.proposal is None
            or not task.approved_digest
            or kernel.canonical_digest(task.proposal.model_dump(mode="json")) != task.approved_digest
        ):
            raise OnboardingConflict("publication has no matching approval")
        manifests = []
        names = set()
        for proposed in task.proposal.targets:
            validate_target(proposed.target)
            if proposed.target in names:
                raise OnboardingConflict("proposal contains duplicate targets")
            names.add(proposed.target)
            # Revisions are content identities, never arbitrary paths supplied by an agent.
            if len(proposed.revision) != 64 or any(c not in "0123456789abcdef" for c in proposed.revision):
                raise OnboardingConflict("invalid target revision")
            manifest = read_bundle(
                self.bundles.revisions / proposed.target / proposed.revision, expected_revision=proposed.revision
            )
            if manifest.target != proposed.target:
                raise OnboardingConflict("proposal names a bundle belonging to another target")
            if self.validate_publication is not None:
                self.validate_publication(proposed)
            if proposed.binding is not None and not task.approval_request_id:
                raise OnboardingConflict("binding publication has no approving request")
            manifests.append(manifest)
        return manifests

    def _preflight(self, task):
        connection = self.access_connection()
        try:
            for target in task.proposal.targets:
                check_publication_access(
                    connection,
                    integrator_id=int(task.owner),
                    target=target.target,
                    now=datetime.fromtimestamp(self.store.now(), UTC).isoformat(),
                    replacing=task.replaces_other(target.target, target.replaces_revision),
                )
        finally:
            connection.close()

    def publish(self, owner: str, task_id: str) -> OnboardingTask:
        with self.exclusive(task_id) as held:
            task = self.store.get(owner, task_id)
            if not held or task.state != OnboardingState.PUBLISHING:
                return task
            try:
                manifests = self._manifests(task)
                self._preflight(task)
                self.store.reserve_publication_targets(
                    task,
                    active_targets={
                        item.target for item in task.proposal.targets if (self.bundles.active / item.target).exists()
                    },
                )
                for proposed, manifest in zip(task.proposal.targets, manifests, strict=True):
                    directory = self.bundles.active / proposed.target
                    self.persistence.admit(directory, approved_in_place=self.bundles.holds(
                        manifest, expected_revision=proposed.replaces_revision,
                    ))
                    # Saved first: whatever interrupts this publication, the task still knows the content is its own.
                    if proposed.revision not in task.placed_revisions(proposed.target):
                        task.activated_targets = [*task.activated_targets, proposed]
                        self.store.save_publication(task)
                    self.bundles.activate(manifest, expected_revision=proposed.replaces_revision)
                    # Saved before the grant and outside its history.db transaction: a push may be slow.
                    task.storage_receipt = self.persistence.save(directory, approval=task.approved_digest)
                    connection = self.access_connection()
                    try:
                        grant_published_target(
                            connection,
                            integrator_id=int(owner),
                            target=proposed.target,
                            publication_id=f"{task.id}:{task.approved_digest}",
                            now=datetime.fromtimestamp(self.store.now(), UTC).isoformat(),
                            replacing=task.replaces_other(proposed.target, proposed.replaces_revision),
                        )
                    finally:
                        connection.close()
                    task.published_targets = [
                        item for item in task.published_targets if item.target != proposed.target
                    ] + [proposed]
                    task.activated_targets = [
                        item for item in task.activated_targets if item.target != proposed.target
                    ]
                    if proposed.binding is not None:
                        receipt = PublishedBinding(
                            target=proposed.target,
                            revision=proposed.revision,
                            request_id=task.approval_request_id,
                            proposal_digest=task.approved_digest,
                            binding=proposed.binding,
                        )
                        task.published_bindings = [
                            item for item in task.published_bindings if item.target != proposed.target
                        ] + [receipt]
                    self.store.save_publication(task)
                task.publication_error = ""
                task.state = OnboardingState.PUBLISHED
                self.store.save_publication(task)
            except (OSError, ValueError, sqlite3.Error) as error:
                detail = self.store.redactor(str(error))
                state = OnboardingState.FAILED if isinstance(error, ValueError) else OnboardingState.PUBLISHING
                if task.publication_error != detail or task.state != state:
                    task.publication_error = detail
                    task.proposal_refused = isinstance(error, _PROPOSAL_REFUSED)
                    # Transport/storage outages remain recoverable. A policy, integrity or CAS
                    # refusal needs operator input; retrying it forever would imprison the dialogue.
                    task.state = state
                    self.store.save_publication(task)
            return task
