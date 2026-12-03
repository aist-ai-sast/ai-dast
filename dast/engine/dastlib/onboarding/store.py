"""Authoritative onboarding conversations and fenced worker ownership."""

from __future__ import annotations

import math
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path

from dastlib import kernel
from dastlib.domain.onboarding_models import (
    MessageRole,
    OnboardingClaim,
    OnboardingInput,
    OnboardingMessage,
    OnboardingProposal,
    OnboardingState,
    OnboardingTask,
    TaskAccess,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind, ResourceUploadCommand
from dastlib.onboarding.access import HostAccess
from dastlib.preparation.models import PreparationReceipt, PreparationRequest
from dastlib.secret_scrub import ProjectRedactor
from dastlib.shared_files import create_directory, share_file


class OnboardingNotFound(LookupError):
    """No task is visible to this integration."""


class OnboardingConflict(ValueError):
    """The requested transition no longer applies to the current conversation."""


class OnboardingStore:
    def __init__(
        self, database: str | Path, *, redactor: ProjectRedactor, now=time.time, host_access: HostAccess | None = None,
    ):
        self.database = Path(database)
        self.host_access = host_access
        self.redactor = redactor
        self.now = now
        create_directory(self.database.parent)
        with self._transaction() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS onboarding_tasks ("
                "id TEXT PRIMARY KEY, owner TEXT NOT NULL, document TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS onboarding_commands ("
                "owner TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL, task_id TEXT NOT NULL, "
                "PRIMARY KEY (owner, request_id))"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS onboarding_target_owners (target TEXT PRIMARY KEY, owner TEXT NOT NULL)"
            )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS onboarding_resources ("
                "id TEXT PRIMARY KEY, owner TEXT NOT NULL, task_id TEXT NOT NULL, document TEXT NOT NULL)"
            )

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database)
        try:
            connection.execute("PRAGMA trusted_schema=OFF")
            if self.host_access is not None:
                self.host_access.attach(connection)
            # SQLite creates databases as 0644 before umask, so the service's 0007 umask
            # cannot add group write. Its journal inherits the database's corrected mode.
            share_file(self.database)
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _load(self, connection, owner, task_id) -> OnboardingTask:
        row = connection.execute(
            "SELECT document FROM onboarding_tasks WHERE owner=? AND id=?",
            (owner, task_id),
        ).fetchone()
        if row is None:
            raise OnboardingNotFound("onboarding task not found")
        task = OnboardingTask.model_validate_json(row[0])
        if task.owner != owner or task.id != task_id:
            raise OnboardingConflict("conversation identity does not match its stored owner")
        if self.host_access is not None:
            task.access = self.host_access.resolve(connection, task)
        return task

    @staticmethod
    def _write(connection, task: OnboardingTask) -> None:
        connection.execute(
            "INSERT INTO onboarding_tasks(id, owner, document) VALUES (?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET document=excluded.document",
            (task.id, task.owner, task.model_dump_json()),
        )

    def _command(self, connection, owner, request_id, body) -> OnboardingTask | None:
        if not request_id:
            raise OnboardingConflict("a request id is required")
        row = connection.execute(
            "SELECT digest, task_id FROM onboarding_commands WHERE owner=? AND request_id=?",
            (owner, request_id),
        ).fetchone()
        if row is None:
            return None
        if row[0] != kernel.canonical_digest(body):
            raise OnboardingConflict("request id was already used with different content")
        return self._load(connection, owner, row[1])

    def _commit_command(self, connection, task, request_id, body):
        task.updated_at = self.now()
        self._write(connection, task)
        connection.execute(
            "INSERT INTO onboarding_commands(owner, request_id, digest, task_id) VALUES (?, ?, ?, ?)",
            (task.owner, request_id, kernel.canonical_digest(body), task.id),
        )
        return task

    def get(self, owner: str, task_id: str) -> OnboardingTask:
        with self._transaction() as connection:
            return self._load(connection, owner, task_id)

    def attach_resource(self, owner: str, command: ResourceUploadCommand, resource: OnboardingResource, *, persist):
        body = {"operation": "resource", "revision": command.expected_revision, **resource.model_dump(mode="json")}
        with self._transaction() as connection:
            repeated = self._command(connection, owner, command.request_id, body)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, resource.task_id)
            self._expected(task, command.expected_revision, allow_earlier=not resource.replaces)
            if resource.replaces:
                replaced = self._resource(connection, owner, task.id, resource.replaces)
                if connection.execute(
                    "SELECT 1 FROM onboarding_resources WHERE owner=? AND task_id=? "
                    "AND json_extract(document, '$.replaces')=?",
                    (owner, task.id, resource.replaces),
                ).fetchone():
                    raise OnboardingConflict("attachment was already replaced; reload the current inputs")
                task.access = task.access.model_copy(
                    update={
                        "credential_refs": tuple(
                            ref for ref in task.access.credential_refs if ref not in replaced.credential_refs
                        ),
                    }
                )
            self.append_input(task, body=f"Attached {resource.name}", resource_refs=(resource.id,))
            persist()
            self._insert_resource(connection, owner, resource)
            return self._commit_command(connection, task, command.request_id, body)

    @staticmethod
    def _insert_resource(connection, owner, resource):
        connection.execute(
            "INSERT INTO onboarding_resources VALUES (?, ?, ?, ?)",
            (resource.id, owner, resource.task_id, resource.model_dump_json()),
        )

    def resource(self, owner, task_id, resource_id) -> OnboardingResource:
        with self._transaction() as connection:
            self._load(connection, owner, task_id)
            return self._resource(connection, owner, task_id, resource_id)

    @staticmethod
    def _resource(connection, owner, task_id, resource_id):
        row = connection.execute(
            "SELECT document FROM onboarding_resources WHERE owner=? AND task_id=? AND id=?",
            (owner, task_id, resource_id),
        ).fetchone()
        if row is None:
            raise OnboardingNotFound("resource is not attached to this task")
        resource = OnboardingResource.model_validate_json(row[0])
        if resource.id != resource_id or resource.task_id != task_id:
            raise OnboardingConflict("resource identity does not match its conversation")
        return resource

    def record_imported_credentials(self, claim, resource: OnboardingResource, references):
        authority = self._host_authority()
        with self._transaction() as connection:
            task = self._held(connection, claim)
            if task.input_revision != claim.input_revision:
                raise OnboardingConflict("operator input changed before credential handoff")
            imported = resource.model_copy(update={"credential_refs": tuple(references), "consumed": True})
            changed = connection.execute(
                "UPDATE onboarding_resources SET document=? WHERE owner=? AND task_id=? AND id=?",
                (imported.model_dump_json(), task.owner, task.id, resource.id),
            )
            if not changed.rowcount:
                raise OnboardingNotFound("resource is not attached to this task")
            authority.imported(connection, task, f"resource:{resource.id}", references)
            task.revision += 1
            self._write(connection, task)
            return task

    def retired_credential_inputs(self) -> list[OnboardingResource]:
        """Consumed, replaced or cancelled inputs cannot become active again."""
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT r.owner, r.task_id, r.id FROM onboarding_resources r "
                "JOIN onboarding_tasks t ON t.id=r.task_id AND t.owner=r.owner "
                "WHERE json_extract(r.document, '$.kind')=? AND ("
                "json_extract(r.document, '$.consumed')=1 OR json_extract(t.document, '$.state')=? OR "
                "EXISTS (SELECT 1 FROM onboarding_resources newer WHERE newer.owner=r.owner "
                "AND newer.task_id=r.task_id AND json_extract(newer.document, '$.replaces')=r.id))",
                (ResourceKind.CREDENTIALS, OnboardingState.CANCELLED),
            ).fetchall()
            return [self._resource(connection, *row) for row in rows]

    def pending_publications(self) -> list[OnboardingTask]:
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT document FROM onboarding_tasks WHERE json_extract(document, '$.state')=? "
                "ORDER BY json_extract(document, '$.updated_at'), id",
                (OnboardingState.PUBLISHING,),
            ).fetchall()
        return [OnboardingTask.model_validate_json(row[0]) for row in rows]

    def reserve_publication_targets(self, task: OnboardingTask, *, active_targets):
        with self._transaction() as connection:
            for target in task.proposal.targets:
                existing = connection.execute(
                    "SELECT owner FROM onboarding_target_owners WHERE target=?", (target.target,)
                ).fetchone()
                if existing is None and target.target in active_targets and target.replaces_revision is None:
                    raise OnboardingConflict("existing target requires an explicit replacement revision")
                if existing is not None and existing[0] != task.owner:
                    raise OnboardingConflict("target belongs to another integration")
                connection.execute(
                    "INSERT INTO onboarding_target_owners(target, owner) VALUES (?, ?) ON CONFLICT(target) DO NOTHING",
                    (target.target, task.owner),
                )

    def save_publication(self, task: OnboardingTask):
        task.updated_at = self.now()
        with self._transaction() as connection:
            current = self._load(connection, task.owner, task.id)
            if current.state != OnboardingState.PUBLISHING or current.approved_digest != task.approved_digest:
                raise OnboardingConflict("publication no longer matches the approved task")
            task.revision = current.revision + 1
            self._write(connection, task)

    def create(
        self, owner: str, request_id: str, request: OnboardingInput, *, task_id: str = "",
        resources: Sequence[OnboardingResource] = (), persist: Callable[[], None] | None = None,
    ) -> OnboardingTask:
        body = {"operation": "create", "input": request.model_dump(mode="json")}
        if resources:
            body["resources"] = [resource.model_dump(mode="json") for resource in resources]
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, body)
            if repeated is not None:
                return repeated
            safe_request = request.model_copy(
                update={
                    "prompt": self.redactor(request.prompt),
                    "target_url": self.redactor(request.target_url),
                }
            )
            task = OnboardingTask(
                id=task_id or uuid.uuid4().hex,
                owner=owner,
                request=safe_request,
                updated_at=self.now(),
                messages=[self._message(
                    MessageRole.OPERATOR, safe_request.prompt or safe_request.target_url,
                    [*safe_request.resource_refs, *(resource.id for resource in resources)],
                )],
            )
            if persist is not None:
                persist()
            for resource in resources:
                if resource.task_id != task.id:
                    raise OnboardingConflict("resource belongs to another task")
                self._insert_resource(connection, owner, resource)
            return self._commit_command(connection, task, request_id, body)

    def _message(self, role, body, resource_refs=()) -> OnboardingMessage:
        return OnboardingMessage(
            id=uuid.uuid4().hex,
            role=role,
            body=self.redactor(body),
            created_at=self.now(),
            resource_refs=resource_refs,
        )

    @staticmethod
    def _expected(task, revision, *, allow_earlier=False):
        # Appending input and stopping a conversation do not replace its current description.
        # Approvals and replacements require equality; no action can name a future revision.
        if not (1 <= revision <= task.revision if allow_earlier else task.revision == revision):
            raise OnboardingConflict("task revision changed; reload the conversation")

    def append_input(self, task: OnboardingTask, *, body: str, resource_refs=()):
        """Apply operator input inside the caller's held task transaction."""
        if task.state in {OnboardingState.CANCELLED, OnboardingState.PUBLISHING}:
            raise OnboardingConflict("this task is not accepting messages")
        if not body.strip() and not resource_refs:
            raise OnboardingConflict("message has no content")
        task.messages.append(self._message(MessageRole.OPERATOR, body, resource_refs))
        task.input_revision += 1
        task.revision += 1
        task.proposal = None
        task.proposal_digest = task.approved_digest = task.approval_request_id = ""
        task.research_error = ""
        if task.state != OnboardingState.RESEARCHING:
            task.state = OnboardingState.QUEUED

    def add_message(self, owner, task_id, request_id, *, expected_revision, body, resource_refs=()):
        command = {
            "operation": "message",
            "task_id": task_id,
            "revision": expected_revision,
            "body": body,
            "resource_refs": list(resource_refs),
        }
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision, allow_earlier=True)
            self.append_input(task, body=body, resource_refs=resource_refs)
            return self._commit_command(connection, task, request_id, command)

    def configure(self, owner, task_id, request_id, *, request: OnboardingInput,
                  expected_revision=None, expected_input_revision=None):
        if (expected_revision is None) == (expected_input_revision is None):
            raise OnboardingConflict("supply exactly one expected task or input revision")
        command = {
            "operation": "configure", "task_id": task_id,
            **({"revision": expected_revision} if expected_input_revision is None
               else {"input_revision": expected_input_revision}),
            "input": request.model_dump(mode="json"),
        }
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            if expected_input_revision is None:
                self._expected(task, expected_revision)
            elif task.input_revision != expected_input_revision:
                raise OnboardingConflict("operator inputs changed; reload the conversation")
            updated = OnboardingInput.model_validate(self.redactor.payload(request.model_dump(mode="json")))
            changes = [
                f"{field.title or name}: {value}"
                for name, field in OnboardingInput.model_fields.items()
                if (value := getattr(updated, name)) != getattr(task.request, name)
            ]
            task.request = updated
            self.append_input(
                task, body="Investigation settings updated.\n" + "\n".join(changes),
                resource_refs=task.request.resource_refs,
            )
            return self._commit_command(connection, task, request_id, command)

    def claim(self, *, lease_seconds: float) -> OnboardingClaim | None:
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("lease duration must be positive")
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT document FROM onboarding_tasks WHERE "
                "json_extract(document, '$.state')=? OR "
                "(json_extract(document, '$.state')=? AND json_extract(document, '$.lease_until')<=?) "
                "ORDER BY json_extract(document, '$.updated_at'), id LIMIT 1",
                (OnboardingState.QUEUED, OnboardingState.RESEARCHING, self.now()),
            ).fetchone()
            if row is None:
                return None
            task = OnboardingTask.model_validate_json(row[0])
            task.state = OnboardingState.RESEARCHING
            task.lease_token = uuid.uuid4().hex
            task.lease_until = self.now() + lease_seconds
            task.claimed_input_revision = task.input_revision
            task.revision += 1
            self._write(connection, task)
            return OnboardingClaim(
                task_id=task.id, owner=task.owner, token=task.lease_token, input_revision=task.input_revision
            )

    def _held(self, connection, claim: OnboardingClaim) -> OnboardingTask:
        task = self._load(connection, claim.owner, claim.task_id)
        if (
            task.state != OnboardingState.RESEARCHING
            or task.lease_token != claim.token
            or task.lease_until <= self.now()
        ):
            raise OnboardingConflict("worker no longer owns this task")
        return task

    def heartbeat(self, claim: OnboardingClaim, *, lease_seconds: float) -> None:
        if not math.isfinite(lease_seconds) or lease_seconds <= 0:
            raise ValueError("lease duration must be positive")
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.lease_until = self.now() + lease_seconds
            self._write(connection, task)

    def current_claim(self, claim: OnboardingClaim) -> OnboardingTask:
        """Authorize a new operation against both the lease and its exact operator input."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            if task.input_revision != claim.input_revision:
                raise OnboardingConflict("operator input changed during research")
            return task

    def grant_access(self, owner, task_id, request_id, *, expected_revision, access: TaskAccess):
        """Trusted host operator entry point; no gateway command is allowed to grant secret access."""
        authority = self._host_authority()
        body = {
            "operation": "grant",
            "task_id": task_id,
            "revision": expected_revision,
            "access": access.model_dump(mode="json"),
        }
        with self._transaction() as connection:
            task = self._load(connection, owner, task_id)
            if authority.repeated(connection, owner, request_id, body):
                return task
            self._expected(task, expected_revision)
            self.append_input(task, body="The DAST operator updated the available access references.")
            authority.replace(connection, task, request_id, body, access)
            task.updated_at = self.now()
            self._write(connection, task)
            return task

    def _host_authority(self) -> HostAccess:
        if self.host_access is None:
            raise OnboardingConflict("this operation requires the host-owned access store")
        return self.host_access

    def request_preparation(self, claim: OnboardingClaim, request: PreparationRequest):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            if task.input_revision != claim.input_revision:
                raise OnboardingConflict("operator input changed before preparation")
            if task.pending_preparation is not None and task.pending_preparation != request:
                raise OnboardingConflict("the previous preparation must settle first")
            task.pending_preparation = request
            task.preparation_input_revision = claim.input_revision
            task.revision += 1
            self._write(connection, task)
            return task

    def record_preparation(self, claim: OnboardingClaim, receipt: PreparationReceipt):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            return self._record_preparation(connection, task, receipt)

    def _record_preparation(self, connection, task, receipt):
        if task.pending_preparation is None or task.pending_preparation.key != receipt.key:
            raise OnboardingConflict("preparation receipt does not match the pending operation")
        if receipt.credential_refs:
            self._host_authority().imported(connection, task, f"preparation:{receipt.key}", receipt.credential_refs)
        task.preparation = [item for item in task.preparation if item.key != receipt.key] + [receipt]
        task.pending_preparation = None
        task.revision += 1
        self._write(connection, task)
        return task

    def abandoned_preparations(self):
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT document FROM onboarding_tasks WHERE json_extract(document, '$.state') IN (?, ?) "
                "AND json_type(document, '$.pending_preparation')='object'",
                (OnboardingState.CANCELLED, OnboardingState.FAILED),
            ).fetchall()
        return [OnboardingTask.model_validate_json(row[0]) for row in rows]

    def settle_abandoned_preparation(self, previous: OnboardingTask, receipt: PreparationReceipt):
        with self._transaction() as connection:
            task = self._load(connection, previous.owner, previous.id)
            self._expected(task, previous.revision)
            if task.state not in {OnboardingState.CANCELLED, OnboardingState.FAILED}:
                raise OnboardingConflict("this task resumed before cleanup")
            return self._record_preparation(connection, task, receipt)

    def checkpoint(self, claim: OnboardingClaim, *, notes: str, message: str):
        """Persist research before releasing the turn for the next worker invocation."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.research_notes = self.redactor(notes)
            task.research_turns += 1
            task.research_error = ""
            if message:
                task.messages.append(self._message(MessageRole.DAST, message))
            task.state = OnboardingState.QUEUED
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            task.updated_at = self.now()
            self._write(connection, task)
            return task

    def fail(self, claim: OnboardingClaim, *, error: str):
        """Retain an actionable failure; new operator input can resume the same task."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.research_error = self.redactor(error)
            task.state = (
                OnboardingState.QUEUED if task.input_revision != claim.input_revision else OnboardingState.FAILED
            )
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            task.updated_at = self.now()
            self._write(connection, task)
            return task

    def finish(
        self,
        claim: OnboardingClaim,
        *,
        message: str,
        proposal: OnboardingProposal | None = None,
        notes: str | None = None,
    ):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.messages.append(self._message(MessageRole.DAST, message))
            if notes is not None:
                task.research_notes = self.redactor(notes)
            task.research_turns += 1
            task.research_error = ""
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            if task.input_revision != claim.input_revision:
                # Operator input arrived during investigation. Preserve the response, then process the new input.
                task.state = OnboardingState.QUEUED
            elif proposal is None:
                task.state = OnboardingState.WAITING
            else:
                task.proposal = proposal.model_copy(
                    update={
                        "summary": self.redactor(proposal.summary),
                        "review": self.redactor.payload(proposal.review),
                        "limitations": tuple(self.redactor(value) for value in proposal.limitations),
                    }
                )
                task.proposal_digest = kernel.canonical_digest(task.proposal.model_dump(mode="json"))
                task.state = OnboardingState.PROPOSED
            task.updated_at = self.now()
            self._write(connection, task)
            return task

    def approve(self, owner, task_id, request_id, *, expected_revision, proposal_digest):
        command = {
            "operation": "approve",
            "task_id": task_id,
            "revision": expected_revision,
            "proposal_digest": proposal_digest,
        }
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision)
            retry_publication = (
                task.state == OnboardingState.FAILED
                and bool(task.publication_error)
                and task.approved_digest == proposal_digest
            )
            if (
                task.state != OnboardingState.PROPOSED and not retry_publication
            ) or task.proposal_digest != proposal_digest:
                raise OnboardingConflict("this proposal is not available for approval")
            task.approved_digest = proposal_digest
            task.approval_request_id = request_id
            task.storage_receipt = task.publication_error = ""
            task.state = OnboardingState.PUBLISHING
            task.revision += 1
            return self._commit_command(connection, task, request_id, command)

    def cancel(self, owner, task_id, request_id, *, expected_revision):
        command = {"operation": "cancel", "task_id": task_id, "revision": expected_revision}
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision, allow_earlier=True)
            if task.state == OnboardingState.PUBLISHING:
                raise OnboardingConflict("publication must settle before cancellation")
            task.state = OnboardingState.CANCELLED
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            return self._commit_command(connection, task, request_id, command)
