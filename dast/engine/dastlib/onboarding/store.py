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
    ProgressStep,
    ResearchProgress,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind, ResourceUploadCommand
from dastlib.preparation.models import PreparationReceipt, PreparationRequest
from dastlib.registry.target_bundles import ActivationConflict
from dastlib.secret_scrub import ProjectRedactor
from dastlib.shared_files import create_directory, share_file

# The chat keeps the latest steps; the session log retains the complete redacted stream.
PROGRESS_STEPS = 100
PROGRESS_STEP_TEXT = 600


class OnboardingNotFound(LookupError):
    """No task is visible to this integration."""


class OnboardingConflict(ValueError):
    """The requested transition no longer applies to the current conversation."""


def task_storage_key(task) -> str:
    """A task storage namespace includes its owner and never contains caller-selected paths."""
    return kernel.canonical_digest((task.owner, task.id)).removeprefix("sha256:")


def task_directory(layout, task) -> Path:
    """Everything the host keeps for one task; deleting the task removes it."""
    return Path(layout.onboarding_host_dir) / task_storage_key(task)


def turn_workspace(layout, task, claim) -> Path:
    """One research turn's private directory."""
    return task_directory(layout, task) / "research" / claim.token


class OnboardingStore:
    def __init__(
        self, database: str | Path, *, redactor: ProjectRedactor, now=time.time,
    ):
        self.database = Path(database)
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
        return task

    @staticmethod
    def _write(connection, task: OnboardingTask) -> None:
        connection.execute(
            "INSERT INTO onboarding_tasks(id, owner, document) VALUES (?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET document=excluded.document",
            (task.id, task.owner, task.model_dump_json(exclude_computed_fields=True)),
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
                self._resource(connection, owner, task.id, resource.replaces)
                if connection.execute(
                    "SELECT 1 FROM onboarding_resources WHERE owner=? AND task_id=? "
                    "AND json_extract(document, '$.replaces')=?",
                    (owner, task.id, resource.replaces),
                ).fetchone():
                    raise OnboardingConflict("attachment was already replaced; reload the current inputs")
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

    def pending_tasks(self, state: OnboardingState) -> list[OnboardingTask]:
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT document FROM onboarding_tasks WHERE json_extract(document, '$.state')=? "
                "ORDER BY json_extract(document, '$.updated_at'), id",
                (state,),
            ).fetchall()
        return [OnboardingTask.model_validate_json(row[0]) for row in rows]

    @staticmethod
    def _target_owned(connection, owner, target) -> bool:
        existing = connection.execute(
            "SELECT owner FROM onboarding_target_owners WHERE target=?", (target,)
        ).fetchone()
        if existing is not None and existing[0] != owner:
            raise OnboardingConflict("target belongs to another integration")
        return existing is not None

    def check_target_owner(self, owner, target):
        """Refuse a name another integration published, before anything is proposed under it."""
        with self._transaction() as connection:
            self._target_owned(connection, owner, target)

    def reserve_publication_targets(self, task: OnboardingTask, *, active_targets):
        with self._transaction() as connection:
            for target in task.proposal.targets:
                owned = self._target_owned(connection, task.owner, target.target)
                if not owned and target.target in active_targets and target.replaces_revision is None:
                    raise ActivationConflict("this name was taken by another target since the proposal was prepared")
                connection.execute(
                    "INSERT INTO onboarding_target_owners(target, owner) VALUES (?, ?) ON CONFLICT(target) DO NOTHING",
                    (target.target, task.owner),
                )

    def save_publication(self, task: OnboardingTask):
        task.updated_at = self.now()
        with self._transaction() as connection:
            current = self._load(connection, task.owner, task.id)
            if (current.state not in {OnboardingState.PUBLISHING, OnboardingState.DELETING}
                    or current.approved_digest != task.approved_digest):
                raise OnboardingConflict("publication no longer matches the approved task")
            if current.state == OnboardingState.DELETING:
                task.state = OnboardingState.DELETING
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
        if task.state in {OnboardingState.CANCELLED, OnboardingState.PUBLISHING,
                          OnboardingState.DELETING, OnboardingState.DELETED}:
            raise OnboardingConflict("this task is not accepting messages")
        if not body.strip() and not resource_refs:
            raise OnboardingConflict("message has no content")
        task.messages.append(self._message(MessageRole.OPERATOR, body, resource_refs))
        task.input_revision += 1
        task.revision += 1
        # The last proposal stays readable while it is reworked; without its approval it cannot be published.
        task.approved_digest = task.approval_request_id = ""
        task.research_error = task.publication_error = ""
        task.proposal_refused = False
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
            self._complete_progress(task)
            task.messages.append(OnboardingMessage(
                id=task.lease_token, role=MessageRole.DAST, body="", created_at=self.now(),
                progress=ResearchProgress(),
            ))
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

    def record_progress(self, claim: OnboardingClaim, *, said: str = "", did: str = ""):
        """Add what the session said, or count a command it ran under what it said last."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            for index, message in enumerate(task.messages):
                if message.id == claim.token and message.progress is not None:
                    steps = message.progress.steps
                    if said or not steps:
                        steps = (*steps, ProgressStep(at=self.now(), text=self._progress_text(said or did)))
                    if did:
                        steps = (*steps[:-1], steps[-1].model_copy(update={
                            "actions": steps[-1].actions + 1, "latest_action": self._progress_text(did),
                        }))
                    task.messages[index] = message.model_copy(update={
                        "progress": message.progress.model_copy(update={"steps": steps[-PROGRESS_STEPS:]}),
                    })
                    self._write(connection, task)
                    break

    def _progress_text(self, text):
        return kernel.one_line(self.redactor(text), PROGRESS_STEP_TEXT)

    def _complete_progress(self, task, body=None):
        """Settle the existing turn message without flooding the conversation with stream fragments."""
        found = False
        for index, message in enumerate(task.messages):
            if message.progress is not None and message.progress.completed_at is None:
                values = {"progress": message.progress.model_copy(update={"completed_at": self.now()})}
                if body is not None:
                    values["body"] = self.redactor(body)
                task.messages[index] = message.model_copy(update=values)
                found = True
        if body and not found:
            task.messages.append(self._message(MessageRole.DAST, body))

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
        task.preparation = [item for item in task.preparation if item.key != receipt.key] + [receipt]
        task.pending_preparation = None
        task.revision += 1
        self._write(connection, task)
        return task

    def abandoned_preparations(self):
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT document FROM onboarding_tasks WHERE json_extract(document, '$.state') IN (?, ?, ?) "
                "AND json_type(document, '$.pending_preparation')='object'",
                (OnboardingState.CANCELLED, OnboardingState.FAILED, OnboardingState.DELETING),
            ).fetchall()
        return [OnboardingTask.model_validate_json(row[0]) for row in rows]

    def settle_abandoned_preparation(self, previous: OnboardingTask, receipt: PreparationReceipt):
        with self._transaction() as connection:
            task = self._load(connection, previous.owner, previous.id)
            self._expected(task, previous.revision)
            if task.state not in {OnboardingState.CANCELLED, OnboardingState.FAILED, OnboardingState.DELETING}:
                raise OnboardingConflict("this task resumed before cleanup")
            return self._record_preparation(connection, task, receipt)

    def checkpoint(self, claim: OnboardingClaim, *, message: str):
        """Record the turn's message and release the task for the next worker invocation."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.research_turns += 1
            task.research_error = ""
            self._complete_progress(task, message)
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
            task.publication_error = ""
            self._complete_progress(task)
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
    ):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            self._complete_progress(task, message)
            task.research_turns += 1
            task.research_error = task.publication_error = ""
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            if task.input_revision != claim.input_revision:
                # Operator input arrived during investigation. Preserve the response, then process the new input.
                task.state = OnboardingState.QUEUED
            elif proposal is None:
                task.state = OnboardingState.WAITING
            else:
                # The targets name what will be published; everything else is text for the operator.
                task.proposal = OnboardingProposal.model_validate({
                    **self.redactor.payload(proposal.model_dump(mode="json", exclude={"targets"})),
                    "targets": proposal.targets,
                })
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
            if (
                task.state != OnboardingState.PROPOSED and not task.publication_retryable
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
            if task.state in {OnboardingState.DELETING, OnboardingState.DELETED}:
                raise OnboardingConflict("task deletion is already in progress")
            task.state = OnboardingState.CANCELLED
            self._complete_progress(task)
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            return self._commit_command(connection, task, request_id, command)

    def request_delete(self, owner, task_id, request_id, *, expected_revision):
        command = {"operation": "delete", "task_id": task_id, "revision": expected_revision}
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision, allow_earlier=True)
            if task.state != OnboardingState.DELETED:
                task.state = OnboardingState.DELETING
                task.revision += 1
            return self._commit_command(connection, task, request_id, command)

    def delete(self, previous: OnboardingTask, *, cleanup):
        """Clean and erase a stopped task while its caller holds the task's exclusive host lock."""
        with self._transaction() as connection:
            task = self._load(connection, previous.owner, previous.id)
            if task.state == OnboardingState.DELETED:
                return task
            if task.state != OnboardingState.DELETING or task.pending_preparation is not None:
                raise OnboardingConflict("task is not ready for deletion")
            resources = connection.execute(
                "SELECT id FROM onboarding_resources WHERE owner=? AND task_id=?", (task.owner, task.id),
            ).fetchall()
        cleanup(task, tuple(row[0] for row in resources))
        with self._transaction() as connection:
            current = self._load(connection, task.owner, task.id)
            if current.state == OnboardingState.DELETED:
                return current
            self._expected(current, task.revision)
            if current.state != OnboardingState.DELETING or current.pending_preparation is not None:
                raise OnboardingConflict("task changed during deletion")
            connection.execute("DELETE FROM onboarding_resources WHERE owner=? AND task_id=?", (task.owner, task.id))
            task = OnboardingTask(
                id=task.id, owner=task.owner, revision=task.revision + 1, state=OnboardingState.DELETED,
                request=OnboardingInput(), updated_at=self.now(),
            )
            self._write(connection, task)
            return task
