"""Authoritative onboarding conversations and fenced worker ownership."""

from __future__ import annotations

import math
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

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
    ProposalOutline,
    ResearchProgress,
    StoppedSession,
)
from dastlib.domain.onboarding_resources import OnboardingResource, ResourceKind, ResourceUploadCommand
from dastlib.preparation.models import PreparationReceipt, PreparationRequest
from dastlib.registry.target_bundles import ActivationConflict
from dastlib.secret_scrub import ProjectRedactor
from dastlib.shared_files import create_directory, share_file

# The chat keeps the latest steps; the session log retains the complete redacted stream.
PROGRESS_STEPS = 100
PROGRESS_COMMAND_TEXT = 600
_INPUTS = "-inputs"
STOPPED = ("**DAST is waiting for you.** Its notes and drafts are kept. "
           "Write what to change and it will continue from here.")


class OnboardingNotFound(LookupError):
    """No task is visible to this integration."""


class OnboardingConflict(ValueError):
    """The requested transition no longer applies to the current conversation."""


class TaskIdentity(NamedTuple):
    """What names a task and its directory."""

    owner: str
    id: str


def task_storage_key(task) -> str:
    """A task storage namespace includes its owner and never contains caller-selected paths."""
    return kernel.canonical_digest((task.owner, task.id)).removeprefix("sha256:")


def task_directory(layout, task) -> Path:
    """Everything the host keeps for one task; deleting the task removes it."""
    return Path(layout.onboarding_host_dir) / task_storage_key(task)


def turn_workspace(layout, task, claim) -> Path:
    """One research turn's private directory."""
    return task_directory(layout, task) / "research" / claim.token


def turn_inputs(layout, task, claim) -> Path:
    """One research turn's copies of the attachments, beside its workspace."""
    return turn_workspace(layout, task, claim).with_name(f"{claim.token}{_INPUTS}")


def kept_inputs(layout) -> dict[Path, list[Path]]:
    """The attachment copies still on disk, by the `task_directory` that holds them."""
    kept: dict[Path, list[Path]] = {}
    for copies in Path(layout.onboarding_host_dir).glob(f"*/research/*{_INPUTS}"):
        kept.setdefault(copies.parents[1], []).append(copies)
    return kept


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
        attached = f"Attached {resource.name}"
        if message := command.values.message.strip():
            body["message"] = message
            attached = f"{message}\n\n{attached}"
        with self._transaction() as connection:
            repeated = self._command(connection, owner, command.request_id, body)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, resource.task_id)
            self._expected(task, command.expected_revision, allow_earlier=not resource.replaces)
            if resource.replaces:
                self._require_in_force(connection, owner, task.id, resource.replaces)
            self.append_input(task, body=attached, resource_refs=(resource.id,), changes_inputs=True)
            persist()
            self._insert_resource(connection, owner, resource)
            return self._commit_command(connection, task, command.request_id, body)

    def remove_resource(self, owner, task_id, request_id, *, expected_revision, resource_id):
        """Withdraw one attachment without starting a turn; the host worker deletes its file."""
        command = {
            "operation": "remove-resource", "task_id": task_id, "revision": expected_revision,
            "resource_id": resource_id,
        }
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision, allow_earlier=True)
            self._require_accepting(task)
            self._require_in_force(connection, owner, task_id, resource_id)
            resource = self._change_resource(connection, task, resource_id, removed=True)
            task.messages.append(self._message(MessageRole.OPERATOR, f"Removed {resource.name}"))
            task.revision += 1
            return self._commit_command(connection, task, request_id, command)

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

    def _require_in_force(self, connection, owner, task_id, resource_id):
        if self._resource(connection, owner, task_id, resource_id).removed or connection.execute(
            "SELECT 1 FROM onboarding_resources WHERE owner=? AND task_id=? AND json_extract(document, '$.replaces')=?",
            (owner, task_id, resource_id),
        ).fetchone():
            raise OnboardingConflict("attachment was already replaced or removed; reload the current inputs")

    def _change_resource(self, connection, task, resource_id, **changes) -> OnboardingResource:
        """Update the stored attachment itself, so a change made since the caller read it is kept."""
        changed = self._resource(connection, task.owner, task.id, resource_id).model_copy(update=changes)
        connection.execute(
            "UPDATE onboarding_resources SET document=? WHERE owner=? AND task_id=? AND id=?",
            (changed.model_dump_json(), task.owner, task.id, resource_id),
        )
        return changed

    def record_resource_problem(self, claim, resource_id, problem: str) -> OnboardingTask:
        """Keep why an attachment cannot be used as its kind, for the operator and every later turn."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            problem = self.redactor(problem)
            if self._resource(connection, task.owner, task.id, resource_id).problem != problem:
                self._change_resource(connection, task, resource_id, problem=problem)
                task.revision += 1
                self._write(connection, task)
            return task

    def record_imported_credentials(self, claim, resource: OnboardingResource, references):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            self._change_resource(connection, task, resource.id, credential_refs=tuple(references), consumed=True)
            task.revision += 1
            self._write(connection, task)
            return task

    def retired_inputs(self) -> list[OnboardingResource]:
        """Removed attachments, and private inputs that were consumed, replaced or cancelled."""
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT r.owner, r.task_id, r.id FROM onboarding_resources r "
                "JOIN onboarding_tasks t ON t.id=r.task_id AND t.owner=r.owner "
                "WHERE json_extract(r.document, '$.removed')=1 OR (json_extract(r.document, '$.kind')=? AND ("
                "json_extract(r.document, '$.consumed')=1 OR json_extract(t.document, '$.state')=? OR "
                "EXISTS (SELECT 1 FROM onboarding_resources newer WHERE newer.owner=r.owner "
                "AND newer.task_id=r.task_id AND json_extract(newer.document, '$.replaces')=r.id)))",
                (ResourceKind.CREDENTIALS, OnboardingState.CANCELLED),
            ).fetchall()
            return [self._resource(connection, *row) for row in rows]

    def identities(self) -> list[TaskIdentity]:
        """Every task, without reading its conversation."""
        with self._transaction() as connection:
            rows = connection.execute("SELECT owner, id FROM onboarding_tasks").fetchall()
        return [TaskIdentity(*row) for row in rows]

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

    @staticmethod
    def _require_accepting(task):
        if not task.accepts_input:
            raise OnboardingConflict("this task is not accepting messages")

    def append_input(self, task: OnboardingTask, *, body: str, resource_refs=(), changes_inputs=False):
        """Apply operator input inside the caller's held task transaction."""
        self._require_accepting(task)
        if not body.strip() and not resource_refs:
            raise OnboardingConflict("message has no content")
        task.input_revision += 1
        task.messages.append(self._message(MessageRole.OPERATOR, body, resource_refs).model_copy(update={
            "input_revision": task.input_revision, "changes_inputs": changes_inputs,
        }))
        task.revision += 1
        # The last proposal stays readable while it is reworked; without its approval it cannot be published.
        task.approved_digest = task.approval_request_id = ""
        task.research_error = task.publication_error = ""
        task.proposal_refused = False
        if task.state != OnboardingState.RESEARCHING:
            task.state = OnboardingState.QUEUED
            # A stopped preparation is ended before the message is taken up.
            task.stopped = task.stopped and task.pending_preparation is not None

    def add_message(self, owner, task_id, request_id, *, expected_revision, body, resource_refs=()):
        return self._apply(
            "message", owner, task_id, request_id, expected_revision, allow_earlier=True,
            change=lambda task: self.append_input(task, body=body, resource_refs=resource_refs),
            body=body, resource_refs=list(resource_refs),
        )

    def _apply(self, operation, owner, task_id, request_id, expected_revision, *, change, allow_earlier=False,
               **values):
        """Run one operator command once: a repeated request returns the task as it is."""
        command = {"operation": operation, "task_id": task_id, "revision": expected_revision, **values}
        with self._transaction() as connection:
            repeated = self._command(connection, owner, request_id, command)
            if repeated is not None:
                return repeated
            task = self._load(connection, owner, task_id)
            self._expected(task, expected_revision, allow_earlier=allow_earlier)
            change(task)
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
                resource_refs=task.request.resource_refs, changes_inputs=True,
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
            if not task.stopped:
                # A stopped turn whose worker died only settles its stop; what the operator wrote is for the next one.
                task.claimed_input_revision = task.input_revision
            self._complete_progress(task)
            task.messages.append(OnboardingMessage(
                id=task.lease_token, role=MessageRole.DAST, body="", created_at=self.now(),
                progress=ResearchProgress(),
            ))
            task.revision += 1
            self._write(connection, task)
            return OnboardingClaim(task_id=task.id, owner=task.owner, token=task.lease_token)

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

    def held_task(self, claim: OnboardingClaim) -> OnboardingTask:
        """The task while this claim still owns it. New operator input is for its session to read, not a loss."""
        with self._transaction() as connection:
            return self._held(connection, claim)

    def mark_read(self, claim: OnboardingClaim, message_id: str) -> None:
        """Advance what research has read to this message, unless something up to it needs a new turn."""
        with self._transaction() as connection:
            task = self._held(connection, claim)
            taken = next((message.input_revision for message in task.unread_messages if message.id == message_id), 0)
            for message in task.unread_messages:
                if message.changes_inputs or message.input_revision > taken:
                    break
                task.claimed_input_revision = message.input_revision
            self._write(connection, task)

    def record_progress(self, claim: OnboardingClaim, *, said: str = "", did: str = ""):
        """Add what the session said, or count a command it ran under what it said last.

        What it said is kept whole: it may be a question to the operator.
        """
        with self._transaction() as connection:
            task = self._held(connection, claim)
            for index, message in enumerate(task.messages):
                if message.id == claim.token and message.progress is not None:
                    steps = message.progress.steps
                    if said or not steps:
                        steps = (*steps, ProgressStep(
                            at=self.now(), text=self.redactor(said) or self._command_text(did)))
                    if did:
                        steps = (*steps[:-1], steps[-1].model_copy(update={
                            "actions": steps[-1].actions + 1, "latest_action": self._command_text(did),
                        }))
                    task.messages[index] = message.model_copy(update={
                        "progress": message.progress.model_copy(update={"steps": steps[-PROGRESS_STEPS:]}),
                    })
                    self._write(connection, task)
                    break

    def record_outline(self, claim: OnboardingClaim, outline: ProposalOutline) -> None:
        """Keep the draft the operator reads. Like progress, it changes nothing an action could refer to."""
        outline = ProposalOutline.model_validate(self.redactor.payload(outline.model_dump(mode="json")))
        with self._transaction() as connection:
            task = self._held(connection, claim)
            if task.outline != outline:
                task.outline = outline
                self._write(connection, task)

    def _command_text(self, text):
        return kernel.one_line(self.redactor(text), PROGRESS_COMMAND_TEXT)

    def _complete_progress(self, task, body=None, *, stopped=False):
        """Settle the existing turn message without flooding the conversation with stream fragments."""
        found = False
        for index, message in enumerate(task.messages):
            if message.progress is not None and message.progress.completed_at is None:
                values = {"progress": message.progress.model_copy(update={"completed_at": self.now()})}
                if body is not None:
                    values["body"] = self.redactor(body)
                if stopped:
                    values["stopped"] = True
                task.messages[index] = message.model_copy(update=values)
                found = True
        if body and not found:
            task.messages.append(self._message(MessageRole.DAST, body).model_copy(update={"stopped": stopped}))

    def _settle_stop(self, task, message=""):
        """End stopped work: it waits for the operator, unless they already wrote what to do next."""
        if task.pending_preparation is not None:
            # Its container is the worker's to end, which the next claim does.
            self._complete_progress(task, message)
            task.stopped, task.state = True, OnboardingState.QUEUED
            return
        waits = not task.input_unread
        self._complete_progress(task, "\n\n".join(filter(None, (message, waits and STOPPED))), stopped=True)
        task.state = OnboardingState.WAITING if waits else OnboardingState.QUEUED
        task.stopped = waits

    def request_preparation(self, claim: OnboardingClaim, request: PreparationRequest):
        with self._transaction() as connection:
            task = self._held(connection, claim)
            if task.pending_preparation == request:
                # Taking up the pending recipe starts nothing new, so nothing written or stopped since refuses it.
                return task
            if task.input_unread:
                raise OnboardingConflict("the operator wrote something research has not read yet")
            if task.stopped:
                raise OnboardingConflict("the operator stopped the work")
            if task.pending_preparation is not None:
                raise OnboardingConflict("the previous preparation must settle first")
            task.pending_preparation = request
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

    def checkpoint(self, claim: OnboardingClaim, *, message: str, stopped_session: StoppedSession | None = None):
        """Record the turn's message and release the task for the next worker invocation.

        `stopped_session` is the session that invocation continues.
        """
        with self._transaction() as connection:
            task = self._held(connection, claim)
            task.research_turns += 1
            task.research_error = ""
            task.stopped_session = stopped_session
            if task.stopped:
                self._settle_stop(task, message)
            else:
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
            # The stop of a preparation that could not be ended stands, so no later turn runs it.
            task.stopped = task.stopped and task.pending_preparation is not None
            task.stopped_session = None
            self._complete_progress(task)
            task.state = (OnboardingState.QUEUED if task.input_unread and not task.stopped
                          else OnboardingState.FAILED)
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
            task.stopped, task.stopped_session = False, None
            task.research_turns += 1
            task.research_error = task.publication_error = ""
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1
            if task.input_unread:
                # The response is kept in the conversation, and the next turn answers what it did not take in.
                task.state = OnboardingState.QUEUED
            elif proposal is None:
                task.state = OnboardingState.WAITING
            else:
                # The targets name what will be published; everything else is text for the operator.
                task.proposal = OnboardingProposal.model_validate({
                    **self.redactor.payload(proposal.model_dump(mode="json", exclude={"targets"})),
                    "targets": proposal.targets,
                })
                task.outline = None
                task.proposal_digest = kernel.canonical_digest(task.proposal.model_dump(mode="json"))
                task.state = OnboardingState.PROPOSED
            task.updated_at = self.now()
            self._write(connection, task)
            return task

    def approve(self, owner, task_id, request_id, *, expected_revision, proposal_digest):
        def change(task):
            if (
                task.state != OnboardingState.PROPOSED and not task.publication_retryable
            ) or task.proposal_digest != proposal_digest:
                raise OnboardingConflict("this proposal is not available for approval")
            task.approved_digest = proposal_digest
            task.approval_request_id = request_id
            task.storage_receipt = task.publication_error = ""
            task.state = OnboardingState.PUBLISHING
            task.revision += 1

        return self._apply("approve", owner, task_id, request_id, expected_revision, change=change,
                           proposal_digest=proposal_digest)

    def stop(self, owner, task_id, request_id, *, expected_revision):
        """Stop the work under way and keep the task for the operator's next message."""
        def change(task):
            self._require_accepting(task)
            # Work that ended on its own meanwhile leaves nothing to stop, and that is what the operator asked for.
            if task.stoppable:
                if task.state == OnboardingState.RESEARCHING:
                    task.stopped = True
                else:
                    self._settle_stop(task)
                task.revision += 1

        return self._apply("stop", owner, task_id, request_id, expected_revision, change=change, allow_earlier=True)

    def cancel(self, owner, task_id, request_id, *, expected_revision):
        def change(task):
            if task.state == OnboardingState.PUBLISHING:
                raise OnboardingConflict("publication must settle before cancellation")
            if task.state in {OnboardingState.DELETING, OnboardingState.DELETED}:
                raise OnboardingConflict("task deletion is already in progress")
            task.state = OnboardingState.CANCELLED
            self._complete_progress(task)
            task.lease_token = ""
            task.lease_until = 0
            task.revision += 1

        return self._apply("cancel", owner, task_id, request_id, expected_revision, change=change, allow_earlier=True)

    def request_delete(self, owner, task_id, request_id, *, expected_revision):
        def change(task):
            if task.state != OnboardingState.DELETED:
                task.state = OnboardingState.DELETING
                task.revision += 1

        return self._apply("delete", owner, task_id, request_id, expected_revision, change=change, allow_earlier=True)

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
