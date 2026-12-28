"""An operator's conversation with an agent job, whatever the job: what was said, what was read, what a turn reports.

The job stores it and hands in text that is already redacted; `run.session_messages` carries what the operator
writes to the running session.
"""

import uuid
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class MessageRole(StrEnum):
    OPERATOR = "operator"
    DAST = "dast"


class ProgressStep(BaseModel):
    """One thing the session said it is doing, and the commands it ran before saying the next one."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    at: float
    text: str
    actions: int = 0
    latest_action: str = ""


class TurnProgress(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    #: Read from older records only; a turn records steps.
    text: str = ""
    steps: tuple[ProgressStep, ...] = ()
    completed_at: float | None = None


class ConversationMessage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    role: MessageRole
    body: str = ""
    created_at: float
    resource_refs: tuple[str, ...] = ()
    #: Present on a report: a message a turn writes in while it works.
    progress: TurnProgress | None = Field(default=None, exclude_if=lambda progress: progress is None)
    #: The conversation's `input_revision` this operator input produced. 0 for the initial request, for input that
    #: asks nothing of the job, and in older records.
    input_revision: int = Field(default=0, exclude_if=lambda revision: not revision)
    #: It changes files or settings a turn is started with, so only a new turn can take it up.
    changes_inputs: bool = Field(default=False, exclude_if=lambda changes: not changes)
    #: The operator stopped the work this message reports on.
    stopped: bool = Field(default=False, exclude_if=lambda stopped: not stopped)
    #: The turn ended before its session answered; the body says why.
    interrupted: bool = Field(default=False, exclude_if=lambda interrupted: not interrupted)
    #: The turn reporting here went on in a later message, below the operator input it had read.
    continued: bool = Field(default=False, exclude_if=lambda continued: not continued)

    @property
    def is_open(self) -> bool:
        return self.progress is not None and self.progress.completed_at is None


class Conversation(BaseModel):
    """The messages, and how far the job's session has read them."""

    model_config = ConfigDict(extra="forbid")

    messages: list[ConversationMessage] = Field(default_factory=list)
    input_revision: int = 1
    #: The newest operator input the current or last turn has read.
    claimed_input_revision: int = 0

    @property
    def input_unread(self) -> bool:
        """Whether the operator sent something the job has not read; its answer then cannot settle the work."""
        return self.input_revision != self.claimed_input_revision

    @property
    def unread_messages(self) -> list[ConversationMessage]:
        return [message for message in self.messages if message.input_revision > self.claimed_input_revision]

    @property
    def read_messages(self) -> list[ConversationMessage]:
        return [message for message in self.messages if message.input_revision <= self.claimed_input_revision]

    @property
    def turn_reports(self) -> list[ConversationMessage]:
        """What the turn under way reports in, oldest first; nothing between two turns."""
        reports = [message for message in self.messages if message.progress is not None]
        if not reports or not reports[-1].is_open:
            return []
        first = len(reports) - 1
        while first and reports[first - 1].continued:
            first -= 1
        return reports[first:]

    def add_input(self, message: ConversationMessage, *, changes_inputs: bool = False) -> None:
        self.input_revision += 1
        self.messages.append(message.model_copy(update={
            "input_revision": self.input_revision, "changes_inputs": changes_inputs,
        }))

    def mark_read(self, message_id: str) -> None:
        """Advance what the session has read to this message, unless something up to it needs a new turn."""
        unread = self.unread_messages
        taken = next((message.input_revision for message in unread if message.id == message_id), 0)
        for message in unread:
            if message.changes_inputs or message.input_revision > taken:
                break
            self.claimed_input_revision = message.input_revision

    def begin_turn(self, *, at: float, reads_input: bool = True) -> None:
        """End what an earlier turn left open and start reporting above the messages this one has not read.

        `reads_input` is false for a turn that only finishes the earlier one: the operator's input waits for the next.
        """
        if reads_input:
            self.claimed_input_revision = self.input_revision
        self.settle_report(at=at)
        unread = {message.id for message in self.unread_messages}
        place = next((index for index, message in enumerate(self.messages) if message.id in unread), len(self.messages))
        self._insert_report(place, at)

    def report_step(self, *, at: float, said: str = "", did: str = "") -> bool:
        """Add what the session said, or count a command under the report's last step; the first command of a report
        without steps opens one. False when no turn is under way.
        """
        self._follow_read_input(at)
        index = self._open_index()
        if index is None:
            return False
        report = self.messages[index]
        steps = report.progress.steps
        if said or not steps:
            steps = (*steps, ProgressStep(at=at, text=said or did))
        if did:
            steps = (*steps[:-1], steps[-1].model_copy(update={
                "actions": steps[-1].actions + 1, "latest_action": did}))
        self.messages[index] = report.model_copy(update={
            "progress": report.progress.model_copy(update={"steps": steps})})
        return True

    def settle_report(self, *, at: float, body: str = "", stopped: bool = False, interrupted: bool = False) -> None:
        """End the turn's open report. A `body` ends it below the operator messages the turn read, or is a message of
        its own when no report is open.
        """
        ending = {"stopped": stopped, "interrupted": interrupted}
        if body:
            self._follow_read_input(at)
        index = self._open_index()
        if index is not None:
            report = self.messages[index]
            self.messages[index] = report.model_copy(update={
                "body": body, "progress": report.progress.model_copy(update={"completed_at": at}), **ending})
        elif body:
            self.messages.append(ConversationMessage(role=MessageRole.DAST, body=body, created_at=at, **ending))

    def history(self, *, after: int | None = None) -> list[dict[str, Any]]:
        """What a session is told of the conversation: all it may read, or only the input after revision `after`.

        A settled turn is told by its answer. One cut short left only its steps.
        """
        told = self._answered_reports()
        return [
            message.model_dump(mode="json", exclude={"progress"} if message.id in told else None)
            for message in self.read_messages
            if not (message.continued and message.id in told) and (after is None or message.input_revision > after)
        ]

    def _insert_report(self, index: int, at: float) -> None:
        self.messages.insert(index, ConversationMessage(
            role=MessageRole.DAST, created_at=at, progress=TurnProgress()))

    def _open_index(self) -> int | None:
        return next((index for index, message in enumerate(self.messages) if message.is_open), None)

    def _follow_read_input(self, at: float) -> None:
        """Let the turn under way report below the newest operator message it has read; unread ones stay last.

        What it reported before stays above; a report with nothing in it moves as a whole.
        """
        working = self._open_index()
        if working is None:
            return
        read = [index for index, message in enumerate(self.messages)
                if index > working and 0 < message.input_revision <= self.claimed_input_revision]
        if not read:
            return
        report = self.messages[working]
        if not report.progress.steps:
            self.messages.insert(read[-1] + 1, report)
            del self.messages[working]
            return
        self._insert_report(read[-1] + 1, at)
        self.messages[working] = report.model_copy(update={
            "progress": report.progress.model_copy(update={"completed_at": at}), "continued": True})

    def _answered_reports(self) -> set[str]:
        """The reports of settled turns whose steps the turn's own answer sums up."""
        told, answered = set(), False
        for message in reversed(self.messages):
            if message.progress is None:
                continue
            if not message.continued:
                answered = bool(message.body) and not message.stopped and not message.interrupted
            if answered:
                told.add(message.id)
        return told
