"""Messages for a session that is already working, whatever job it runs and whatever model backend serves it."""

from __future__ import annotations

import itertools
import json
import logging
import threading
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from contextlib import contextmanager
from dataclasses import dataclass

from dastlib.message_blocks import EventType

logger = logging.getLogger("dast-runner")


@dataclass(frozen=True)
class SessionMessage:
    id: str
    text: str


def operator_text(body: str, *notes: str | bool) -> str:
    """What the operator wrote, with the notes that apply, as `SessionMessage.text`.

    It goes under a lead-in: the client takes text that starts with `/` for a command of its own.
    """
    return "\n\n".join(filter(None, (f"The operator writes:\n{body}", *notes)))


class SessionInbox(ABC):
    """The job owner's messages for its running session.

    The owner stores them and decides who may write one and what an unread one means for the job's result;
    the transport delivers them in order and reports which of them the session read.
    """

    @abstractmethod
    def unread(self) -> Sequence[SessionMessage]:
        """Every message the session has not read, oldest first. Asked repeatedly while the session works."""

    @abstractmethod
    def mark_read(self, message_id: str) -> None:
        """The session took this message, and those before it, into its work."""

    def stopped(self) -> bool:
        """Whether the session must stop what it is doing now. It ends without an answer and can be resumed."""
        return False


class MessageCourier:
    """Hands an inbox to one session process as protocol frames and reads back the client's receipts.

    The client takes a message after the command the session is running and repeats its frame at that moment.
    Receipts may come in another order than the messages went out, so the inbox hears of a message only once
    every earlier one is received too.
    """

    def __init__(self, inbox: SessionInbox) -> None:
        self._inbox = inbox
        self._delivered: set[str] = set()
        #: Frame id and message id of what was written to the session and is not recorded as read, oldest first.
        self._unrecorded: list[tuple[str, str]] = []
        self._received: set[str] = set()
        #: Messages go out on one thread and their receipts come back on another.
        self._lock = threading.Lock()
        self._unavailable = False
        self._stop_seen_at: float | None = None
        self._interrupt_sent = False

    @property
    def stopping_for(self) -> float | None:
        """Seconds since the owner's stop was seen, or None."""
        return None if self._stop_seen_at is None else time.monotonic() - self._stop_seen_at

    def look_for_stop(self) -> None:
        """Ask the owner once more; a stop is final for this process, whether or not it can be told of it."""
        if self._stop_seen_at is None:
            with self._outlasting_the_inbox():
                if self._inbox.stopped():
                    self._stop_seen_at = time.monotonic()

    def deliver(self, send: Callable[[str], None], *, working: bool) -> None:
        """Write each message this process has not been given, or tell it to stop.

        `working` is whether the session has begun its turn: the client acknowledges an earlier interrupt and
        works on.
        """
        self.record_receipts()
        self.look_for_stop()
        if self._stop_seen_at is not None:
            if working and not self._interrupt_sent:
                self._interrupt_sent = True
                send(interrupt_frame())
            return
        unread: Sequence[SessionMessage] = ()
        with self._outlasting_the_inbox():
            unread = self._inbox.unread()
        for message in unread:
            if message.id in self._delivered:
                continue
            frame_id = str(uuid.uuid4())
            self._delivered.add(message.id)
            with self._lock:
                self._unrecorded.append((frame_id, message.id))
            send(user_frame(message.text, frame_id))

    def received(self, frame_id: str) -> None:
        with self._lock:
            self._received.add(frame_id)
        self.record_receipts()

    @property
    def awaits_receipt(self) -> bool:
        with self._lock:
            return any(frame_id not in self._received for frame_id, _ in self._unrecorded)

    def record_receipts(self) -> None:
        """Tell the inbox what was read; what it could not take is told again with the next call."""
        with self._lock:
            read = list(itertools.takewhile(lambda sent: sent[0] in self._received, self._unrecorded))
            if read:
                with self._outlasting_the_inbox():
                    self._inbox.mark_read(read[-1][1])
                    del self._unrecorded[:len(read)]

    @contextmanager
    def _outlasting_the_inbox(self):
        """An inbox that cannot answer leaves its messages unread; the stream goes on."""
        try:
            yield
        except Exception as error:  # noqa: BLE001 — the owner's storage may fail in any way; the stream must go on
            if not self._unavailable:
                logger.warning("the session's messages are unavailable, asking again: %s", error)
            self._unavailable = True
        else:
            self._unavailable = False


def interrupt_frame() -> str:
    """The client's own request to end the turn under way, as its SDK sends it.

    The messages queued in the client are dropped with the turn: their owner still holds them as unread.
    """
    return json.dumps({
        "type": "control_request", "request_id": str(uuid.uuid4()),
        "request": {"subtype": "interrupt", "cancel_queued": True},
    }) + "\n"


def user_frame(text: str, frame_id: str = "") -> str:
    """One message as the client's streaming input takes it."""
    return json.dumps({
        "type": EventType.USER, "uuid": frame_id or str(uuid.uuid4()), "message": {"role": "user", "content": text},
    }, ensure_ascii=False) + "\n"
