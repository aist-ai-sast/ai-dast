"""What a working session is doing, read from its stream for whoever watches the job, whatever the job."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import PurePath
from typing import Any

from dastlib import message_blocks


class SessionProgress:
    """Takes each line of a session's stream and reports `said=` for its text and `did=` for a tool call.

    Handing in the result is not reported: the job's owner tells what came of it.
    """

    def __init__(self, report: Callable[..., None], *, waits_for_model: str) -> None:
        """`waits_for_model` is reported when the model refuses for capacity, once until it answers: the client
        repeats every refused call, and a wait can last hours.
        """
        self._report = report
        self._waits_for_model = waits_for_model
        self._waiting = False

    def __call__(self, line: str) -> None:
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        if message_blocks.capacity_refusal(event) and not self._waiting:
            self._waiting = True
            self._report(said=self._waits_for_model)
        if event.get("type") == message_blocks.EventType.ASSISTANT:
            self._waiting = False
            for block in message_blocks.content_blocks(event):
                self._report_block(block)

    def _report_block(self, block: dict[str, Any]) -> None:
        kind = block.get("type")
        if kind == message_blocks.BlockType.TOOL_USE and block.get("name") != message_blocks.HAND_IN_TOOL:
            self._report(did=_described(block))
        elif kind == message_blocks.BlockType.TEXT and str(block.get(kind) or "").strip():
            self._report(said=block[kind])


def _described(call: dict[str, Any]) -> str:
    """One tool call for a person: its own description, else the tool and the file it works on."""
    given = call.get("input") if isinstance(call.get("input"), dict) else {}
    name = str(call.get("name") or "")
    return str(given.get("description") or f"{name} {PurePath(str(given.get('file_path') or '')).name}").strip()
