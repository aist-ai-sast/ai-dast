"""Which processes the kernel killed for memory in this process's own control group, and who was told.

A tool killed inside a pipe leaves an empty output and a successful exit status, so the group's counter is the
only record that it died. The group is the one the host's service manager placed the caller in: sessions
running beside each other in one service share it, so a rise is a fact about the service, not about one command.
"""

from __future__ import annotations

import fcntl
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from dastlib import kernel

#: What an agent is told about a kill it can be affected by.
SERVICE_NOTICE = (
    "Host notice: the kernel killed a DAST process for lack of memory. If it was a tool of this session, that"
    " tool's output is incomplete, whatever exit status it shows."
)
#: What a delegated operation's result says about a kill that happened while it ran.
OPERATION_NOTICE = (
    "Host notice: the kernel killed a process for lack of memory while this operation ran. Its output may be"
    " incomplete, whatever exit status it shows."
)

_MEMBERSHIP = Path("/proc/self/cgroup")
_HIERARCHY = Path("/sys/fs/cgroup")


@dataclass(frozen=True)
class KillCount:
    """A reading of one group's counter. A group recreated after its service stopped counts from zero again."""

    group: int
    kills: int

    def rose_since(self, earlier: KillCount) -> bool:
        return self.group == earlier.group and self.kills > earlier.kills


def current(membership: Path = _MEMBERSHIP, hierarchy: Path = _HIERARCHY) -> KillCount | None:
    """The counter now, or `None` where the host keeps none (no cgroup v2, not Linux)."""
    try:
        group = next(line[3:] for line in membership.read_text(encoding="utf-8").splitlines()
                     if line.startswith("0::"))
        directory = hierarchy / group.lstrip("/")
        events = (directory / "memory.events").read_text(encoding="utf-8")
        kills = next(int(value) for name, value in map(str.split, events.splitlines()) if name == "oom_kill")
        return KillCount(directory.stat().st_ino, kills)
    except (OSError, ValueError, StopIteration):
        return None


@dataclass(frozen=True)
class KillNews:
    """What one finished call has to pass on about kills."""

    #: The agent has not been told of a kill.
    tell: bool = False
    #: The reading the trail does not show yet, for the row this call writes; `mark_recorded` settles it.
    record: KillCount | None = None


@contextmanager
def _marks(path: str) -> Iterator[dict]:
    """One session's marks, held under its lock and stored on leaving: per agent, the counter's group and up to
    which kill the agent was told and the trail shows it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Locked beside the marks, which are replaced whole: a write that fails leaves the earlier marks standing.
    with open(f"{path}.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        marks = kernel.json_if_present(path, {})
        yield marks
        kernel.atomic_jdump(path, marks)


def _start(marks: dict, agent: str, now: KillCount) -> bool:
    """Mark `now` as where the agent starts unless it is already watched in this group; whether it did."""
    if agent in marks and marks[agent]["group"] == now.group:
        return False
    marks[agent] = {"group": now.group, "told": now.kills, "recorded": now.kills}
    return True


def watch(marks_path: str, agent: str) -> None:
    """Before a call: start this agent's watch, so it answers for no kill that came before its first call."""
    if current() is None:
        return
    with _marks(marks_path) as marks:
        if (now := current()) is not None:
            _start(marks, agent, now)


def news(marks_path: str, agent: str, *, writes_row: bool) -> KillNews:
    """After a call: what it has to pass on. The agent is marked as told; the row settles its own mark."""
    if current() is None:
        return KillNews()
    with _marks(marks_path) as marks:
        now = current()  # read under the lock, so readings are stored in the order they were taken
        if now is None or _start(marks, agent, now):
            return KillNews()
        mark = marks[agent]
        found = KillNews(tell=now.kills > mark["told"],
                         record=now if writes_row and now.kills > mark["recorded"] else None)
        mark["told"] = now.kills
        return found


def mark_recorded(marks_path: str, agent: str, shown: KillCount) -> None:
    """Once the row is in the trail: no call that ends after this repeats the kills up to `shown`."""
    with _marks(marks_path) as marks:
        mark = marks.get(agent)
        if mark and mark["group"] == shown.group:
            mark["recorded"] = max(mark["recorded"], shown.kills)
