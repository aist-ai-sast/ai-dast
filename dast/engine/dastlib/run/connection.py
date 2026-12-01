"""Raising and dropping the network path a run reaches its target through.

Doctrine gives every run one connection decision — ProtonVPN, Tor or direct — raised before anything
touches the target and dropped when the run ends. Both halves are one command each, so both are here
rather than in a contract: a session that ran them by hand paid a model call for `protonvpn connect`, and
a run whose connection was never dropped leaves the operator's host on a VPN nobody asked for.
"""

from __future__ import annotations

import shutil
import subprocess
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict

from dastlib import kernel as kernel_mod
from dastlib.domain.policy import CONNECTION_MODES, ConnectionMode


class ConnectionDirection(StrEnum):
    """Which half of a run's connection a command performs."""

    UP = "up"
    DOWN = "down"


#: The commands each mode is raised and dropped with, for every `ConnectionMode`.
COMMANDS = {
    ConnectionMode.DIRECT: {ConnectionDirection.UP: (), ConnectionDirection.DOWN: ()},
    ConnectionMode.PROTONVPN: {
        ConnectionDirection.UP: ("protonvpn", "connect"),
        ConnectionDirection.DOWN: ("protonvpn", "disconnect"),
    },
    ConnectionMode.TOR: {
        ConnectionDirection.UP: ("sudo", "torghostng", "-s"),
        ConnectionDirection.DOWN: ("sudo", "torghostng", "-x"),
    },
}

TIMEOUT_SECONDS = kernel_mod.HANG_BACKSTOP_SECONDS


class UnknownConnectionMode(ValueError):
    """The mode is not one this engine can raise or drop."""


class ConnectionChange(BaseModel):
    """What raising or dropping a run's connection did. `ok: False` is a blocker, never a quiet fall back."""

    model_config = ConfigDict(frozen=True)

    #: Empty only for a mode this engine does not know, which `detail` then names.
    mode: ConnectionMode | Literal[""]
    ok: bool
    detail: str = ""
    #: The command run, when the mode has one; `direct` raises and drops nothing.
    command: str = ""


def unchanged(mode, detail) -> ConnectionChange:
    """A connection this host did not raise or drop, and why, recorded under the mode named if it is known."""
    return ConnectionChange(mode=mode if mode in CONNECTION_MODES else "", ok=False, detail=detail)


def _run(command):
    if not shutil.which(command[0]):
        return False, f"{command[0]} is not installed on this host"
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return False, f"{' '.join(command)} did not finish within {TIMEOUT_SECONDS}s"
    detail = (done.stdout or "").strip().splitlines()[-1:] or (done.stderr or "").strip().splitlines()[-1:]
    return done.returncode == 0, f"exit {done.returncode}: {detail[0] if detail else 'no output'}"


def _act(mode, direction):
    """Perform one half of `mode`. An empty mode is `direct`; a mode this engine does not know is refused
    rather than treated as `direct`, because continuing would test the target from the operator's own
    address."""
    try:
        mode = ConnectionMode(mode or ConnectionMode.DIRECT)
    except ValueError as unknown:
        raise UnknownConnectionMode(f"connection mode {mode!r} is not one of {list(CONNECTION_MODES)}") from unknown
    command = COMMANDS[mode][direction]
    if not command:
        return ConnectionChange(mode=mode, ok=True, detail=f"{mode}: nothing to raise or drop")
    ok, detail = _run(command)
    return ConnectionChange(mode=mode, ok=ok, command=" ".join(command), detail=detail)


def raise_connection(mode) -> ConnectionChange:
    """Bring the run's connection up."""
    return _act(mode, ConnectionDirection.UP)


def drop_connection(mode) -> ConnectionChange:
    """Drop what this run raised on this host."""
    return _act(mode, ConnectionDirection.DOWN)
