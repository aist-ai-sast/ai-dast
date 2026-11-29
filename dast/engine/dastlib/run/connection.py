"""Raising and dropping the network path a run reaches its target through.

Doctrine gives every run one connection decision — ProtonVPN, Tor or direct — raised before anything
touches the target and dropped when the run ends. Both halves are one command each, so both are here
rather than in a contract: a session that ran them by hand paid a model call for `protonvpn connect`, and
a run whose connection was never dropped leaves the operator's host on a VPN nobody asked for.
"""

from __future__ import annotations

import shutil
import subprocess

from dastlib import kernel as kernel_mod

#: The commands each mode is raised and dropped with. A mode absent from here is refused rather than
#: treated as `direct`: silently continuing would test the target from the operator's own address.
COMMANDS = {
    "direct": {"up": (), "down": ()},
    "protonvpn": {"up": ("protonvpn", "connect"), "down": ("protonvpn", "disconnect")},
    "tor": {"up": ("sudo", "torghostng", "-s"), "down": ("sudo", "torghostng", "-x")},
}

TIMEOUT_SECONDS = kernel_mod.HANG_BACKSTOP_SECONDS


class UnknownConnectionMode(ValueError):
    """The mode is not one this engine can raise or drop."""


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
    mode = str(mode or "direct")
    if mode not in COMMANDS:
        raise UnknownConnectionMode(
            f"connection mode {mode!r} is not one of {sorted(COMMANDS)}"
        )
    command = COMMANDS[mode][direction]
    if not command:
        return {"mode": mode, "ok": True, "detail": "direct: nothing to raise or drop"}
    ok, detail = _run(command)
    return {"mode": mode, "ok": ok, "command": " ".join(command), "detail": detail}


def raise_connection(mode):
    """Bring the run's connection up. `ok: False` is a blocker, never a quiet fall back to direct."""
    return _act(mode, "up")


def drop_connection(mode):
    """Drop what this run raised on this host."""
    return _act(mode, "down")
