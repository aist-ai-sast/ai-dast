"""The services a run's preparation starts for the jobs after it, and the one server that keeps them.

Every job session owns its process namespace, so whatever it started ends with it. A local server or an emulator
has to serve the whole run, so the preparation asks a `tmux` server of this run to start it instead. That server
runs behind the same read boundary as the sessions, in a namespace of its own, and outlives them. The host starts
it for the job that prepares and ends it with everything it runs at teardown, whatever the run's environment rules: it
is the host's own process, not a resource on the target. Its socket and record live in host-owned state that
sessions have masked; only the preparing job is given the socket.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import select
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from dastlib import kernel as kernel_mod
from dastlib.run import session_sandbox

#: Where a session given the services finds their socket: a fixed short path, because a socket's is limited.
_MOUNT = "/tmp/dast-services"  # noqa: S108 — inside the session's own private tmpfs
_SOCKET = "tmux"
SOCKET_ENV = "DAST_SERVICES_SOCKET"

#: How long the server is given to open its socket, and the kernel to end every process of a killed namespace.
_START_SECONDS = 10
_END_SECONDS = 30


class ServicesState(StrEnum):
    """What the host knows about the services of one run."""

    #: The host keeps none for this run. An attended session starts its own, which the host cannot answer for.
    NOT_HELD = "not-held"
    RUNNING = "running"
    ENDED = "ended"


@dataclass(frozen=True)
class ServicesReach:
    """What a session boundary adds for a job that may use the run's services."""

    binds: tuple[tuple[str, str], ...] = ()
    env: tuple[tuple[str, str], ...] = ()


class _FirstProcess(BaseModel):
    """The server, the first process of its namespace, identified so that a reused pid is never taken for it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pid: int
    #: Clock ticks from boot to the process's start, which with the boot names one process.
    started: int
    boot_id: str


def _identify(pid: int) -> _FirstProcess:
    # The command name may hold spaces and parentheses; the numbered fields follow its last parenthesis.
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
    return _FirstProcess(pid=pid, started=int(fields[19]),
                         boot_id=Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip())


def _record(directory: Path) -> str:
    return str(directory / "process.json")


@contextlib.contextmanager
def _held(directory: Path):
    """The state of this run's server and a descriptor that pins it while it is `RUNNING`.

    A record that cannot be read raises: it says a server was started and not whether it still runs.
    """
    recorded = kernel_mod.json_if_present(_record(directory), None)
    if recorded is None:
        yield ServicesState.NOT_HELD, None
        return
    first = _FirstProcess.model_validate(recorded)
    descriptor = _pinned(first)
    if descriptor is None:
        yield ServicesState.ENDED, None
        return
    try:
        yield ServicesState.RUNNING, descriptor
    finally:
        os.close(descriptor)


def _pinned(first: _FirstProcess) -> int | None:
    """A descriptor of `first` while it runs. After a reboot, or once it exited, its pid may name anything."""
    try:
        descriptor = os.pidfd_open(first.pid)
    except OSError as error:
        # The number is free, or it now names a thread of another process, which `pidfd_open` refuses.
        if error.errno in (errno.ESRCH, errno.EINVAL, errno.ENOENT):
            return None
        raise
    try:
        # The descriptor pins the process before its identity is read, so the two are of one process.
        if not _exited(descriptor, 0) and _identify(first.pid) == first:
            return descriptor
    except (FileNotFoundError, ProcessLookupError):
        pass
    os.close(descriptor)
    return None


def _exited(descriptor, seconds) -> bool:
    waiting = select.poll()
    waiting.register(descriptor, select.POLLIN)
    return bool(waiting.poll(seconds * 1000))


def reach(services_dir, run_id, boundary: session_sandbox.SessionBoundary, *, starts: bool,
          environment) -> ServicesReach:
    """Offer this run's services to a session whose job `starts` them, with a server when none is running.

    Any other job is offered nothing: it reaches a service over the network, like any target.
    """
    if not starts:
        return ServicesReach()
    directory = Path(services_dir) / run_id
    with _held(directory) as (current, _descriptor):
        running = current is ServicesState.RUNNING
    if not running:
        _start(directory, boundary, environment)
    return _reach(directory)


def _reach(directory: Path) -> ServicesReach:
    return ServicesReach(binds=((str(directory / "mount"), _MOUNT),), env=((SOCKET_ENV, f"{_MOUNT}/{_SOCKET}"),))


def _start(directory: Path, boundary: session_sandbox.SessionBoundary, environment) -> None:
    tmux = shutil.which("tmux")
    if not tmux:
        raise session_sandbox.SandboxUnavailable("tmux, which keeps a run's prepared services, is not installed")
    socket = directory / "mount" / _SOCKET
    socket.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket.unlink(missing_ok=True)
    log = directory / "server.log"
    reading, writing = os.pipe()
    with os.fdopen(reading, encoding="utf-8") as report, log.open("wb") as output:
        try:
            offered = _reach(directory)
            command = session_sandbox.build(
                [tmux, "-D", "-f", "/dev/null", "-S", f"{_MOUNT}/{_SOCKET}"], boundary,
                binds=offered.binds, env=offered.env, report_fd=writing,
                # Were bubblewrap's init the first process, a child that detached itself would keep the namespace,
                # and so the record of a running server, alive after the server had died.
                as_first_process=True,
            ).command
            # In a session of its own, so a signal to the runner's process group misses it. The shell is named
            # because tmux otherwise runs commands in the account's own, and a service account may have none.
            server = subprocess.Popen(command, pass_fds=(writing,), start_new_session=True,
                                      env={**environment, "SHELL": "/bin/sh"},
                                      stdin=subprocess.DEVNULL, stdout=output, stderr=output)
        finally:
            os.close(writing)
        try:
            first = _identify(json.load(report)["child-pid"])
        except (ValueError, KeyError, OSError) as error:
            raise _refused(log) from error
    descriptor = os.pidfd_open(first.pid)
    try:
        kernel_mod.atomic_jdump(_record(directory), first.model_dump())
        deadline = time.monotonic() + _START_SECONDS
        while not socket.exists():
            if server.poll() is not None or time.monotonic() >= deadline:
                raise _refused(log)
            time.sleep(0.05)
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(descriptor, signal.SIGKILL)
        raise
    finally:
        os.close(descriptor)


def _refused(log: Path) -> session_sandbox.SandboxUnavailable:
    said = kernel_mod.one_line(log.read_text(encoding="utf-8", errors="replace"), 400)
    return session_sandbox.SandboxUnavailable(
        "the server for this run's prepared services did not start" + (f": {said}" if said else ""))


def state(services_dir, run_id) -> ServicesState:
    with _held(Path(services_dir) / run_id) as (current, _descriptor):
        return current


def end(services_dir, run_id) -> ServicesState:
    """End every service of this run, and say whether anything of them is left.

    The record stays, so the answer is the same whenever it is asked again.
    """
    with _held(Path(services_dir) / run_id) as (current, descriptor):
        if current is ServicesState.RUNNING:
            with contextlib.suppress(ProcessLookupError):
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            if not _exited(descriptor, _END_SECONDS):
                return ServicesState.RUNNING
            return ServicesState.ENDED
        return current
