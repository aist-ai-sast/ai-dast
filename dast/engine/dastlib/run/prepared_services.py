"""The services a run's preparation starts for the jobs after it, and the one server that keeps them.

Every job session owns its process namespace, so whatever it started ends with it. A local server or an emulator
has to serve the whole run, so the preparation asks a `tmux` server of this run to start it instead. That server
runs behind the same read boundary as the sessions, in a namespace of its own, and outlives them. The host starts
it for the job that prepares and ends it with everything it runs at teardown, whatever the run's environment rules: it
is the host's own process, not a resource on the target. Its record lives in host-owned state that sessions have
masked, and its socket in a directory `session_sandbox` hides from sessions.
"""

from __future__ import annotations

import contextlib
import errno
import os
import select
import shutil
import signal
import subprocess
import time
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from dastlib import kernel as kernel_mod, layout
from dastlib.run import session_sandbox

#: How long the server is given to open its socket, and its launcher to end every process of its namespace.
_START_SECONDS = 10
_END_SECONDS = 30


class ServicesState(StrEnum):
    """What the host knows about the services of one run."""

    #: The host keeps none for this run. An attended session starts its own, which the host cannot answer for.
    NOT_HELD = "not-held"
    RUNNING = "running"
    ENDED = "ended"


class _Launcher(BaseModel):
    """The server's launcher, identified so that a reused pid is never taken for it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pid: int
    #: Clock ticks from boot to the process's start, which with the boot names one process.
    started: int
    boot_id: str


def _identify(pid: int) -> _Launcher:
    # The command name may hold spaces and parentheses; the numbered fields follow its last parenthesis.
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()
    return _Launcher(pid=pid, started=int(fields[19]),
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
    first = _Launcher.model_validate(recorded)
    descriptor = _pinned(first)
    if descriptor is None:
        yield ServicesState.ENDED, None
        return
    try:
        yield ServicesState.RUNNING, descriptor
    finally:
        os.close(descriptor)


def _pinned(first: _Launcher) -> int | None:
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
          environment) -> str:
    """The socket of this run's server for a session whose job `starts` services, started when none is running.

    Any other job is given none: it reaches a service over the network, like any target.
    """
    if not starts:
        return ""
    directory = Path(services_dir) / run_id
    with _held(directory) as (current, _descriptor):
        running = current is ServicesState.RUNNING
    if not running:
        _start(directory, boundary, environment)
    return str(_socket(run_id))


def running_socket(services_dir, run_id) -> str:
    """The socket of this run's server while it runs, else blank."""
    return str(_socket(run_id)) if state(services_dir, run_id) is ServicesState.RUNNING else ""


def _socket_directory(run_id) -> Path | None:
    sockets = layout.services_sockets_dir()
    return Path(sockets, run_id) if sockets else None


def _socket(run_id) -> Path:
    directory = _socket_directory(run_id)
    if directory is None:
        raise session_sandbox.SandboxUnavailable("this host has no directory under /run for a run's services' sockets")
    return directory / "tmux"


def _start(directory: Path, boundary: session_sandbox.SessionBoundary, environment) -> None:
    tmux = shutil.which("tmux")
    if not tmux:
        raise session_sandbox.SandboxUnavailable("tmux, which keeps a run's prepared services, is not installed")
    socket = _socket(directory.name)
    socket.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    socket.unlink(missing_ok=True)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    log = directory / "server.log"
    # The shell is named because tmux otherwise runs commands in the account's own, and a service account may have
    # none. It is named inside the boundary because the launcher sets it to the account's.
    command = session_sandbox.build([tmux, "-D", "-f", "/dev/null", "-S", str(socket)], boundary,
                                    services_socket=str(socket), env=(("SHELL", "/bin/sh"),)).command
    with log.open("wb") as output:
        # In a session of its own, so a signal to the runner's process group misses it.
        server = subprocess.Popen(command, start_new_session=True, env=environment,
                                  stdin=subprocess.DEVNULL, stdout=output, stderr=output)
    # Not waited for yet, so its pid is still its own even if it has already exited.
    descriptor = os.pidfd_open(server.pid)
    try:
        first = _identify(server.pid)
        kernel_mod.atomic_jdump(_record(directory), first.model_dump())
        deadline = time.monotonic() + _START_SECONDS
        while not socket.exists():
            if server.poll() is not None or time.monotonic() >= deadline:
                raise _refused(log)
            time.sleep(0.05)
    except BaseException:
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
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

    The launcher is asked rather than killed: it then waits for its namespace, so its exit is the end of them all,
    and it kills what does not leave by itself. The record stays, so the answer is the same whenever it is asked again.
    """
    with _held(Path(services_dir) / run_id) as (current, descriptor):
        if current is ServicesState.RUNNING:
            with contextlib.suppress(ProcessLookupError):
                signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            if not _exited(descriptor, _END_SECONDS):
                return ServicesState.RUNNING
            current = ServicesState.ENDED
        # Owed however the server went: one that died by itself, or never started, leaves its directory too.
        if sockets := _socket_directory(run_id):
            shutil.rmtree(sockets, ignore_errors=True)
        return current
