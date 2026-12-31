"""The process and filesystem boundary of a job's session: what it may read, where it may write, what ends with it.

One builder for every confined session, so the boundary a run gets is the scenario's declaration rather than
whichever call site launched it. A session that cannot be confined does not launch: a boundary that silently
degrades to none is worse than a refused job, which is visible.

`firejail` draws it. It is started by the ordinary account and makes no user namespace, so the host's files keep
their owners inside and a scanner keeps the raw-socket capabilities its file carries.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from dastlib import layout

#: Directories under the operator's home that a late-artifact repair never needs and whose leak would outlive
#: the run. Hidden only behind a read-only root: an ordinary check job legitimately reaches a cloud account —
#: correlating Security Hub and Inspector signals is declared work — and hiding these from it would turn a
#: missing credential into a silently skipped cross-check rather than a refusal.
_PRIVATE_HOME_DIRS = (".aws", ".ssh", ".config", ".docker", ".kube", ".gnupg")

#: What every session is started with. Its processes end when its command does, however they detached themselves
#: (`--deterministic-shutdown`), the capabilities kept are the ones scanners carry on their files, and what the
#: launcher would otherwise change about /var and other accounts' homes stays as the host has it.
_CONFINEMENT = (
    "--quiet", "--noprofile", "--ignore=nonewprivs", "--caps.keep=net_raw,net_admin,net_bind_service",
    "--ipc-namespace", "--private-tmp", "--deterministic-exit-code", "--deterministic-shutdown",
    "--writable-var", "--writable-var-log", "--allusers",
    # Host services that would run a command for this account outside its session: cron and at, and the account's
    # own service manager.
    "--blacklist=/var/spool/cron", "--dbus-user=none",
)

#: What a session keeps of its caller's environment although the launch would change it: the launcher sets SHELL to
#: the account's, and the C library removes the others from a setuid program. The rest of what it removes,
#: `LD_PRELOAD` among them, stays removed.
_KEPT_VARIABLES = (
    "SHELL", "TZDIR", "LD_LIBRARY_PATH", "LOCPATH", "NLSPATH", "HOSTALIASES", "LOCALDOMAIN", "RES_OPTIONS",
    "RESOLV_HOST_CONF",
)

#: Where a program looks for its scratch directory. The C library removes the first from a setuid program.
_SCRATCH_VARIABLES = ("TMPDIR", "TMP", "TEMP")

#: Replaced by empty directories of the session's own, so nothing a session needs may lie there.
_PRIVATE_TEMPORARY = ("/tmp", "/var/tmp")  # noqa: S108 — named to refuse them, not to write there

#: Mounts the kernel, the session or the launcher itself provides; a read-only root covers the rest of the host's.
_SYSTEM_MOUNTS = ("/dev", "/proc", "/sys", "/run/firejail", *_PRIVATE_TEMPORARY)

_PROBE_SECONDS = 30

#: The longest command a session is given: the launcher's fixed 128 KiB for all of it, quoted and joined, less a
#: reserve for what `build` puts before the command.
_COMMAND_BYTES = (128 - 8) * 1024

#: Tells a job where its run's services are asked for.
SERVICES_SOCKET_ENV = "DAST_SERVICES_SOCKET"


class SandboxUnavailable(RuntimeError):
    """The host cannot provide the mandatory boundary of a session."""


@dataclass(frozen=True)
class SessionBoundary:
    """What a session may not read: one value for every process that must share it."""

    project_root: str
    masked_paths: tuple[str, ...] = ()

    @classmethod
    def of(cls, project, scenario_masks=()) -> SessionBoundary:
        """The boundary of a session of this project layout: what its scenario hides, and always the host's own
        preparation state, which holds staged secrets."""
        return cls(project.project_root, (*scenario_masks, project.preparation_dir))

    def __post_init__(self):
        relative = tuple(path for path in self.masked_paths if not os.path.isabs(path))
        if relative:
            # This process and the confined one have different working directories.
            raise ValueError("a session read boundary is not absolute: " + ", ".join(relative))


@dataclass(frozen=True)
class ReadOnlyRoot:
    """A session that sees the host's file systems read-only but for these paths, and none of `_PRIVATE_HOME_DIRS`."""

    writable_paths: tuple[str, ...]


@dataclass(frozen=True)
class SessionSandbox:
    command: tuple[str, ...]
    masked_paths: tuple[str, ...] = ()


def boundary_of_run(layout, run_id) -> SessionBoundary:
    """What this run's scenario hides from a process of its own, resolved from the run's own spec.

    The same owner the session launcher reads, rather than the job's input packet: the packet sits in
    a tree the session can write, and a boundary a process could widen for itself is not one. A
    boundary that cannot be resolved raises, so the process does not run wide open.
    """
    from dastlib.registry import targets
    from dastlib.scenarios import registry

    scenario = registry.scenario_for(targets.launch_spec(layout.runs_dir, run_id))
    return SessionBoundary.of(layout, scenario.read_boundary(layout))


def name_argument(session_id: str) -> str:
    """The launcher's own argument naming a session, by which a process found later is proven to be its."""
    return f"--name=dast-{session_id}"


def _launcher() -> str:
    """The launcher, proven to confine here: inside a container it runs its command without a boundary and says
    nothing, so its presence alone proves nothing."""
    launcher = shutil.which("firejail")
    if not launcher:
        raise SandboxUnavailable("firejail is not installed")
    namespace = "/proc/self/ns/pid"
    try:
        probe = subprocess.run([launcher, *_CONFINEMENT, *_directly(["readlink", namespace])], capture_output=True,
                               text=True, timeout=_PROBE_SECONDS, check=False, stdin=subprocess.DEVNULL)
        ours = os.readlink(namespace)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SandboxUnavailable(f"firejail could not be tried: {error}") from error
    if probe.returncode or not probe.stdout.strip():
        raise SandboxUnavailable(f"firejail does not start here: {probe.stderr.strip()[-400:]}")
    if probe.stdout.strip() == ours:
        raise SandboxUnavailable("firejail runs commands without confining them here, as it does inside a container")
    return launcher


def _directly(command, *, chdir="", env=()) -> list[str]:
    """The command as the launcher starts it itself. After a `--` it would hand the line to the account's login
    shell, which reads its startup files first and may be none at all."""
    return ["/usr/bin/env", *([f"--chdir={chdir}"] if chdir else []), *(f"{name}={value}" for name, value in env),
            *map(str, command)]


def refuse_unlaunchable(command) -> None:
    """Raise when this command is longer than a session is given."""
    # As the launcher quotes them: a space and two quotes around each, and four more for a quote inside.
    size = sum(len(os.fsencode(value)) + 3 + 4 * value.count("'") for value in map(str, command))
    if size >= _COMMAND_BYTES:
        raise SandboxUnavailable(f"the command is {size} bytes long and a session takes less than {_COMMAND_BYTES}; "
                                 "long content belongs in a file the command names")


def _kept_environment(read_only_root) -> dict[str, str]:
    kept = {name: os.environ[name] for name in _KEPT_VARIABLES if name in os.environ}
    for name in _SCRATCH_VARIABLES:
        if directory := os.environ.get(name):
            # A session cannot use the host's behind a read-only root, nor one below the /tmp its own replaces.
            reachable = not read_only_root and not _below(os.path.realpath(directory), _PRIVATE_TEMPORARY)
            kept[name] = directory if reachable else "/tmp"  # noqa: S108 — the session's own
    return kept


def _below(path: str, roots) -> bool:
    return any(Path(path).is_relative_to(root) for root in roots)


def _host_mounts() -> tuple[str, ...]:
    """The host's own mounts below its root, which a read-only root does not reach."""
    try:
        listed = subprocess.run(["findmnt", "--json", "--list", "--output", "TARGET"], capture_output=True, text=True,
                                timeout=_PROBE_SECONDS, check=True, stdin=subprocess.DEVNULL).stdout
        points = [row["target"] for row in json.loads(listed)["filesystems"]]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        raise SandboxUnavailable(f"the host's mounts could not be listed: {error}") from error
    # The launcher keeps its state in /run itself; what is mounted below it is covered.
    return tuple(dict.fromkeys(
        point for point in points if point not in ("/", "/run") and not _below(point, _SYSTEM_MOUNTS)))


def _hidden_sockets(services_socket: str) -> tuple[str, ...]:
    """Every run's sockets, or all but the directory of the one this session is given."""
    sockets = layout.services_sockets_dir()
    if not sockets:
        return ()
    # Made before it is hidden: a session may start before the first run that keeps services.
    os.makedirs(sockets, mode=0o700, exist_ok=True)
    if not services_socket:
        return (sockets,)
    return tuple(entry.path for entry in os.scandir(sockets) if entry.path != os.path.dirname(services_socket))


def _read_only(root: ReadOnlyRoot, project: str):
    home = os.path.expanduser("~")
    # The launcher keeps the account's home writable under a read-only root unless it is named.
    yield from (f"--read-only={path}" for path in dict.fromkeys(("/", home, *_host_mounts(), project)))
    yield from (f"--read-write={path}" for path in root.writable_paths)
    private = (*(os.path.join(home, name) for name in _PRIVATE_HOME_DIRS), "/run/secrets")
    yield from (f"--blacklist={path}" for path in private if os.path.isdir(path))


def build(
    command,
    boundary: SessionBoundary,
    *,
    session_id: str = "",
    read_only_root: ReadOnlyRoot | None = None,
    used_paths=(),
    services_socket: str = "",
    env=(),
) -> SessionSandbox:
    """Wrap argv in the session's boundary, or fail closed when it cannot be drawn.

    The session keeps the caller's network; execution profiles own network isolation. It outlives a supervisor that
    died, and `session_id` names it on the launcher's command line for a command that carries no identity of its
    own. `used_paths` are what the command works in besides the project. Every run's services sockets are hidden from
    it; a session given its run's own as `services_socket` keeps that one, and sees those of runs that begin
    preparing after it. A mask the host has not populated yet is created first, so that a declared boundary is never
    reduced to nothing.
    """
    refuse_unlaunchable(command)
    project = os.path.abspath(boundary.project_root)
    for path in (project, *map(str, used_paths), *(read_only_root.writable_paths if read_only_root else ())):
        if _below(os.path.realpath(path), _PRIVATE_TEMPORARY):
            raise SandboxUnavailable(f"a session has a temporary directory of its own and cannot reach {path}")
    given = {SERVICES_SOCKET_ENV: services_socket} if services_socket else {}
    environment = {**_kept_environment(read_only_root), **dict(env), **given}
    started = _directly(command, chdir=project, env=environment.items())
    argv = [_launcher(), *_CONFINEMENT]
    if session_id:
        argv.append(name_argument(session_id))
    if read_only_root:
        argv.extend(_read_only(read_only_root, project))
    masks = tuple(map(str, boundary.masked_paths))
    for path in masks:
        os.makedirs(path, exist_ok=True)
    argv.extend(f"--blacklist={path}" for path in (*_hidden_sockets(services_socket), *masks))
    return SessionSandbox((*argv, *started), masks)
