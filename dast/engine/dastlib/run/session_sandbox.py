"""Filesystem boundary for a job's session: what it may read, and where it may write.

One builder for every confined session, so the boundary a run gets is the scenario's declaration rather than
whichever call site launched it. A session that cannot be confined does not launch: a boundary that silently
degrades to none is worse than a refused job, which is visible.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass

#: Filename of the note left in place of hidden content, so a session reads why rather than concluding the
#: directory is empty and setting out to populate it.
BOUNDARY_NOTE = "READ-BOUNDARY.txt"

_NOTE_TEXT = (
    "This run's scenario does not read what was here.\n"
    "The directory is hidden for the life of this session; its content is unchanged on the host.\n"
    "What this run may read, and what its evidence rests on, is stated in its scenario contract.\n"
)

#: Directories under the operator's home that a late-artifact repair never needs and whose leak would outlive
#: the run. Hidden only where the caller asks: an ordinary check job legitimately reaches a cloud account —
#: correlating Security Hub and Inspector signals is declared work — and hiding these from it would turn a
#: missing credential into a silently skipped cross-check rather than a refusal.
_PRIVATE_HOME_DIRS = (".aws", ".ssh", ".config", ".docker", ".kube", ".gnupg")


class SandboxUnavailable(RuntimeError):
    """The host cannot provide the mandatory boundary of a session."""


@dataclass(frozen=True)
class SessionBoundary:
    """What a session may not read, and where the note saying so is kept: one value for all that must share it."""

    project_root: str
    note_dir: str
    masked_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class SessionSandbox:
    command: tuple[str, ...]
    masked_paths: tuple[str, ...] = ()
    staging_dir: str = ""


def _executable(bwrap: str = "") -> str:
    candidate = bwrap or shutil.which("bwrap") or ""
    if not candidate or not os.path.isfile(candidate) or not os.access(candidate, os.X_OK):
        raise SandboxUnavailable("bubblewrap is not installed or executable")
    return candidate


def _note_file(note_dir: str) -> str:
    """The boundary note, written once per directory rather than once per session.

    Several sessions of one run are confined at the same time and every one of them binds this file read-only;
    rewritten per session, a reader could see it truncated. Its content does not vary, so the first writer is
    the only one that needs to write.
    """
    path = os.path.join(note_dir, BOUNDARY_NOTE)
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(_NOTE_TEXT)
    return path


def _masks(masked_paths, note_path):
    """A `--tmpfs` over each declared path, plus the note in place of its content.

    The mount point is created when absent, so a declared boundary is never quietly reduced to nothing by a
    directory the host has not populated yet — the failure that leaves a session reading what it may not.

    Each path must be absolute, and this function does not check it. This process and the confined one
    have different working directories, so a relative mask names one directory here and another there —
    and a caller that supplies one gets a stray directory created and a tmpfs mounted somewhere else.
    `resolve_project_layout` guarantees absoluteness for every address the engine composes, which is
    where every caller's masks come from today. A caller that composes a mask any other way, or receives
    one from another process, refuses a relative path itself, at the point where it can say whose fault
    it is; `dast_runner` does that for the boundary it receives over the wire.
    """
    argv = []
    for path in masked_paths:
        os.makedirs(path, exist_ok=True)
        argv.extend(("--tmpfs", path))
        argv.extend(("--ro-bind", note_path, os.path.join(path, BOUNDARY_NOTE)))
    return argv


def build(
    command,
    boundary: SessionBoundary,
    *,
    read_only_root: bool = False,
    hide_private_home: bool = False,
    die_with_parent: bool = False,
    writable_paths=(),
    binds=(),
    report_fd: int | None = None,
    as_first_process: bool = False,
    env=(),
    bwrap: str = "",
) -> SessionSandbox:
    """Wrap argv in bubblewrap or fail closed when confinement is unavailable.

    The session keeps the host's mounts and the caller's network; execution profiles own network isolation.
    `binds` are `(host path, path in the session)` pairs, writable, for what the session finds at another address.
    `report_fd` receives bubblewrap's own account of the namespace's first process. That is bubblewrap's init unless
    the command itself runs `as_first_process`: then everything in the namespace ends when the command does.
    """
    executable = _executable(bwrap)
    project = os.path.abspath(boundary.project_root)
    if not os.path.isdir(boundary.note_dir):
        raise SandboxUnavailable(f"session boundary note directory does not exist: {boundary.note_dir}")
    root_flag = "--ro-bind" if read_only_root else "--bind"
    argv = [
        executable,
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--share-net",
        root_flag, "/", "/",
        "--dev-bind", "/dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
    ]
    if die_with_parent:
        # A child that must die with its supervisor can safely leave the stop-signalled process group.
        argv[1:1] = ["--die-with-parent", "--new-session"]
    if hide_private_home:
        home = os.path.expanduser("~")
        for relative in _PRIVATE_HOME_DIRS:
            private_path = os.path.join(home, relative)
            if os.path.isdir(private_path):
                argv.extend(("--tmpfs", private_path))
        if os.path.isdir("/run/secrets"):
            argv.extend(("--tmpfs", "/run/secrets"))
    if read_only_root:
        argv.extend(("--ro-bind", project, project))
    for source, destination in (*((path, path) for path in writable_paths), *binds):
        argv.extend(("--bind", source, destination))
    if as_first_process:
        argv.append("--as-pid-1")
    if report_fd is not None:
        argv.extend(("--info-fd", str(report_fd)))
    # After every bind, so a mask is never re-exposed by a wider bind applied later.
    resolved_masks = tuple(str(path) for path in boundary.masked_paths if str(path).strip())
    if resolved_masks:
        argv.extend(_masks(resolved_masks, _note_file(boundary.note_dir)))
    for name, value in env:
        argv.extend(("--setenv", name, value))
    argv.extend(("--chdir", project, "--", *[str(value) for value in command]))
    return SessionSandbox(tuple(argv), resolved_masks)
