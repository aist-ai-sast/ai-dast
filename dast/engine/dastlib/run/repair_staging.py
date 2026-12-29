"""Where a late-phase repair session works: its staging directory and the boundary around it.

A repair may inspect the project and the authoritative run facts, but it authors candidate artifacts only in its
staging directory. Publishing them belongs to `repair`.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models
from dastlib.run import session_sandbox


@dataclass(frozen=True)
class RepairSandbox:
    staging_dir: str
    command: tuple[str, ...]


def staging_dir(runs_dir: str, run_id: str, job_id: str, session_attempt: int) -> str:
    """One contained staging directory per repair session, so a continued one finds what it already wrote.

    `session_attempt` is the attempt that opened the session; identifiers never become traversal components.
    """
    if not run_id or not workflow_models.is_safe_job_id(job_id) or int(session_attempt) < 1:
        raise ValueError("repair staging requires a safe job id and positive attempt")
    run_directory = os.path.abspath(run_folder.run_dir(runs_dir, run_id))
    root = os.path.abspath(os.path.join(run_directory, "work", "repair-staging"))
    candidate = os.path.abspath(os.path.join(root, f"{job_id}-{int(session_attempt)}"))
    if os.path.commonpath((root, candidate)) != root or candidate == root:
        raise ValueError("repair staging escaped its owning run")
    return candidate


def secure_staging_dir(runs_dir: str, run_id: str, job_id: str, session_attempt: int, *, create: bool) -> str:
    """The staging path, created on request, once every component is proven a private directory of the runner's own."""
    stage = staging_dir(runs_dir, run_id, job_id, session_attempt)
    root = os.path.dirname(stage)
    run_work = os.path.dirname(root)
    if not os.path.isdir(run_work):
        raise session_sandbox.SandboxUnavailable("repair run work directory does not exist")
    for path in (root, stage):
        if create:
            try:
                os.mkdir(path, 0o700)
            except FileExistsError:
                pass
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError as error:
            raise session_sandbox.SandboxUnavailable(
                f"repair staging component is not a safe directory: {path}: {error}"
            ) from error
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != os.geteuid()
                # A set-group-ID bit inherited from a shared run directory grants nobody access.
                or metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
            ):
                raise session_sandbox.SandboxUnavailable(
                    "repair staging directories must be runner-owned and closed to every other account")
        finally:
            os.close(descriptor)
        real = os.path.realpath(path)
        if real != os.path.abspath(path) or os.path.commonpath((run_work, real)) != run_work:
            raise session_sandbox.SandboxUnavailable("repair staging path contains a symlink or escapes run work")
    return stage


def _place(stage: str, name: str, payload: Mapping) -> None:
    """Write one report for the session to edit, unless a session this one continues already has it."""
    path = os.path.join(stage, os.path.basename(name))
    if not os.path.lexists(path):
        # Whole or absent: a continued session would keep a report cut short by a stopped runner.
        kernel_mod.atomic_jdump(path, payload, ensure_ascii=False, mode=0o600)


def submission_paths(runs_dir: str, run_id: str, job_id: str, session_attempt: int) -> tuple[str, str]:
    """The two mutually exclusive structured outcomes a confined repair session may author."""
    stage = secure_staging_dir(runs_dir, run_id, job_id, session_attempt, create=False)
    return os.path.join(stage, "result.json"), os.path.join(stage, "error.json")


def prepare(
    command,
    boundary: session_sandbox.SessionBoundary,
    *,
    runs_dir: str,
    run_id: str,
    job_id: str,
    session_attempt: int,
    writable_paths=(),
    reports: Mapping[str, Mapping] = MappingProxyType({}),
) -> RepairSandbox:
    """Confine a repair session: a read-only root plus its own staging directory to author in.

    `reports` are the finding reports to correct, by file name. Each is placed in the staging directory, so the
    session edits the one field at fault instead of writing the whole report out again.

    The boundary itself is `session_sandbox`'s; what repair adds is the staging directory and the checks that
    it is the runner's own.
    """
    run_directory = os.path.abspath(run_folder.run_dir(runs_dir, run_id))
    stage = secure_staging_dir(runs_dir, run_id, job_id, session_attempt, create=True)
    if not os.path.isdir(run_directory):
        raise session_sandbox.SandboxUnavailable("repair run directory does not exist")
    for name, payload in reports.items():
        _place(stage, name, payload)
    sandbox = session_sandbox.build(
        command,
        boundary,
        read_only_root=session_sandbox.ReadOnlyRoot((stage, *map(str, writable_paths))),
        env=(("DAST_REPAIR_STAGING", stage), ("DAST_REPAIR_SCOPE", workflow_models.REPAIR_SCOPE)),
    )
    return RepairSandbox(stage, sandbox.command)
