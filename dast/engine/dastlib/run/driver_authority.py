"""The one kernel-backed authority for advancing or terminally settling a workflow run."""

from __future__ import annotations

import errno
import fcntl
import hashlib
import os
import socket
import sys

from dastlib.run import snapshot_runtime as snapshot_runtime_mod


class DriverAuthorityInvalid(ValueError):
    """A caller did not inherit the descriptor held by the run's driver."""


def _identity(run_id: str) -> str:
    canonical = snapshot_runtime_mod.validate_run_id(run_id)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _file_path(project_root: str, run_id: str) -> str:
    directory = os.path.join(os.path.abspath(project_root), "dast", "runtime", ".runner-state")
    os.makedirs(directory, mode=0o700, exist_ok=True)
    os.chmod(directory, 0o700)
    return os.path.join(directory, _identity(run_id) + ".lease")


def acquire(project_root: str, run_id: str):
    """Acquire this run's sole live driver descriptor, or return ``None`` when one exists."""
    identity = _identity(run_id)
    if sys.platform.startswith("linux"):
        lease = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            lease.bind("\0dast-driver-" + identity)
        except OSError as error:
            lease.close()
            if error.errno == errno.EADDRINUSE:
                return None
            raise
        return lease
    descriptor = os.open(
        _file_path(project_root, run_id),
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    lease = os.fdopen(descriptor, "r+")
    try:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lease.close()
        return None
    return lease


def require_inherited(descriptor: int, project_root: str, run_id: str) -> None:
    """Prove ``descriptor`` is the live lease inherited from the canonical host driver."""
    if not isinstance(descriptor, int) or descriptor < 0:
        raise DriverAuthorityInvalid("runner authority descriptor is required")
    identity = _identity(run_id)
    if sys.platform.startswith("linux"):
        try:
            duplicate = socket.fromfd(descriptor, socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                address = duplicate.getsockname()
            finally:
                duplicate.close()
        except OSError as error:
            raise DriverAuthorityInvalid("runner authority descriptor is not a live socket") from error
        if address != b"\0dast-driver-" + identity.encode("ascii"):
            raise DriverAuthorityInvalid("runner authority descriptor belongs to another run")
        return
    path = _file_path(project_root, run_id)
    try:
        held = os.fstat(descriptor)
        named = os.stat(path, follow_symlinks=False)
    except OSError as error:
        raise DriverAuthorityInvalid("runner authority descriptor is not the canonical lease") from error
    if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
        raise DriverAuthorityInvalid("runner authority lease pathname was replaced")
    probe = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    try:
        try:
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        raise DriverAuthorityInvalid("runner authority descriptor does not hold the lease")
    finally:
        os.close(probe)
