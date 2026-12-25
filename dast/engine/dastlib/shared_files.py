"""Permissions of runtime data the gateway and the host worker group share, and deleting trees builds wrote to."""

import contextlib
import os
import shutil
import stat
from pathlib import Path

DIRECTORY_MODE = 0o2770
FILE_MODE = 0o660
_SHARING_BITS = stat.S_ISGID | stat.S_IRWXG


class DirectoryUnshared(OSError):
    """The directory cannot provide the runtime group's required access."""


def share_file(path):
    """Let the runtime group use an owned file; another uid retains ownership of its mode."""
    if os.stat(path).st_uid == os.geteuid():
        os.chmod(path, FILE_MODE)


def create_directory(directory):
    """Create or repair a shared directory; retain another uid's existing ownership."""
    try:
        os.makedirs(directory)
    except FileExistsError:
        if not os.path.isdir(directory):
            raise DirectoryUnshared(f"{directory} exists and is not a directory") from None
        stated = os.stat(directory)
        if stat.S_IMODE(stated.st_mode) & _SHARING_BITS == _SHARING_BITS:
            return directory
        if stated.st_uid != os.geteuid():
            return directory
    os.chmod(directory, DIRECTORY_MODE)
    landed = stat.S_IMODE(os.stat(directory).st_mode)
    if landed & _SHARING_BITS != _SHARING_BITS:
        raise DirectoryUnshared(
            f"{directory} is {landed:#o} and lacks {_SHARING_BITS:#o} — this process is outside the "
            "group the runtime root is owned by, so the other uid cannot write this directory"
        )
    return directory


def remove_tree(root: Path) -> None:
    """Delete a tree a build wrote to: builds leave directories without write permission, as Go's cache does.

    A directory of another account, as Docker creates for a mount, keeps its mode; the deletion decides about it.
    """
    with contextlib.suppress(OSError):
        root.chmod(0o700)
    for parent, names, _files in os.walk(root):
        for name in names:
            if not (directory := Path(parent) / name).is_symlink():
                with contextlib.suppress(OSError):
                    directory.chmod(0o700)
    shutil.rmtree(root)
