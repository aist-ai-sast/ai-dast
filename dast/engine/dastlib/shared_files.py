"""Filesystem permissions for runtime data shared by the gateway and host worker group."""

import os
import stat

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
