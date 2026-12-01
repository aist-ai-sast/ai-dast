"""Relay-side shared-file ownership using hard links; invoked over the staging SSH transport."""

import fcntl
import hashlib
import os
import sys
from enum import Enum
from pathlib import Path


class SharedAction(str, Enum):  # noqa: UP042 - runs on the relay's own python3, which may predate StrEnum
    """What a staging owner asks of one shared file."""

    STAGE = "stage"
    RELEASE = "release"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def shared_file(action, root, owner, public, upload=""):
    """Publish or release one owner's link while serializing changes to the served root."""
    root, owner, public = Path(root), Path(owner), Path(public)
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        if owner.is_symlink() or public.is_symlink():
            raise ValueError("shared staging paths must not be symlinks")
        if action == SharedAction.STAGE:
            upload = Path(upload)
            public.parent.mkdir(parents=True, exist_ok=True)
            if public.exists() and digest(public) == digest(upload):
                upload.unlink()
                if not owner.exists() or not os.path.samefile(owner, public):
                    os.link(public, upload)
                    os.replace(upload, owner)
                os.utime(public, None)
            else:
                os.replace(upload, owner)
                os.link(owner, upload)
                os.replace(upload, public)
            return ""
        if action != SharedAction.RELEASE:
            raise ValueError("unknown shared staging action")
        if not owner.exists():
            return ""
        remaining = ""
        if public.exists() and os.path.samefile(owner, public):
            if public.stat().st_nlink == 2:
                public.unlink()
            else:
                remaining = str(public) + ": retained for other staging owners"
        owner.unlink()
        return remaining
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    result = shared_file(*sys.argv[1:])
    if result:
        print(result)
