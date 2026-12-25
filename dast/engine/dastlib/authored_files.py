"""Files a session leaves in a directory the engine gave it, admitted before the engine reads them."""

from __future__ import annotations

import os


def regular_file_inside(root: str, candidate: str) -> str:
    """`candidate`, once it is an existing regular file inside `root` and not itself a symlink; else ValueError."""
    real_root = os.path.realpath(root)
    real_candidate = os.path.realpath(candidate)
    try:
        inside = os.path.commonpath((real_root, real_candidate)) == real_root
    except ValueError:
        inside = False
    if not inside or real_candidate == real_root or os.path.islink(candidate):
        raise ValueError(f"{candidate!r} escapes its directory through a path or symlink")
    if not os.path.isfile(candidate):
        raise ValueError(f"{candidate!r} is not an existing regular file")
    return candidate
