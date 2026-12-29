"""The source checkouts a target declares, as directories under the instance root."""

from __future__ import annotations

from pathlib import Path

from dastlib import layout as layout_mod
from dastlib.stand_selection import LocalGitHistory


def _resolved_mirrors(runtime, spec):
    """This spec's repository keys mapped to the mirror directories they resolve to, under the root."""
    root = Path(runtime.layout.instance_root).resolve()
    repositories = {}
    for key, relative in (spec.repos or {}).items():
        try:
            candidate = Path(layout_mod.target_repo_dir(str(root), {str(key): str(relative)}, str(key))).resolve()
        except layout_mod.SourceLocationRefused:
            # Out-of-root locations cannot participate in stand ranking.
            continue
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        repositories[str(key)] = candidate
    return repositories


def source_mirrors_for_spec(runtime, spec):
    """Return distinct mirror directories claimed by a run of this spec."""
    return frozenset(str(path) for path in _resolved_mirrors(runtime, spec).values())


def history_for_spec(runtime, spec):
    return LocalGitHistory(_resolved_mirrors(runtime, spec))
