"""One run-owned selected surface shared by planning and external-input collectors."""

from __future__ import annotations

import json
import os

from dastlib import kernel as kernel_mod, run_folder


class ScopedAssetsMismatch(ValueError):
    """The caller supplied a workspace selection different from the run snapshot."""


def _read_surface(path: str, *, label: str) -> list[str]:
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError) as error:
        raise ScopedAssetsMismatch(f"cannot read {label} assets file {path!r}: {error}") from error
    rows = payload.get("all") if isinstance(payload, dict) else None
    if not isinstance(rows, list) or not rows or any(
        not isinstance(row, str) or not row.strip() for row in rows
    ):
        raise ScopedAssetsMismatch(
            f"{label} assets file {path!r} must contain a non-empty 'all' list of non-blank strings"
        )
    return kernel_mod.dedup_keep_order(rows)


def freeze_or_validate(*, runs_dir: str, run_id: str, source_file: str = "") -> list[str]:
    """Return this run's selected assets, freezing the first supplied selection."""
    snapshot_path = run_folder.scoped_assets_file(runs_dir, run_id)
    supplied = _read_surface(source_file, label="supplied") if source_file else None

    if os.path.exists(snapshot_path):
        frozen = _read_surface(snapshot_path, label="frozen run")
        if supplied is not None and supplied != frozen:
            raise ScopedAssetsMismatch(
                "the supplied assets file differs from this run's frozen snapshot/assets-scoped surface"
            )
        return frozen

    if supplied is not None:
        os.makedirs(os.path.dirname(snapshot_path), exist_ok=True)
        kernel_mod.jdump(snapshot_path, {"version": 1, "all": supplied})
        return supplied
    return []
