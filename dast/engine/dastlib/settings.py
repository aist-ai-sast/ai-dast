"""Resolve immutable engine settings at the composition root."""

from __future__ import annotations

import os
from dataclasses import dataclass

from dastlib import layout as layout_mod, org_config as org_config_mod


@dataclass(frozen=True)
class EngineSettings:
    """The resolved answer to "where does this engine read and write, and whose organisation is it".

    A value the caller holds rather than a set of module constants, and the reason is a constraint rather
    than a preference: the engine is loaded repeatedly under a different `DAST_*` environment each time —
    `tests/conftest.py` does it per test, and the containers do it per process. A module constant here would
    be computed at first import and then served to every later load, so a caller would silently get the paths
    of whoever imported first: one run's evidence, database and reports written into another run's tree.

    Locations live on `layout`, which is their one holder; this adds only what a location is not.
    """

    layout: layout_mod.ProjectLayout
    org: dict
    repos: dict
    schema_urls: dict
    backup: dict
    backup_repo: str
    backup_password_file: str
    backup_transport_args: str
    backup_transport_timeout: str
    backup_exclude_file: str
    report_engagement: str = ""


def resolve_settings(env=None):
    """Resolve every location and organisation fact from `env`, defaulting to the live environment.

    `env` governs the whole resolution — the locations via `layout` and the organisation file via
    `org_config`'s `DAST_ORG_CONFIG` — so a caller that supplies one gets no fact from the ambient process.
    """
    effective_env = os.environ if env is None else env
    layout = layout_mod.resolve_project_layout(effective_env)
    project_root = layout.project_root
    # A missing file -> empty defaults, so a fresh organisation supplies its own.
    org = org_config_mod.load_org_config(project_root, effective_env)
    # Durable backup: the restic repository the runtime tree is snapshotted into, its password file, and the
    # transport arguments restic passes to its backend. All three are org facts, so they live in
    # `dast/config/org.yaml` under `backup:` with a per-run env override each. The password itself is NEVER
    # here or in the config — only the path to the file holding it.
    backup = dict(org.get("backup") or {})
    return EngineSettings(
        layout=layout,
        org=org,
        # Logical repo name -> its directory name under the sources root; `layout.target_repo_dir` is the one
        # place that prefixes the root. Per-target `repos:` maps in target.yaml are
        # authoritative and merged in at spec-load time; a repo whose directory name equals its logical name
        # also resolves via the `.get(name, name)` fallback.
        repos=dict(org.get("repos") or {}),
        # Default schema endpoints to snapshot (OpenAPI). A target's own `schema_urls:` (even `{}`) overrides
        # this. Only fetch in-scope hosts at run time.
        schema_urls=dict(org.get("schema_urls") or {}),
        backup=backup,
        backup_repo=effective_env.get("DAST_BACKUP_REPO") or (backup.get("repo") or ""),
        backup_password_file=(effective_env.get("DAST_BACKUP_PASSWORD_FILE") or (backup.get("password_file") or "")),
        # e.g. "serve restic --stdio --tpslimit 10 --drive-pacer-min-sleep 100ms" — pacing a shared Drive
        # OAuth client needs, kept out of the engine so another org's transport is a config change.
        backup_transport_args=(effective_env.get("DAST_BACKUP_TRANSPORT_ARGS") or (backup.get("transport_args") or "")),
        # Above restic's 1-minute default, so a latency spike on a consumer cloud backend produces a slow
        # sync instead of an unpersisted run.
        backup_transport_timeout=(
            effective_env.get("DAST_BACKUP_TRANSPORT_TIMEOUT") or (backup.get("transport_timeout") or "")
        ),
        # What never enters the backup (live WAL database, local recovery copies, secrets, the autonomous
        # session's raw stream, derived artifacts). One list with one consumer — the sync, which passes it on
        # every push and refuses the push if it is missing. It carries no env override of its own, so it
        # cannot be pointed at an empty file by a name of its own. The `dast_backup` ansible role does NOT
        # read it: it renders an environment for running restic by hand, and that path applies no exclusions
        # at all, which is why the rendered file warns against a bare `restic backup`.
        backup_exclude_file=os.path.join(project_root, "dast", "config", "backup-excludes.txt"),
        report_engagement=str((org.get("reporting") or {}).get("engagement") or ""),
    )
