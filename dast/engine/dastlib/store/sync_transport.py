"""Restic transport configuration and readiness checks."""

from __future__ import annotations

import os
import shutil
import subprocess
from enum import StrEnum


def backup_repository(settings):
    return (settings.backup_repo or "").strip()


def backup_password_file(settings):
    return os.path.expanduser((settings.backup_password_file or "").strip())


def backup_exclude_file(settings):
    return settings.backup_exclude_file or ""


def _transport_args(settings):
    """Translate optional backend pacing and timeout configuration to restic arguments."""
    options = []
    arguments = (settings.backup_transport_args or "").strip()
    if arguments:
        options += ["-o", "rclone.args=" + arguments]
    timeout = (settings.backup_transport_timeout or "").strip()
    if timeout:
        options += ["-o", "rclone.timeout=" + timeout]
    return options


def _restic_env(settings):
    env = dict(os.environ)
    env["RESTIC_REPOSITORY"] = backup_repository(settings)
    password_file = backup_password_file(settings)
    if password_file:
        env["RESTIC_PASSWORD_FILE"] = password_file
    return env


def _restic(settings, *arguments):
    command = ["restic", *arguments, *_transport_args(settings)]
    return subprocess.run(command, capture_output=True, text=True, env=_restic_env(settings))


def backup_ready(settings):
    """Check local backup prerequisites without probing repository reachability."""
    if not shutil.which("restic"):
        return False, (
            "durable backup: SKIPPED (restic not installed — install it from the host's signed APT "
            "repositories, or apply the `dast_backup` ansible role, which also initialises the repository)"
        )
    if not backup_repository(settings):
        return False, (
            "durable backup: SKIPPED (no backup repository configured — set `backup.repo` in "
            "dast/config/org.yaml or DAST_BACKUP_REPO)"
        )
    password_file = backup_password_file(settings)
    if not password_file or not os.path.isfile(password_file):
        return False, (
            f"durable backup: SKIPPED (repository password file missing: {password_file or '(unset)'} "
            "— set `backup.password_file` in dast/config/org.yaml or DAST_BACKUP_PASSWORD_FILE)"
        )
    return True, ""


def classify_repository_failure(settings, fallback):
    """Distinguish repository unavailability from an operation-specific failure."""
    probe = _restic(settings, "cat", "config")
    if probe.returncode == 0:
        return fallback
    detail = (probe.stderr or probe.stdout or "").strip().splitlines()
    return "repository unreachable: " + (detail[0] if detail else f"exit={probe.returncode}")


class ResticMessage(StrEnum):
    """The `message_type` of the one restic `--json` line this engine reads: the closing summary."""

    SUMMARY = "summary"


def restic_result_label(command_result, ok="ok"):
    if command_result.returncode == 0:
        return ok
    detail = (command_result.stderr or command_result.stdout or "").strip()[:200]
    return detail or f"exit={command_result.returncode}"


# ── durability gate ───────────────────────────────────────────────────────────────────────────


for _public in (
    backup_repository,
    backup_password_file,
    backup_exclude_file,
    backup_ready,
    classify_repository_failure,
    restic_result_label,
):
    _public.__module__ = "dastlib.store.sync_runtime"
