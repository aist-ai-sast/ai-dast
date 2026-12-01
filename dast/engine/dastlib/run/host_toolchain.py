"""Preparation of the scanning host's own toolchain: the one privileged install a run may cause.

A job's session is confined (`run.session_sandbox`), and a confined session cannot acquire privilege — so the
install a job needs is performed for it, between attempts, by the process that launches the session. This module
owns the argv and what a valid request is; who runs it and when is the runner's.
"""

from __future__ import annotations

import os
from collections.abc import Iterable

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - deployment installs PyYAML; callers still fail closed.
    yaml = None

from dastlib.domain.agent_execution_models import AgentToolGrowthArtifact, ToolOutcome, is_package_name
from dastlib.domain.workflow_models import EstateDisposition, ToolEstateAssessment

#: Above the handful a real tool gap needs, so a malformed request refuses instead of installing a list.
MAX_PACKAGES = 8


def _validated_names(packages) -> tuple[str, ...]:
    """The requested package names, or `ValueError` naming what is wrong with the request."""
    if isinstance(packages, (str, bytes)) or not isinstance(packages, (list, tuple)):
        raise ValueError("host package request must be a list of package names")
    names = tuple(str(value) for value in packages)
    if not names or len(names) > MAX_PACKAGES:
        raise ValueError(f"host package request must name 1..{MAX_PACKAGES} packages")
    if any(not is_package_name(value) for value in names):
        raise ValueError("package names must use Debian package-name syntax")
    return names


def normalized_apt_command(packages) -> tuple[str, ...]:
    """Build the sole privileged package-install argv accepted by deployment sudoers.

    Spawned through `systemd-run` because the runner unit sets `ProtectSystem=full`, which keeps `/usr`
    read-only for every process in the unit including root; a transient unit is started by PID 1 and does not
    inherit that namespace. `-o DPkg::Lock::Timeout=-1` waits for the package-manager lock instead of failing
    a job over a concurrent install.
    """
    return ("sudo", "/usr/bin/systemd-run", "--pipe", "--wait", "--collect", "--quiet",
            "/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=-1", "install", "-y", "--",
            *_validated_names(packages))


def requested_packages(result) -> tuple[str, ...]:
    """The packages a failed job's result asks for, or `()` when it asks for none."""
    requested = result.get("host_packages") if isinstance(result, dict) else None
    return () if requested is None else _validated_names(requested)


def _security_tool_pins(project_root: str) -> dict[str, str]:
    path = os.path.join(project_root, "deployment", "roles", "apt_tools", "vars", "main.yml")
    if yaml is None:
        raise ValueError("PyYAML is unavailable for tool-estate assessment")
    try:
        with open(path, encoding="utf-8") as handle:
            payload = yaml.safe_load(handle)
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read apt security-tool estate: {error}") from error
    rows = payload.get("apt_tools_apt_security_tools") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ValueError("apt security-tool estate is not a list")
    pins = {}
    for value in rows:
        pin = str(value or "").strip()
        package = pin.split("=", 1)[0]
        if not is_package_name(package) or package in pins:
            raise ValueError("apt security-tool estate contains an invalid or duplicate package")
        pins[package] = pin
    return pins


def assess_tool_growth(
    project_root: str, artifacts: Iterable[AgentToolGrowthArtifact]
) -> tuple[ToolEstateAssessment, ...]:
    """Turn per-job observations into deterministic operator-facing estate proposals."""
    pins = _security_tool_pins(project_root)
    assessments = []
    for artifact in artifacts:
        job_id = artifact.job_id
        for row in artifact.tools:
            binary, package, needed_for = row.binary, row.package, row.needed_for
            version, outcome = row.package_version, row.outcome
            current = pins.get(package, "")
            if not binary or not needed_for or not is_package_name(package):
                disposition, proposal = EstateDisposition.DROPPED, ""
                reason = "tool row lacks an apt package, binary, or purpose"
            elif current:
                disposition, proposal = EstateDisposition.ALREADY_PINNED, current
                reason = (
                    "estate already carries the measured version"
                    if version and current == f"{package}={version}"
                    else f"estate carries {current}; observed version is {version or 'unmeasured'}"
                )
            elif outcome == ToolOutcome.INSTALLED and version:
                disposition, proposal = EstateDisposition.PROPOSE, f"{package}={version}"
                reason = "installed during the run and absent from the declared estate"
            elif outcome in {ToolOutcome.NAMED_NOT_SUPPLIED, ToolOutcome.NOT_ATTEMPTED_ON_TIER} and not version:
                disposition, proposal = EstateDisposition.PROPOSE, package
                reason = (
                    "host did not supply the named package"
                    if outcome == ToolOutcome.NAMED_NOT_SUPPLIED
                    else "the run tier or assignment authority barred installation"
                )
            else:
                disposition, proposal = EstateDisposition.DROPPED, ""
                reason = "tool row has no supported estate state or measured installed version"
            assessments.append(ToolEstateAssessment(
                job_id=job_id,
                binary=binary,
                package=package,
                needed_for=needed_for,
                proposal=proposal,
                disposition=disposition,
                reason=reason,
            ))
    return tuple(assessments)
