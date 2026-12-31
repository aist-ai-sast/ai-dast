"""What a check is called and which file holds it: the one reading of the check namespace."""

from __future__ import annotations

import os
from pathlib import Path

#: Check-skill invocation namespace and repository root.
COMMAND_NAMESPACE = "checks"
COMMAND_ROOT = (".claude", "commands")


class UnsafeCheckName(ValueError):
    """A check was named by something that is not one path segment."""


def commands_dir(project_root: str) -> str:
    """Return the shared command root used by composition and packet building."""
    return os.path.join(project_root, *COMMAND_ROOT)


def checks_dir(project_root: str) -> str:
    """Return the directory backing the check invocation namespace."""
    return os.path.join(commands_dir(project_root), COMMAND_NAMESPACE)


#: The ceiling on the check names one response advertises, so an answer cannot grow with the skill
#: directory past the gateway's response-size limit.
MAX_ADVERTISED_CHECKS = 200


#: What a skill file is. Declared beside the namespace and the root it lives under, so the one
#: statement of "a check is a document in the check namespace" is here and nowhere else.
SKILL_SUFFIX = ".md"
REPOSITORY_DOCUMENTS = frozenset({"AGENTS.md", "CLAUDE.md", "README.md"})


def check_catalog(project_root: str) -> tuple[dict[str, str], ...]:
    """Every invocable check, as `{"name", "path"}` with the path relative to the project root.

    The single reading of the check namespace. Three questions are answered from it — which checks
    a packet may invoke, whether one name resolves, and which names an edit may offer — so they
    cannot come to disagree about what is invocable.
    """
    if not project_root:
        return ()
    directory = checks_dir(project_root)
    # A namespace that cannot be read raises, including when it is absent: this engine runs checks,
    # so "there are none" is never the honest answer to a tree it could not look in, and a caller
    # that can carry on without them says so by catching `OSError`.
    entries = sorted(os.listdir(directory))
    return tuple(
        {"name": skill_of_filename(entry),
         "path": os.path.relpath(os.path.join(directory, entry), project_root)}
        for entry in entries
        if skill_of_filename(entry) and os.path.isfile(os.path.join(directory, entry))
    )


def skill_filename(skill: str) -> str:
    """The file a check's name stands for in the check namespace, refusing a name that is not one path segment."""
    name = str(skill or "").strip()
    if not name or Path(name).name != name:
        raise UnsafeCheckName("a check assignment needs one safe exact skill key")
    return name if name.endswith(SKILL_SUFFIX) else f"{name}{SKILL_SUFFIX}"


def skill_of_filename(filename: str) -> str:
    """The check a file of the check namespace holds, or blank for a file there that is not a check."""
    name = filename.removesuffix(SKILL_SUFFIX)
    is_check = filename.endswith(SKILL_SUFFIX) and Path(filename).name == filename
    return name if is_check and filename not in REPOSITORY_DOCUMENTS else ""


def skill_path(project_root: str, skill: str) -> str:
    """The file a check skill's name resolves to."""
    return os.path.join(checks_dir(project_root), skill_filename(skill))


def check_skill_path(project_root: str, skill: str) -> str:
    """Resolve an invocable check-skill file, or return blank when it is absent.

    Total by contract: it answers whether one name resolves, and a tree this engine cannot look in
    resolves nothing. `validate_new_job` turns the blank into a refusal naming the skill, which is
    recoverable work for the agent that proposed it; raising here would instead abort the whole
    result application. The packet builder, which cannot carry on without the catalog, calls
    `check_catalog` directly and refuses.
    """
    try:
        skill_path(project_root, skill)
    except UnsafeCheckName:
        return ""
    wanted = str(skill).strip().removesuffix(SKILL_SUFFIX)
    try:
        catalog = check_catalog(project_root)
    except OSError:
        _logger().warning("checks.namespace.unreadable", directory=checks_dir(project_root))
        return ""
    found = next((row for row in catalog if row["name"] == wanted), None)
    return os.path.join(project_root, found["path"]) if found else ""


def check_skill_names(project_root: str, *, limit: int = MAX_ADVERTISED_CHECKS) -> tuple[str, ...]:
    """The admissible values of a check's `skill`, bounded for one response.

    A longer catalog is advertised truncated and recorded as such: the command path keeps accepting
    every name the catalog holds, so a silent cut would publish a shorter admissible set than the
    one enforced.
    """
    try:
        names = tuple(row["name"] for row in check_catalog(project_root))
    except OSError:
        # A read of the queue is not the place a broken deployment should surface; the packet
        # builder refuses, the gateway's start-up check refuses, and this offers no options.
        _logger().warning("checks.namespace.unreadable", directory=checks_dir(project_root))
        return ()
    if len(names) > limit:
        _logger().warning("checks.enum.truncated", advertised=limit, available=len(names))
    return names[:limit]


def _logger():
    """The run logger, imported where it is used so this module stays import-light."""
    from dastlib import observability

    return observability.get_logger()


def no_such_check_reason(skill: str) -> str:
    """Explain an unresolved check using this module's namespace and directory."""
    return (
        f"no check skill named `{skill}`: a plan row's skill is invoked as "
        f"`/{COMMAND_NAMESPACE}:{skill}`, and `{os.path.join(*COMMAND_ROOT, COMMAND_NAMESPACE)}/` "
        f"holds no such file; `dast job checks --run <run_id> --job <job_id>` lists the names it holds"
    )
