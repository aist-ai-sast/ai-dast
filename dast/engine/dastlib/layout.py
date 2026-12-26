"""Resolve engine filesystem layout."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

#: The one directory holding every target's source clone. A single path rather than a name per clone, so a rule
#: about target source — which scenario may read it, what git ignores — is stated once instead of per repository.
TARGET_SOURCES_DIRNAME = "source-target"
#: Procedures every target shares, relative to the engine root.
SHARED_RUNBOOKS = os.path.join("dast", "runbooks")


class SourceLocationRefused(ValueError):
    """A configured repo location would place a clone outside the sources root."""


def _contained(root: str, relative: str, refusal: str) -> str:
    """`relative` resolved under `root`, refused when it names anything else.

    One statement of "a configured path may not climb out of its root": a scenario's read boundary
    masks a path, and is only as good as the guarantee that everything it covers resolves inside it.
    An absolute value, or one climbing out with `..`, resolves elsewhere and is refused rather than
    returned.
    """
    resolved = os.path.abspath(os.path.join(root, relative))
    if os.path.commonpath((root, resolved)) != root or resolved == root:
        raise SourceLocationRefused(refusal)
    return resolved


def document_reference(project_root: str, path: str) -> str:
    """How a packet and a runbook name one document: engine documents relatively, instance ones absolutely."""
    path, project_root = os.path.realpath(path), os.path.realpath(project_root)
    return os.path.relpath(path, project_root) if os.path.commonpath((path, project_root)) == project_root else path


def target_repo_dir(project_root: str, repos: Mapping | None, repo: str) -> str:
    """The directory holding one logical repo's clone. The single answer for every reader of a repo location."""
    name = (repos or {}).get(repo, repo) or repo
    return _contained(
        os.path.abspath(os.path.join(project_root, TARGET_SOURCES_DIRNAME)),
        name,
        f"repo {repo!r} is configured as {name!r}, which resolves outside {TARGET_SOURCES_DIRNAME}/; "
        "a repo location names a directory under the sources root, so the read boundary covers it",
    )


def target_repo_file(project_root: str, repos: Mapping | None, repo: str, relative: str) -> str:
    """One file inside a logical repo's clone, refused unless it resolves within that clone."""
    return _contained(
        target_repo_dir(project_root, repos, repo),
        relative,
        f"{relative!r} resolves outside repo {repo!r}; a file a spec names is read inside the "
        "clone, so the read boundary covers it",
    )


def target_source_checkouts(project_root: str, repos: Mapping | None, source_repos) -> dict[str, str]:
    """Every repository named in `source_repos`, mapped to its clone directory or to "".

    Every DECLARED repository appears, so a caller choosing between them sees what the spec named
    rather than what happens to be synced. Dropping the unsynced ones here would make a spec naming two
    repositories with one clone look like a spec naming one: the caller binds that clone silently, and
    a check then reads half the product and reports `safe` about the half it never opened — the harm
    the choice is supposed to refuse.

    "" marks a repository whose clone is absent, because a check handed a path that is not there greps
    nothing and an empty result is the same shape as a clean tree. A clone is a git checkout pinned to
    the run's revision, so the test is `.git`, not merely a directory of that name — an empty or
    half-synced tree passes `isdir` and produces exactly that empty result.
    """
    checkouts = {}
    for repo in dict.fromkeys(str(name or "") for name in source_repos or ()):
        if not repo:
            continue
        path = target_repo_dir(project_root, repos, repo)
        checkouts[repo] = path if os.path.isdir(os.path.join(path, ".git")) else ""
    return checkouts


@dataclass(frozen=True)
class ProjectLayout:
    history_dir: str
    runs_dir: str
    database_path: str
    project_root: str
    reports_dir: str
    target_specs_dir: str
    target_schema_path: str
    report_templates_dir: str
    operator_workspace_dir: str
    triage_deploy_dir: str
    target_sources_dir: str
    instance_root: str = ""

    def __post_init__(self):
        if not self.instance_root:
            object.__setattr__(self, "instance_root", self.project_root)

    @property
    def onboarding_dir(self) -> str:
        return os.path.join(self.history_dir, "onboarding")

    @property
    def onboarding_host_dir(self) -> str:
        """Runner-private onboarding execution state, absent from gateway mounts."""
        return os.path.join(self.operator_workspace_dir, "onboarding")

    @property
    def preparation_dir(self) -> str:
        """Host-owned execution intents and secret staging, never exposed to an agent."""
        return os.path.join(self.operator_workspace_dir, "preparation")

    @property
    def run_services_dir(self) -> str:
        """The records of what each run's preparation left running."""
        return os.path.join(self.preparation_dir, "services")

    @property
    def target_bundles_dir(self) -> str:
        return os.path.join(self.history_dir, "target-bundles")

    @property
    def source_read_boundary(self) -> tuple[str, ...]:
        """Mask instance sources and any legacy checkouts left beside the engine during migration."""
        return tuple(dict.fromkeys((
            self.target_sources_dir, os.path.join(self.project_root, TARGET_SOURCES_DIRNAME),
        )))


def _default_project_root(module_file: str | None = None) -> str:
    module_path = os.path.abspath(module_file or __file__)
    current = os.path.dirname(module_path)
    while True:
        if os.path.isdir(os.path.join(current, "dast")):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(module_path))))
        current = parent


def _canonical_runtime_dir(project_root: str) -> str:
    return os.path.join(project_root, "dast", "runtime")


def _env_get(effective_env: Mapping[str, str], suffix: str) -> str | None:
    """`DAST_<suffix>` is the one spelling for every engine location.

    One name per location, deliberately: with two, a caller can pin one and be silently overridden by
    the other, and the override is invisible until it points at a live tree.
    """
    return effective_env.get(f"DAST_{suffix}")


def resolve_instance_root(project_root: str, env: Mapping[str, str] | None = None) -> str:
    """Resolve installation data independently of engine code, retaining the colocated default."""
    effective_env = os.environ if env is None else env
    return os.path.abspath(_env_get(effective_env, "INSTANCE_ROOT") or project_root)


def services_sockets_dir() -> str:
    """Where this account's runs keep the sockets of their prepared services, or "" on a host with no place for them.

    Every process of the account gets one answer whatever its environment, so a session started from a shell hides
    the sockets of a run the service drives. The directory is under /run because a socket's path is limited to about
    a hundred characters, which an installation's own paths exceed. A deployment makes the first; the login manager
    makes the second.
    """
    for given in ("/run/dast-runner", f"/run/user/{os.getuid()}"):
        if os.access(given, os.W_OK):
            return os.path.join(given, "dast-services")
    return ""


def resolve_project_layout(
    env: Mapping[str, str] | None = None,
    *,
    module_file: str | None = None,
) -> ProjectLayout:
    effective_env = os.environ if env is None else env
    # Absolute, because the paths composed below are read by OTHER processes with other working
    # directories — a sandboxed session resolves a mask against its own cwd, and a relative one then
    # names a different place than the caller meant. Normalised here, at the one owner of these
    # addresses, so no caller can supply a root that makes every derived path ambiguous.
    project_root = os.path.abspath(
        _env_get(effective_env, "PROJ") or _default_project_root(module_file))
    instance_root = resolve_instance_root(project_root, effective_env)
    canonical_runtime_dir = _canonical_runtime_dir(instance_root)
    history_dir = _env_get(effective_env, "HIST") or canonical_runtime_dir

    return ProjectLayout(
        history_dir=history_dir,
        # Layout owns the canonical run-tree address.
        runs_dir=os.path.join(history_dir, "runs"),
        database_path=_env_get(effective_env, "DB") or os.path.join(history_dir, "history.db"),
        project_root=project_root,
        instance_root=instance_root,
        reports_dir=_env_get(effective_env, "REPORTS") or os.path.join(canonical_runtime_dir, "reports"),
        target_specs_dir=os.path.abspath(
            _env_get(effective_env, "TARGETS_ROOT") or os.path.join(instance_root, "dast", "targets")
        ),
        # Optional organisation-specific tightening. The engine's base and scenario fields are pydantic models
        # selected by the target registry, so this path may legitimately name no file in a portable clone.
        target_schema_path=os.path.join(instance_root, "dast", "schema", "target.schema.json"),
        report_templates_dir=os.path.join(project_root, "dast", "report-templates"),
        operator_workspace_dir=(
            _env_get(effective_env, "OPERATOR_WORKSPACE")
            or os.path.join(instance_root, "dast", "operator-workspace")
        ),
        triage_deploy_dir=os.path.join(project_root, "deployment", "triage"),
        # Source readers and scenario masks share this fixed location within the installation.
        target_sources_dir=os.path.join(instance_root, TARGET_SOURCES_DIRNAME),
    )
