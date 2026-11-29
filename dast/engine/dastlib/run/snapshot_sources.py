"""Source checkout and source-state services used while arming a run."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from functools import partial
from pathlib import Path

from dastlib import kernel as kernel_mod, layout as layout_mod
from dastlib.domain import target_context_models as target_context_models_mod
from dastlib.domain.source_models import SourceOrigin
from dastlib.registry import spec_models
from dastlib.source_archives import SourceArchive, extract_source, materialize_source_archive


@dataclass(frozen=True)
class PinnedSourceInput:
    name: str
    commit: str = ""
    archive: SourceArchive | None = None

    @property
    def identity(self) -> str:
        return self.archive.sha256 if self.archive is not None else self.commit

    def materialize(self, spec, destination: Path, *, project_root: str, repos: Mapping[str, str]) -> None:
        if self.archive is not None:
            materialize_source_archive(project_root, self.archive, destination)
        else:
            materialize_source_commit(spec, self.name, self.commit, destination, project_root=project_root, repos=repos)


def pinned_source_inputs(spec, heads: Mapping[str, str]) -> dict[str, PinnedSourceInput]:
    """The admitted spec's source inputs, pinned by the snapshot or the approved archive identity."""
    inputs = {
        f"source:{name}": PinnedSourceInput(name=name, commit=heads[name])
        for name in spec.recorded_repository_names() if heads.get(name)
    }
    for name, archive in spec.source_archives().items():
        reference = f"source:{name}"
        if reference in inputs:
            raise ValueError("a source name cannot identify both a repository and an archive")
        inputs[reference] = PinnedSourceInput(name=name, archive=archive)
    return inputs


def _head_at(repository_path):
    """The full commit the clone at this path stands on, or "" when none could be read.

    One spelling of "no revision" for every reader: a missing checkout, a broken repository and a
    timeout are the same fact to a caller — there is nothing to attribute the run to.
    """
    return (kernel_mod.sh(["git", "-C", repository_path, "rev-parse", "HEAD"]) or "").strip()


def head_commit(project_root, repos, repository):
    """The full commit a logical repository's clone stands on, or "" when none could be read."""
    return _head_at(layout_mod.target_repo_dir(project_root, repos, repository))


def analysis_source_rows(target_spec, *, project_root, repos) -> list[target_context_models_mod.SourceReference]:
    """The spec's `sources[]` plus the git state resolved for each repository, right now.

    Reads every field through the shared `SourceReference`, so what a missing field means is decided
    in ONE place (the model) rather than again here. This helper adds only what the spec cannot carry:
    the commit and branch the repository is actually at. A row with no repository is material that is
    not a repository (a built package, a served bundle) — nothing to resolve.
    """
    source_rows = []
    for source_row in target_spec.sources:
        reference = target_context_models_mod.SourceReference.model_validate(source_row)
        repository_name = reference.repo
        commit, branch = "", ""
        if repository_name:
            repository_path = layout_mod.target_repo_dir(project_root, repos, repository_name)
            commit = head_commit(project_root, repos, repository_name)[:12]
            branch = (
                kernel_mod.sh(["git", "-C", repository_path, "rev-parse", "--abbrev-ref", "HEAD"]) or ""
            ).strip()
        source_rows.append(target_context_models_mod.SourceReference(
            repo=repository_name, artifact=reference.artifact, archive=reference.archive,
            path=reference.path, role=reference.role, commit=commit, branch=branch,
        ))
    return source_rows


def analysis_source_pin(target_spec, *, project_root, repos):
    """The commit this run attributes its findings to, as the model the snapshot stores.

    A target declaring no pin answers an empty one, which is a different fact from a declared pin
    that could not be read — and every unread outcome carries why into `resolved_from`.
    """
    source_pin = target_spec.primary_source_pin()
    if source_pin is None:
        return target_context_models_mod.RuntimeSourcePin()

    repo = source_pin.repo or ""

    def _pin(commit="", resolved_from=""):
        return target_context_models_mod.RuntimeSourcePin(
            repo=repo, commit=commit, resolved_from=resolved_from
        )

    # An entry resolved by a method: `dast_engine pin-source` has already checked the repo out to the
    # deployed commit, so the repo's current HEAD IS the pin. The file-regex block below serves the
    # entry that names a committed file instead.
    if repo and source_pin.resolution_method() is not spec_models.SourcePinMethod.COMMITTED_FILE:
        head = head_commit(project_root, repos, repo)
        if not head:
            return _pin(resolved_from=f"{repo} HEAD could not be read")
        return _pin(head[:12], f"{repo} pinned HEAD (source_pin {source_pin.endpoint or ''})")

    # Spec-declared file-regex pin (fully generic, no product-specific handling in the engine):
    # read `resolve_from.file` inside `resolve_from.repo` and extract the deployed commit via the
    # spec's own `resolve_pattern` (capture group 1). The repo/file/pattern all live in target.yaml.
    resolve_from = source_pin.resolve_from
    resolve_pattern = source_pin.resolve_pattern
    pin_repo = resolve_from.repo if resolve_from else None
    pin_file = resolve_from.file if resolve_from else None
    if not (pin_repo and pin_file and resolve_pattern):
        return _pin(resolved_from="source_pin declares neither a method nor a complete resolve_from")
    # Why the failures are named rather than swallowed: an empty commit here is indistinguishable
    # from a target with no pin, so the run is attributed to a revision nobody pinned and every
    # phase still reports success.
    where = f"{pin_repo}/{pin_file} {resolve_pattern}"
    try:
        pin_path = layout_mod.target_repo_file(project_root, repos, pin_repo, pin_file)
        with open(pin_path, encoding="utf-8") as pin_source_file:
            match = re.search(resolve_pattern, pin_source_file.read())
    except (OSError, UnicodeDecodeError, re.error, layout_mod.SourceLocationRefused) as unreadable:
        return _pin(resolved_from=f"{where} could not be read: {unreadable}")
    if not (match and match.groups()):
        return _pin(resolved_from=f"{where} matched no commit")
    return _pin(match.group(1)[:12], where)


@dataclass(frozen=True, slots=True)
class CheckoutResult:
    """Where a repository stands after a checkout, and why it is not where it was asked to be.

    `error` names why the tree is not on `wanted`, and is empty only when the checkout landed — a
    failed checkout resolves neither id, so both are blank beside it. They are commit ids, named
    rather than ordered because a caller transposing them would report the asked-for commit as the
    one the tree is on.
    """

    head: str = ""
    wanted: str = ""
    error: str = ""


def checkout_and_verify(repository_path, target):
    """Leave the repository standing on `target` and say where it landed.

    The landing is verified rather than assumed because a tree standing elsewhere attributes a run's
    findings to source it never read. `wanted` is the commit `target` names, which a ref-shaped
    `target` names only indirectly — and which a failed checkout never resolves.
    """
    done = subprocess.run(
        ["git", "-C", repository_path, "checkout", "--quiet", "--detach", target],
        capture_output=True,
        text=True,
        timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
    )
    if done.returncode != 0:
        return CheckoutResult(error=f"git checkout {target} failed: {(done.stderr or done.stdout).strip()}")
    head = _head_at(repository_path)
    wanted = (kernel_mod.sh(["git", "-C", repository_path, "rev-parse", f"{target}^{{commit}}"]) or "").strip()
    if not head or head != wanted:
        return CheckoutResult(
            head=head,
            wanted=wanted,
            error=f"local HEAD ({head or '?'}) != {target} ({wanted or '?'}) after checkout",
        )
    return CheckoutResult(head=head, wanted=wanted)


def repair_mirror_head(repository_path):
    """Write `refs/remotes/origin/HEAD` from the remote, which only `git clone` otherwise writes.
    Asks the network, so it stays out of the git services the gateway builds."""
    kernel_mod.sh(["git", "-C", str(repository_path), "remote", "set-head", "origin", "--auto"])


@dataclass(frozen=True, slots=True)
class SourceSyncResult:
    """One repository's synchronisation: whether it landed on the ref, and why it did not.

    `ok` is false exactly when `reason` is set, so a caller reads one of the two and never both.
    """

    repo: str
    ref: str
    path: str
    ok: bool = False
    reason: str = ""
    target_ref: str = ""
    head: str = ""
    origin_head: str = ""

    def to_wire(self):
        """The result as the mapping `dast assert-synced` prints."""
        return asdict(self)


def assert_synced(repo, ref, *, project_root, repos):
    """Put `repo` (from the org's `repos:` map) on `ref` and assert it landed there — the mechanical
    half of the orchestrator's source-sync validation. Returns a `SourceSyncResult`; never raises. A
    failed fetch or a HEAD mismatch is `ok: False` with `reason` set — the caller (the orchestrator,
    per `CLAUDE.md`'s validate-every-step rule) treats that as a blocking sync issue to resolve,
    never a soft note.

    `ref` is whatever caused the run: a branch synchronises to `origin/<ref>`, a tag or commit to the
    object itself. The mirror is left DETACHED at it, reached from any prior HEAD — including a pinned
    commit that is no ancestor of this ref. No commit is destroyed and uncommitted work survives
    unless the switch would overwrite it, which the checkout refuses and this reports."""
    repository_path = layout_mod.target_repo_dir(project_root, repos, repo)
    at = partial(SourceSyncResult, repo=repo, ref=ref, path=repository_path)
    if not os.path.isdir(os.path.join(repository_path, ".git")):
        return at(reason=f"'{repo}' is not a git checkout at {repository_path}")
    fetch = subprocess.run(
        ["git", "-C", repository_path, "fetch", "--quiet", "--tags", "origin", ref],
        capture_output=True,
        text=True,
        timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
    )
    if fetch.returncode != 0:
        return at(reason=f"git fetch origin {ref} failed: {(fetch.stderr or fetch.stdout).strip()}")
    target = _resolvable_ref(repository_path, ref)
    if not target:
        return at(reason=f"neither origin/{ref} nor {ref} resolves in {repo} after fetch")
    checkout = checkout_and_verify(repository_path, target)
    landed = at(target_ref=target, head=checkout.head, origin_head=checkout.wanted)
    return replace(landed, reason=checkout.error) if checkout.error else replace(landed, ok=True)


def acquire_source_checkout(repository: str, origin: SourceOrigin, *, project_root, repos, guard) -> str:
    """Install a complete first checkout, or reuse the authorized origin without moving its HEAD.

    Acquisition uses the ordinary source-sync verification before exposing the checkout. Existing
    working trees may belong to an active run; only its normal sync/pin phase may move them.
    """
    from git import GitError, Repo

    destination = Path(layout_mod.target_repo_dir(project_root, repos, repository))

    def existing_head():
        with Repo(destination) as checkout:
            if checkout.remotes.origin.url != origin.remote:
                raise ValueError("the granted source location has a different Git origin")
            return checkout.head.commit.hexsha

    guard()
    try:
        if destination.exists():
            return existing_head()
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".acquire-", dir=destination.parent) as temporary:
            staging = Path(temporary) / "checkout"
            with Repo.clone_from(
                origin.remote, staging, no_checkout=True, no_local=True,
                env={"GIT_TERMINAL_PROMPT": "0"},
                kill_after_timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
            ) as checkout:
                with checkout.config_writer() as configuration:
                    configuration.set_value("core", "hooksPath", "/dev/null")
                guard()
                sources = Path(project_root).absolute() / layout_mod.TARGET_SOURCES_DIRNAME
                synced = assert_synced(
                    repository, origin.initial_ref, project_root=project_root,
                    repos={repository: str(staging.absolute().relative_to(sources))},
                )
                if not synced.ok:
                    raise ValueError("the source origin could not provide the requested initial revision")
                with checkout.git.custom_environment(GIT_TERMINAL_PROMPT="0"):
                    checkout.git.submodule("update", "--init", "--recursive",
                                           kill_after_timeout=kernel_mod.HANG_BACKSTOP_SECONDS)
                guard()
            try:
                staging.rename(destination)
            except FileExistsError:
                # A concurrent acquisition can publish first; never replace its populated checkout.
                return existing_head()
            return synced.head
    except GitError:
        # Git transport diagnostics can include host credential-helper output.
        raise ValueError(f"source {repository!r} could not be acquired using its granted origin") from None
    finally:
        guard()


def _resolvable_ref(repository_path, ref):
    """`origin/<ref>` for a branch, else `<ref>` for a tag or commit; empty when neither resolves."""
    for candidate in (f"origin/{ref}", ref):
        resolved = subprocess.run(
            [
                "git",
                "-C",
                repository_path,
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                f"{candidate}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
        )
        if resolved.returncode == 0 and resolved.stdout.strip():
            return candidate
    return ""


def _spec_repo_paths(spec, *, repos):
    """{logical repo name -> path relative to the project root} for the repos a TARGET declares.

    Spec-driven: derived from the target's own `repos:` map + the repos named in its
    `sources[]`/`source_pin`, so repo locations live in target.yaml, not hardcoded in Python.
    Falls back to the merged/legacy organisation `repos` map (identity for name==dir).
    """
    repos_map = dict(spec.repos or {})
    return {
        name: repos_map.get(name) or repos.get(name, name) for name in spec.recorded_repository_names()
    }


def snapshot_source_heads(spec=None, *, project_root, repos):
    # When a target spec is known, record heads for exactly that target's declared repos
    # (spec-driven); the legacy global repo-map scan is only the fallback for spec-less callers.
    repo_paths = _spec_repo_paths(spec, repos=repos) if spec is not None else dict(repos)
    source_heads = {}
    for repository_name in repo_paths:
        # Through the one reader: `repo_paths` already holds each repo's own directory name, and the
        # sources root is prefixed in exactly one place.
        source_heads[repository_name] = head_commit(project_root, repo_paths, repository_name)
    return source_heads


def materialize_source_commit(spec, repository, commit, destination, *, project_root, repos):
    """Export the run's recorded commit, including pinned submodules, without changing a checkout.

    Acquisition remains the ordinary source-sync phase's responsibility. This step reads only local
    objects: missing commits or submodules are preparation failures, never substituted with HEAD.
    """
    paths = _spec_repo_paths(spec, repos=repos)
    if repository not in paths or not commit:
        raise ValueError("source input must name a declared repository with a recorded commit")
    materialize_repository_commit(repository, commit, destination, project_root=project_root, repos=paths)


def materialize_repository_commit(repository, commit, destination, *, project_root, repos):
    """Read a caller-authorized existing source checkout for research or run preparation."""
    from git import GitError, Repo

    if not commit:
        raise ValueError("source checkout has no readable commit")
    source = Path(layout_mod.target_repo_dir(project_root, repos, repository))
    try:
        with Repo(source) as repo:
            resolved = repo.commit(commit)
            if resolved.hexsha != commit:
                raise ValueError("source input must use the full commit recorded by the run snapshot")
            _export_source_tree(repo, resolved, Path(destination), sources_root=source.resolve())
    except GitError as error:
        raise ValueError(f"cannot materialize source {repository!r} at its recorded commit: {error}") from error


def _export_source_tree(repo, commit, destination, *, sources_root):
    from git import Submodule

    with tempfile.TemporaryFile() as archive:
        repo.archive(archive, treeish=commit.hexsha, format="tar")
        archive.seek(0)
        # The shared archive owner accepts file-like inputs as well as paths.
        extract_source(archive, destination)
    for module in Submodule.iter_items(repo, parent_commit=commit.hexsha):
        path = Path(module.abspath).resolve()
        output = destination / module.path
        if not path.is_relative_to(sources_root) or not output.resolve().is_relative_to(destination.resolve()):
            raise ValueError("submodule source or destination escapes its repository")
        with module.module() as child:
            _export_source_tree(child, child.commit(module.hexsha), output, sources_root=sources_root)


for _public in (
    analysis_source_rows,
    analysis_source_pin,
    repair_mirror_head,
    assert_synced,
    snapshot_source_heads,
):
    _public.__module__ = "dastlib.run.snapshot_runtime"
