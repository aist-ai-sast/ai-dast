"""Build change-intelligence artifacts for a run."""

import os
import subprocess
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from dastlib import kernel as kernel_mod, layout as layout_mod, run_folder
from dastlib.domain import (
    resolved_target_models as resolved_target_models_mod,
    target_context_models as target_context_models_mod,
)
from dastlib.run import artifact_facts as artifact_facts_mod

CHANGE_TYPE_ORDER = ("M", "A", "R", "D", "C", "T", "U", "X")


class ReferenceBasis(StrEnum):
    """Where a repository's compared revision came from.

    `SOURCE_PIN` is the commit the target's pin entry named; `SOURCE_HEAD` is whatever the clone
    stood on. Which one a comparison used decides whether its diff describes the deployed build.
    """

    SOURCE_PIN = "source_pin"
    SOURCE_HEAD = "source_head"


class ChangeModel(BaseModel):
    model_config = ConfigDict(extra="allow")


class SourceScope(ChangeModel):
    repo: str
    paths: list[str] = Field(default_factory=list)
    roles: list[str] = Field(default_factory=list)
    reference_basis: ReferenceBasis = ReferenceBasis.SOURCE_HEAD


class RepoComparison(ChangeModel):
    repo: str
    previous_ref: str = ""
    current_ref: str = ""
    reference_basis: ReferenceBasis = ReferenceBasis.SOURCE_HEAD
    scoped_paths: list[str] = Field(default_factory=list)
    commits: list[str] = Field(default_factory=list)
    changed_files_count: int = 0
    reference_changed: bool = False
    change_type_counts: dict[str, int] = Field(default_factory=dict)


class FileChange(ChangeModel):
    repo: str
    path: str
    previous_path: str = ""
    change_type: str = ""
    scope_roles: list[str] = Field(default_factory=list)
    scope_paths: list[str] = Field(default_factory=list)
    line_additions: int | None = None
    line_deletions: int | None = None
    binary_diff: bool = False
    diff_excerpt: str = ""
    diff_excerpt_truncated: bool = False


class ArtifactSummary(ChangeModel):
    files_total: int = 0
    by_change_type: dict[str, int] = Field(default_factory=dict)


class SourcePinComparison(ChangeModel):
    configured: bool = False
    repo: str = ""
    current_ref: str = ""
    previous_ref: str = ""
    diff_paths: list[str] = Field(default_factory=list)
    used_for_diff: bool = False


class UnresolvedSource(ChangeModel):
    repo: str
    reason: str
    scoped_paths: list[str] = Field(default_factory=list)


class ChangeIntelligence(ChangeModel):
    version: int = 2
    run_id: str
    target_name: str = ""
    baseline_run_id: str = ""
    comparison_basis: str = "previous-same-target-run"
    generated_at: str
    source_scope: list[SourceScope] = Field(default_factory=list)
    archive_sources: list[target_context_models_mod.SourceReference] = Field(default_factory=list)
    source_pin: SourcePinComparison = Field(default_factory=SourcePinComparison)
    unresolved_sources: list[UnresolvedSource] = Field(default_factory=list)
    repo_comparisons: list[RepoComparison] = Field(default_factory=list)
    changes: list[FileChange] = Field(default_factory=list)
    summary: ArtifactSummary = Field(default_factory=ArtifactSummary)


def _git_stdout(repo_dir, args):
    try:
        proc = subprocess.run(
            ["git", "-C", repo_dir, *args],
            capture_output=True,
            text=True,
            timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
        )
    except Exception:
        return ""
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def _normalized_path(path):
    return str(path or "").replace("\\", "/").strip("/")


def _target_name(runs_dir, run_id):
    meta = run_folder.meta(runs_dir, run_id)
    if meta.get("target"):
        return meta.get("target", "")
    resolved = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    if resolved.target_name:
        return resolved.target_name
    target_context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    return target_context.name


def _ordered_runs_from_history(runs_dir):
    rows = []
    if not os.path.isdir(runs_dir):
        return []
    for run_id in os.listdir(runs_dir):
        meta = run_folder.meta(runs_dir, run_id)
        if not meta.get("run_id"):
            continue
        rows.append(
            (
                meta.get("run_date", ""),
                meta.get("created_at", ""),
                run_id,
            )
        )
    rows.sort()
    return [run_id for _date, _created, run_id in rows]


def _previous_same_target_run(runs_dir, run_id, target_name):
    ordered = _ordered_runs_from_history(runs_dir)
    if run_id not in ordered:
        return ""
    earlier = artifact_facts_mod.assessments(runs_dir, ordered[: ordered.index(run_id)])
    for candidate in reversed(earlier):
        if _target_name(runs_dir, candidate) == target_name:
            return candidate
    return ""


def _source_scope_entries(runs_dir, run_id, target_name, load_spec):
    resolved = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    sources = resolved.sources
    if sources:
        return sources
    target_spec = _spec_payload(load_spec, target_name)
    return [
        target_context_models_mod.SourceReference.model_validate(row)
        for row in ((target_spec or {}).get("sources") or [])
        if isinstance(row, dict)
    ]


def _source_pin_spec(runs_dir, run_id, target_name, load_spec):
    resolved = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    if resolved.source_pin.model_dump(by_alias=True, exclude_unset=True):
        return resolved.source_pin
    spec = load_spec(target_name) if load_spec else None
    return resolved_target_models_mod.ResolvedTargetSourcePin.model_validate(
        spec.primary_source_pin_payload() if spec is not None else {}
    )


def _source_pin_commit(runs_dir, run_id):
    target_context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    if target_context.source_pin.commit:
        return target_context.source_pin.commit
    resolved = resolved_target_models_mod.ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, run_id), {})
    )
    if resolved.source_pin.commit:
        return resolved.source_pin.commit
    return ""


def _run_head(runs_dir, run_id, repo_name):
    meta = run_folder.meta(runs_dir, run_id)
    heads = meta.get("source_heads") or {}
    return heads.get(repo_name, "")


def _repo_reference(runs_dir, run_id, repo_name, source_pin):
    """This repository's compared revision and where it came from."""
    if source_pin.repo == repo_name:
        commit = _source_pin_commit(runs_dir, run_id)
        if commit:
            return commit, ReferenceBasis.SOURCE_PIN
    return _run_head(runs_dir, run_id, repo_name), ReferenceBasis.SOURCE_HEAD


def _repo_scoped_paths(source_scope, repo_name, source_pin):
    paths = []
    for entry in source_scope:
        if entry.repo != repo_name:
            continue
        path = _normalized_path(entry.path)
        if path and path not in paths:
            paths.append(path)
    if source_pin.repo == repo_name:
        for path in source_pin.diff_paths:
            norm = _normalized_path(path)
            if norm and norm not in paths:
                paths.append(norm)
    return paths


def _repo_roles(source_scope, repo_name):
    roles = []
    for entry in source_scope:
        if entry.repo != repo_name:
            continue
        role = str(entry.role).strip()
        if role and role not in roles:
            roles.append(role)
    return roles


def _name_status_rows(repo_dir, previous_ref, current_ref, scoped_paths):
    if not previous_ref or not current_ref or previous_ref == current_ref:
        return []
    args = ["diff", "--name-status", "-M", f"{previous_ref}..{current_ref}"]
    if scoped_paths:
        args.extend(["--", *scoped_paths])
    rows = []
    for line in _git_stdout(repo_dir, args).splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        status = parts[0]
        kind = status[:1]
        if kind == "R" and len(parts) >= 3:
            rows.append({"change_type": kind, "previous_path": parts[1], "path": parts[2]})
        else:
            rows.append({"change_type": kind, "previous_path": "", "path": parts[1]})
    return rows


def _diff_excerpt(repo_dir, previous_ref, current_ref, previous_path, current_path):
    if not previous_ref or not current_ref or previous_ref == current_ref:
        return "", False
    paths = []
    for path in (previous_path, current_path):
        norm = _normalized_path(path)
        if norm and norm not in paths:
            paths.append(norm)
    args = ["diff", "--unified=0", f"{previous_ref}..{current_ref}"]
    if paths:
        args.extend(["--", *paths])
    raw = _git_stdout(repo_dir, args)
    if not raw:
        return "", False
    return raw[:4000], len(raw) > 4000


def _diff_stats(repo_dir, previous_ref, current_ref, previous_path, current_path):
    if not previous_ref or not current_ref or previous_ref == current_ref:
        return None, None, False
    paths = []
    for path in (previous_path, current_path):
        norm = _normalized_path(path)
        if norm and norm not in paths:
            paths.append(norm)
    args = ["diff", "--numstat", f"{previous_ref}..{current_ref}"]
    if paths:
        args.extend(["--", *paths])
    rows = [line for line in _git_stdout(repo_dir, args).splitlines() if line]
    if not rows:
        return None, None, False
    parts = rows[0].split("\t", 2)
    if len(parts) < 2:
        return None, None, False
    additions, deletions = parts[0], parts[1]
    if additions == "-" or deletions == "-":
        return None, None, True
    try:
        return int(additions), int(deletions), False
    except Exception:
        return None, None, False


def _repo_commits(repo_dir, previous_ref, current_ref, scoped_paths):
    if not previous_ref or not current_ref or previous_ref == current_ref:
        return []
    args = ["log", "--oneline", "--no-merges", f"{previous_ref}..{current_ref}"]
    if scoped_paths:
        args.extend(["--", *scoped_paths])
    return [line for line in _git_stdout(repo_dir, args).splitlines() if line][:40]


def _scope_details_for_path(source_scope, repo_name, path):
    norm = _normalized_path(path)
    roles, scope_paths = [], []
    for entry in source_scope:
        if entry.repo != repo_name:
            continue
        scope_path = _normalized_path(entry.path)
        if not scope_path:
            continue
        if norm == scope_path or norm.startswith(scope_path + "/"):
            if scope_path not in scope_paths:
                scope_paths.append(scope_path)
            role = str(entry.role).strip()
            if role and role not in roles:
                roles.append(role)
    return roles, scope_paths


def _change_type_sort_key(change_type):
    try:
        return CHANGE_TYPE_ORDER.index(change_type)
    except ValueError:
        return len(CHANGE_TYPE_ORDER)


def _count_change_types(rows):
    counts = {}
    for row in rows:
        change_type = row.change_type if isinstance(row, FileChange) else str((row or {}).get("change_type", ""))
        if not change_type:
            continue
        counts[change_type] = counts.get(change_type, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (_change_type_sort_key(item[0]), item[0])))


def _format_change_type_counts(counts):
    return " · ".join(f"{change_type} {count}" for change_type, count in counts.items()) if counts else "none"


def _repo_change_rows(artifact: ChangeIntelligence, repo_name: str) -> list[FileChange]:
    return [row for row in artifact.changes if row.repo == repo_name]


def _render_repo_section(
    artifact: ChangeIntelligence,
    repo_comparison: RepoComparison,
    include_diff_excerpts: bool = False,
) -> str:
    rows = _repo_change_rows(artifact, repo_comparison.repo)
    lines = [
        f"## repo {repo_comparison.repo}  "
        f"{repo_comparison.previous_ref[:12]}..{repo_comparison.current_ref[:12]}  "
        f"[{repo_comparison.reference_basis}]"
    ]
    if repo_comparison.scoped_paths:
        lines.append("scoped paths: " + ", ".join(repo_comparison.scoped_paths))
    if repo_comparison.commits:
        lines.append("commits:")
        lines.extend(repo_comparison.commits)
    lines.append("change types: " + _format_change_type_counts(repo_comparison.change_type_counts))
    if not rows:
        lines.append("(no changed files inside the scoped paths)")
        return "\n".join(lines)
    lines.append("files:")
    for row in rows:
        base = f"- {row.change_type or '?'} {row.path}"
        if row.previous_path:
            base += f"  (from {row.previous_path})"
        lines.append(base)
        if row.scope_roles:
            lines.append("  roles: " + " | ".join(row.scope_roles))
        if row.scope_paths:
            lines.append("  matched scope: " + ", ".join(row.scope_paths))
        if row.line_additions is not None or row.line_deletions is not None:
            lines.append(f"  lines: +{row.line_additions or 0} / -{row.line_deletions or 0}")
        elif row.binary_diff:
            lines.append("  lines: binary or non-text diff")
        if include_diff_excerpts and row.diff_excerpt:
            lines.append("  diff excerpt" + (" (truncated):" if row.diff_excerpt_truncated else ":"))
            lines.append(row.diff_excerpt)
    return "\n".join(lines)


def render_changeset(artifact, artifact_path=""):
    artifact = ChangeIntelligence.model_validate(artifact)
    lines = [
        (
            f"# change intelligence: {artifact.baseline_run_id or '(no baseline)'} -> "
            f"{artifact.run_id} [{artifact.target_name or '?'}]"
        ),
        f"comparison basis: {artifact.comparison_basis}",
        f"summary: {artifact.summary.files_total} file(s) | "
        f"{_format_change_type_counts(artifact.summary.by_change_type)}",
    ]
    if artifact_path:
        lines.append(f"artifact: {artifact_path}")
    source_pin = artifact.source_pin
    if source_pin.configured:
        lines.append(
            "source pin: "
            f"repo={source_pin.repo or '-'} "
            f"used_for_diff={'yes' if source_pin.used_for_diff else 'no'} "
            f"prev={source_pin.previous_ref[:12] or '-'} "
            f"cur={source_pin.current_ref[:12] or '-'}"
        )
    if artifact.unresolved_sources:
        lines.append("unresolved sources:")
        for row in artifact.unresolved_sources:
            lines.append(
                f"- {row.repo}: {row.reason}" + (f" [paths: {', '.join(row.scoped_paths)}]" if row.scoped_paths else "")
            )
    if not artifact.repo_comparisons:
        lines.append("(no comparable scoped repositories)")
        return "\n".join(lines)
    for repo_comparison in artifact.repo_comparisons:
        lines.append("")
        lines.append(_render_repo_section(artifact, repo_comparison, include_diff_excerpts=True))
    return "\n".join(lines)


def render_diff(artifact):
    artifact = ChangeIntelligence.model_validate(artifact)
    lines = [
        (
            f"=== change intelligence: {artifact.baseline_run_id or '(no baseline)'} -> "
            f"{artifact.run_id} [{artifact.target_name or '?'}] ==="
        ),
        f"files: {artifact.summary.files_total} | {_format_change_type_counts(artifact.summary.by_change_type)}",
    ]
    if not artifact.repo_comparisons:
        lines.append("(no comparable scoped repositories)")
        return "\n".join(lines)
    for repo_comparison in artifact.repo_comparisons:
        lines.append("")
        lines.append(_render_repo_section(artifact, repo_comparison, include_diff_excerpts=False))
    return "\n".join(lines)


def build_artifact(run_id, *, runs_dir, project_root, repos, load_spec, baseline_run_id=""):
    target_name = _target_name(runs_dir, run_id)
    baseline_run_id = baseline_run_id or (
        _previous_same_target_run(runs_dir, run_id, target_name) if target_name else ""
    )
    source_scope = _source_scope_entries(runs_dir, run_id, target_name, load_spec) if target_name else []
    source_pin = (
        _source_pin_spec(runs_dir, run_id, target_name, load_spec)
        if target_name
        else resolved_target_models_mod.ResolvedTargetSourcePin()
    )
    grouped_scope = {}
    for entry in source_scope:
        repo_name = str(entry.repo).strip()
        if not repo_name:
            continue
        grouped_scope.setdefault(repo_name, []).append(entry)
    if source_pin.repo:
        grouped_scope.setdefault(source_pin.repo, [])

    artifact = ChangeIntelligence(
        version=2,
        run_id=run_id,
        target_name=target_name,
        baseline_run_id=baseline_run_id,
        comparison_basis="previous-same-target-run",
        generated_at=kernel_mod.now_iso(),
        archive_sources=[source for source in source_scope if source.archive is not None],
        source_pin=SourcePinComparison(
            configured=bool(source_pin.model_dump(by_alias=True, exclude_unset=True)),
            repo=source_pin.repo,
            current_ref=_source_pin_commit(runs_dir, run_id),
            previous_ref=_source_pin_commit(runs_dir, baseline_run_id) if baseline_run_id else "",
            diff_paths=list(source_pin.diff_paths),
        ),
    )

    for repo_name in sorted(grouped_scope):
        scoped_paths = _repo_scoped_paths(source_scope, repo_name, source_pin)
        reference_current, reference_basis = _repo_reference(runs_dir, run_id, repo_name, source_pin)
        reference_previous, _reference_previous_basis = (
            _repo_reference(runs_dir, baseline_run_id, repo_name, source_pin)
            if baseline_run_id
            else ("", reference_basis)
        )
        if reference_basis is ReferenceBasis.SOURCE_PIN and source_pin.repo == repo_name:
            artifact.source_pin.used_for_diff = True

        artifact.source_scope.append(
            SourceScope(
                repo=repo_name,
                paths=scoped_paths,
                roles=_repo_roles(source_scope, repo_name),
                reference_basis=reference_basis,
            )
        )

        repo_dir = layout_mod.target_repo_dir(project_root, repos, repo_name)
        if repo_name == "UNKNOWN" or not os.path.isdir(os.path.join(repo_dir, ".git")):
            artifact.unresolved_sources.append(
                UnresolvedSource(
                    repo=repo_name,
                    reason="git repository is unavailable in the current workspace",
                    scoped_paths=scoped_paths,
                )
            )
            continue

        change_rows = _name_status_rows(repo_dir, reference_previous, reference_current, scoped_paths)
        repo_changes = []
        for raw_row in change_rows:
            diff_excerpt, diff_excerpt_truncated = _diff_excerpt(
                repo_dir,
                reference_previous,
                reference_current,
                raw_row.get("previous_path", ""),
                raw_row.get("path", ""),
            )
            line_additions, line_deletions, binary_diff = _diff_stats(
                repo_dir,
                reference_previous,
                reference_current,
                raw_row.get("previous_path", ""),
                raw_row.get("path", ""),
            )
            scope_roles, scope_paths = _scope_details_for_path(source_scope, repo_name, raw_row.get("path", ""))
            repo_changes.append(
                FileChange(
                    repo=repo_name,
                    path=raw_row.get("path", ""),
                    previous_path=raw_row.get("previous_path", ""),
                    change_type=raw_row.get("change_type", ""),
                    scope_roles=scope_roles,
                    scope_paths=scope_paths,
                    line_additions=line_additions,
                    line_deletions=line_deletions,
                    binary_diff=binary_diff,
                    diff_excerpt=diff_excerpt,
                    diff_excerpt_truncated=diff_excerpt_truncated,
                )
            )

        repo_comparison = RepoComparison(
            repo=repo_name,
            previous_ref=reference_previous,
            current_ref=reference_current,
            reference_basis=reference_basis,
            scoped_paths=scoped_paths,
            commits=_repo_commits(repo_dir, reference_previous, reference_current, scoped_paths),
            changed_files_count=len(repo_changes),
            reference_changed=bool(
                reference_previous and reference_current and reference_previous != reference_current
            ),
            change_type_counts=_count_change_types(repo_changes),
        )
        artifact.repo_comparisons.append(repo_comparison)

        for repo_change in repo_changes:
            artifact.changes.append(repo_change)
            artifact.summary.files_total += 1
            current_count = artifact.summary.by_change_type.get(repo_change.change_type, 0)
            artifact.summary.by_change_type[repo_change.change_type] = current_count + 1

    artifact.summary.by_change_type = dict(
        sorted(
            artifact.summary.by_change_type.items(),
            key=lambda item: (_change_type_sort_key(item[0]), item[0]),
        )
    )
    return artifact


def write_artifact(run_id, *, runs_dir, artifact):
    """Store the artifact under the run that produced it, and answer where it landed.

    The artifact is required rather than optional: the one caller has just built it, and a
    build-if-absent branch here would put a second construction path beside `build_artifact` with no
    caller to keep it honest.
    """
    path = run_folder.change_intelligence_file(runs_dir, run_id)
    model = ChangeIntelligence.model_validate(artifact)
    kernel_mod.jdump(path, model.model_dump(mode="json"))
    return path


def _spec_payload(load_spec, target_name):
    """A target's spec as a mapping, or an empty one, which is how the source-scope reader wants the
    declared `sources` block."""
    spec = load_spec(target_name) if load_spec else None
    return spec.to_dict() if spec is not None else {}


def cmd_changeset(args, *, runs_dir, project_root, repos, load_spec):
    """Build this run's change-intelligence artifact, store it, and render it in full."""
    artifact = build_artifact(
        args.run_id, runs_dir=runs_dir, project_root=project_root, repos=repos, load_spec=load_spec
    )
    artifact_path = write_artifact(args.run_id, runs_dir=runs_dir, artifact=artifact)
    print(render_changeset(artifact, artifact_path=artifact_path))


def cmd_diff(args, *, runs_dir, project_root, repos, load_spec):
    """Render the change between two runs an operator named, without storing an artifact.

    `diff` compares runs the caller chose, so the result is not this run's own baseline artifact and
    writing it under `runB` would overwrite what that run actually planned from.
    """
    artifact = build_artifact(
        args.runB,
        runs_dir=runs_dir,
        project_root=project_root,
        repos=repos,
        load_spec=load_spec,
        baseline_run_id=args.runA,
    )
    print(render_diff(artifact))
