"""Resolve eligible target stands for a scan."""
from __future__ import annotations

from pathlib import Path

from dastlib import kernel as kernel_mod, layout as layout_mod, source_pin as source_pin_mod
from dastlib.domain.stand_models import StandCandidate
from dastlib.registry.spec_models import StandInventoryResolver
from dastlib.stand_selection import (
    CandidateExclusion,
    CandidateExclusionCode,
    LocalGitHistory,
    StandSelectionError,
    select_nearest_eligible_stand,
)


def _candidate_for_stand(spec, dynamic_cfg, stand_id, addresses, *, project_root, repos, token_file):
    """One stand's commit per repository, as a `(StandCandidate | None, refusals)` pair.

    Every declared pin entry is read against its asset's address on this stand. An entry that resolved
    no commit — refused, or answered nothing — is absent from the map and named in `refusals`, so a
    repository whose endpoint was unreachable is told apart from one the stand does not run. The
    candidate is None unless the configuration's own repository resolved.
    """
    if not addresses:
        return None, ()
    commits, refusals = {}, []
    for entry in spec.source_pin_entries():
        repository = entry.repo or ""
        if not repository:
            continue
        try:
            pin = source_pin_mod.resolve_source_pin(
                spec, addresses, project_root=project_root, repos=repos, token_file=token_file,
                checkout=False, repo=repository,
            )
        except source_pin_mod.SourcePinError as refusal:
            refusals.append(CandidateExclusion(
                stand_id, CandidateExclusionCode.COMMIT_RESOLUTION_FAILED,
                f"{repository}: {refusal}",
            ))
            continue
        if not pin.commit:
            refusals.append(CandidateExclusion(
                stand_id, CandidateExclusionCode.COMMIT_RESOLUTION_FAILED,
                f"{repository}: resolved no commit",
            ))
            continue
        commits[repository] = pin.commit
    repo_key = dynamic_cfg.commit_repo
    if not commits.get(repo_key):
        return None, tuple(refusals)
    return StandCandidate(
        stand_id=stand_id,
        source_commits=commits,
        labels=dict(dynamic_cfg.default_labels),
    ), tuple(refusals)


def freshen_mirror(repository_path):
    """Fetch a mirror and repair its `origin/HEAD`, the two facts the ranking reads. Fail-soft, and
    host-only: both reach the network."""
    from dastlib.run import snapshot_runtime as snapshot_runtime_mod

    kernel_mod.sh(["git", "-C", str(repository_path), "fetch", "--all", "--quiet"])
    snapshot_runtime_mod.repair_mirror_head(repository_path)


def _unread_stands(spec, dynamic_cfg, candidates):
    """Exclusion rows for declared stands that produced no candidate. Empty for `local-build`, whose
    one candidate answers for no declared stand."""
    if dynamic_cfg.resolver is StandInventoryResolver.LOCAL_BUILD:
        return ()
    resolved = {candidate.stand_id for candidate in candidates}
    return tuple(
        CandidateExclusion(
            stand_id, CandidateExclusionCode.COMMIT_RESOLUTION_FAILED,
            "deployed commit could not be read from the stand",
        )
        for stand_id in spec.scannable_stand_ids(dynamic_cfg.tier)
        if stand_id not in resolved
    )


def resolve_live_candidates(spec, dynamic_cfg, *, project_root, repos, token_file=""):
    """`(candidates, refusals)` for a dynamic-inventory target. No candidates = fail-closed.

    `dynamic_cfg` is `targets.integration_dynamic_config(spec)`. `token_file` (optional) provides a
    bearer for a version endpoint behind auth; the runner supplies it. The git-relation ranking
    picks the candidate nearest the trigger, so every declared stand that is currently deployed is
    returned rather than pre-selecting a "freshest" one. `refusals` names the declared pin entries
    no stand answered for, which a selection failure has to report.
    """
    if dynamic_cfg.resolver is not StandInventoryResolver.DEPLOYED_STANDS:
        # local-build has no deployed stand to enumerate; its single candidate is built in
        # resolve_stand_for_trigger.
        return [], ()
    candidates, refusals = [], []
    for stand in spec.scannable_stand_ids(dynamic_cfg.tier):
        candidate, unread = _candidate_for_stand(
            spec, dynamic_cfg, stand, spec.tier_addresses(dynamic_cfg.tier, stand),
            project_root=project_root, repos=repos, token_file=token_file,
        )
        refusals.extend(unread)
        if candidate is not None:
            candidates.append(candidate)
    return candidates, tuple(refusals)


def resolve_stand_for_trigger(
    spec, dynamic_cfg, eligibility, trigger, *, project_root, repos, token_file=""
):
    """Pick the live deployed stand that answers the requested version: the nearest at or behind the
    trigger ref, or — for a default-branch trigger with nothing at or behind it — the freshest stand
    sharing the ref's history. Raises StandSelectionError when neither rule leaves a candidate."""
    root = Path(project_root).resolve()
    repositories = {}
    for key, relative in (getattr(spec, "repos", None) or {}).items():
        try:
            candidate = Path(
                layout_mod.target_repo_dir(str(root), {str(key): str(relative)}, str(key))).resolve()
        except layout_mod.SourceLocationRefused:
            # A location outside the sources root is a spec defect. Dropped here rather than raised: this
            # function ranks stands, and its caller already fails closed with COMMIT_RESOLUTION_FAILED when a
            # repo the trigger needs is missing from the map.
            continue
        try:
            candidate.relative_to(root)
        except ValueError:
            continue
        repositories[str(key)] = candidate
    # resolve-stand runs BEFORE the scan, so the git ancestry check needs the trigger ref, the live
    # deployed commits and the mirror's own default branch present locally. A stale mirror would
    # otherwise fail resolution (COMMIT_RESOLUTION_FAILED) even though the stand is a valid match.
    for path in repositories.values():
        freshen_mirror(path)
    history = LocalGitHistory(repositories)

    if dynamic_cfg.resolver is StandInventoryResolver.LOCAL_BUILD:
        # No deployed stand to enumerate: the single local instance is BUILT from the requested ref,
        # so its "deployed commit" IS that ref. Resolve the ref (fail-closed if it is unknown to the
        # repo) and present one candidate the ranker matches EXACT. The scan session builds+launches
        # it (scenario-source-driven from-source flow).
        resolution = history.resolve_trigger(trigger, resolved_at=kernel_mod.now_utc_z())
        if resolution is None:
            raise StandSelectionError(CandidateExclusionCode.COMMIT_RESOLUTION_FAILED, ())
        commit = resolution.resolved_commit
        candidates = [
            StandCandidate(
                stand_id="local",
                source_commits={dynamic_cfg.commit_repo: commit},
                labels=dict(dynamic_cfg.default_labels),
            )
        ]
        unread_entries = ()
    else:
        candidates, unread_entries = resolve_live_candidates(
            spec, dynamic_cfg, project_root=project_root, repos=repos, token_file=token_file
        )

    try:
        return select_nearest_eligible_stand(
            candidates=candidates,
            trigger=trigger,
            eligibility=eligibility,
            history=history,
            resolved_at=kernel_mod.now_utc_z(),
        )
    except StandSelectionError as refusal:
        # A stand that produced no candidate is invisible to the ranker, and a pin entry that could
        # not be read leaves a candidate that looks complete, so both are named here or the refusal
        # names nothing at all.
        raise StandSelectionError(
            refusal.code,
            _unread_stands(spec, dynamic_cfg, candidates) + unread_entries + refusal.exclusions,
        ) from refusal
