"""Fail-closed autonomous stand eligibility and deterministic git-history ranking."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from dastlib import kernel as kernel_mod
from dastlib.domain.stand_models import StandCandidate, StandEligibilityPolicy
from dastlib.integration_contract import DastTrigger, DastTriggerResolution, DastTriggerType


class GitRelation(StrEnum):
    EXACT = "exact"
    ANCESTOR = "ancestor"
    DESCENDANT = "descendant"
    DIVERGENT = "divergent"
    UNRESOLVED = "unresolved"


class CandidateExclusionCode(StrEnum):
    NO_ELIGIBLE_STAND = "NO_ELIGIBLE_STAND"
    MISSING_SAFETY_LABEL = "MISSING_SAFETY_LABEL"
    EXPLICITLY_DENIED = "EXPLICITLY_DENIED"
    OTHER_STAND_REQUESTED = "OTHER_STAND_REQUESTED"
    REPOSITORY_MISMATCH = "REPOSITORY_MISMATCH"
    COMMIT_RESOLUTION_FAILED = "COMMIT_RESOLUTION_FAILED"
    DESCENDANT = "DESCENDANT"
    DIVERGENT = "DIVERGENT"
    UNRESOLVED_COMMIT = "UNRESOLVED_COMMIT"


@dataclass(frozen=True, slots=True)
class CandidateExclusion:
    stand_id: str
    code: CandidateExclusionCode
    detail: str

    def to_wire(self) -> dict[str, str]:
        """Why one stand lost, as the run record, the CLI and a refusal all report it."""
        return {"stand_id": self.stand_id, "code": self.code.value, "detail": self.detail}


def exclusions_to_wire(exclusions) -> list[dict[str, str]]:
    """The per-stand reasons a resolution rejected, in ranking order."""
    return [row.to_wire() for row in exclusions or ()]


@dataclass(frozen=True, slots=True)
class RankedStand:
    candidate: StandCandidate
    relation: GitRelation
    #: Commits between the candidate and the trigger, None when the two only share history.
    distance: int | None


class SelectionRule(StrEnum):
    """Which rule chose a run's stand: ancestry against the triggering ref, or the spec's own priority."""

    GIT_ANCESTRY = "git-ancestry"
    DECLARED_PRIORITY = "declared-priority"


@dataclass(frozen=True, slots=True)
class StandSelection:
    winner: StandCandidate
    relation: GitRelation | None
    distance: int | None
    exclusions: tuple[CandidateExclusion, ...]
    trigger_resolution: DastTriggerResolution | None = None
    #: Which relaxation admitted this winner, or "" when it ranked at or behind the trigger.
    fallback: str = ""
    rule: SelectionRule = SelectionRule.GIT_ANCESTRY

    def to_wire(self) -> dict[str, object]:
        return {
            "stand_id": self.winner.stand_id,
            "relation": self.relation.value if self.relation else None,
            "distance": self.distance,
            "fallback": self.fallback,
            "rule": self.rule.value,
        }

    def drift(self, candidates, *, moment) -> str:
        """Why the winner no longer stands among the target's current `candidates`, or `""` when it does.

        The winner drifted when it left the inventory or now holds other deployed commits than it was
        selected for. The one statement of both the rule and its wording, asked before launch and after
        the scan; `moment` says which.
        """
        current = next((row for row in candidates if row.stand_id == self.winner.stand_id), None)
        if current is not None and current.source_commits == self.winner.source_commits:
            return ""
        return f"the selected stand left the target's inventory or changed its deployed commits {moment}"

    @classmethod
    def from_wire(cls, record, *, source_commits, trigger_resolution=None) -> StandSelection:
        """The selection a `to_wire` record states. The record names its winner by id only, so the
        commits the winner was selected for and the trigger resolution come from the caller, and the
        exclusions, which the record does not carry, read back empty. Raises `KeyError` or `ValueError`
        for a record that is not one `to_wire` wrote."""
        return cls(
            winner=StandCandidate(stand_id=str(record["stand_id"]), source_commits=dict(source_commits)),
            relation=GitRelation(record["relation"]) if record.get("relation") else None,
            distance=record.get("distance"),
            exclusions=(),
            trigger_resolution=trigger_resolution,
            fallback=record.get("fallback") or "",
            rule=SelectionRule(record.get("rule") or SelectionRule.GIT_ANCESTRY),
        )


#: The keys `StandSelection.to_wire` produces; a reader of a recorded selection projects exactly them.
SELECTION_WIRE_KEYS = ("stand_id", "relation", "distance", "fallback", "rule")


def ranked_selection(record) -> dict[str, object]:
    """A recorded selection projected to `SELECTION_WIRE_KEYS`, or `{}` when it states a mode rather
    than a ranking. The projection is what lets a consumer merge it over its own facts."""
    if not isinstance(record, dict) or not record.get("stand_id"):
        return {}
    return {key: record[key] for key in SELECTION_WIRE_KEYS if key in record}


class StandSelectionError(RuntimeError):
    def __init__(self, code: CandidateExclusionCode, exclusions: tuple[CandidateExclusion, ...]):
        super().__init__(code.value)
        self.code = code
        self.exclusions = exclusions


class GitHistory(Protocol):
    def resolve_trigger(self, trigger: DastTrigger, *, resolved_at: str) -> DastTriggerResolution | None: ...

    def relation(
        self, repository_key: str, candidate_commit: str, trigger_commit: str
    ) -> tuple[GitRelation, int | None]: ...

    def default_branch(self, repository_key: str) -> str: ...

    def committed_at(self, repository_key: str, commit: str) -> int | None: ...


def _eligible(candidate: StandCandidate, policy: StandEligibilityPolicy) -> CandidateExclusion | None:
    if policy.stand_id and candidate.stand_id != policy.stand_id:
        return CandidateExclusion(
            stand_id=candidate.stand_id,
            code=CandidateExclusionCode.OTHER_STAND_REQUESTED,
            detail=f"the run was asked for on {policy.stand_id}",
        )
    for label, denied_values in policy.denied_labels.items():
        if candidate.labels.get(label) in denied_values:
            return CandidateExclusion(
                stand_id=candidate.stand_id,
                code=CandidateExclusionCode.EXPLICITLY_DENIED,
                detail=f"label {label} is explicitly denied",
            )
    for label, expected in policy.required_labels.items():
        if candidate.labels.get(label) != expected:
            return CandidateExclusion(
                stand_id=candidate.stand_id,
                code=CandidateExclusionCode.MISSING_SAFETY_LABEL,
                detail=f"required label {label}={expected} is missing",
            )
    return None


def filter_eligible_stands(candidates, policy):
    """Apply safety policy without touching deployed-commit or git-history services."""
    eligible = []
    exclusions = []
    for candidate in sorted(candidates, key=lambda value: value.stand_id):
        exclusion = _eligible(candidate, policy)
        if exclusion:
            exclusions.append(exclusion)
        else:
            eligible.append(candidate)
    return eligible, tuple(exclusions)


#: The one relaxation of "at or behind the requested ref", recorded as `StandSelection.fallback`.
DEFAULT_BRANCH_FRESHEST = "default-branch-freshest"

#: Relations proving a candidate shares the trigger's history without being at or behind it.
_SHARED_HISTORY = frozenset({GitRelation.DESCENDANT, GitRelation.DIVERGENT})

_EXCLUSION_FOR_RELATION = {
    GitRelation.DESCENDANT: CandidateExclusionCode.DESCENDANT,
    GitRelation.DIVERGENT: CandidateExclusionCode.DIVERGENT,
    GitRelation.UNRESOLVED: CandidateExclusionCode.UNRESOLVED_COMMIT,
}


def _names_default_branch(trigger: DastTrigger, history: GitHistory) -> bool:
    """Whether the trigger names the mirror's own default branch — a moving mainline head, which any
    deployment cut off it still answers — rather than one exact version."""
    if trigger.type != DastTriggerType.GIT_BRANCH:
        return False
    default = history.default_branch(trigger.repository_key)
    return bool(default) and default == trigger.ref


def _freshest(shared: list[RankedStand], trigger: DastTrigger, history: GitHistory) -> RankedStand:
    """The most recently committed candidate, deterministic when a commit date cannot be read."""
    def rank(item: RankedStand):
        committed = history.committed_at(
            trigger.repository_key, item.candidate.commit_for(trigger.repository_key)
        )
        return (-(committed or 0), item.candidate.priority, item.candidate.stand_id)

    return sorted(shared, key=rank)[0]


def select_declared_stand(*, candidates: list[StandCandidate], eligibility: StandEligibilityPolicy) -> StandSelection:
    """The eligible stand the spec ranks first, for a run no commit caused: lowest priority, then id."""
    safe_candidates, exclusions = filter_eligible_stands(candidates, eligibility)
    if not safe_candidates:
        raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, tuple(exclusions))
    winner = min(safe_candidates, key=lambda candidate: (candidate.priority, candidate.stand_id))
    return StandSelection(
        winner=winner, relation=None, distance=None, exclusions=tuple(exclusions),
        rule=SelectionRule.DECLARED_PRIORITY,
    )


def select_nearest_eligible_stand(
    *,
    candidates: list[StandCandidate],
    trigger: DastTrigger,
    eligibility: StandEligibilityPolicy,
    history: GitHistory,
    resolved_at: str | None = None,
) -> StandSelection:
    exclusions: list[CandidateExclusion] = []
    ranked: list[RankedStand] = []
    shared: list[RankedStand] = []
    safe_candidates, safety_exclusions = filter_eligible_stands(candidates, eligibility)
    exclusions.extend(safety_exclusions)
    if not safe_candidates:
        raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, tuple(exclusions))
    resolution = history.resolve_trigger(
        trigger,
        resolved_at=resolved_at or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    if resolution is None:
        exclusions.extend(
            CandidateExclusion(
                candidate.stand_id,
                CandidateExclusionCode.COMMIT_RESOLUTION_FAILED,
                "trigger ref could not be resolved by the target-owned repository",
            )
            for candidate in safe_candidates
        )
        raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, tuple(exclusions))
    for candidate in safe_candidates:
        # A candidate answers for the repositories its commit map carries, and is excluded for
        # any other.
        candidate_commit = candidate.commit_for(trigger.repository_key)
        if not candidate_commit:
            exclusions.append(CandidateExclusion(
                candidate.stand_id,
                CandidateExclusionCode.REPOSITORY_MISMATCH,
                f"no commit was read from this stand for repository {trigger.repository_key!r}",
            ))
            continue
        relation, distance = history.relation(
            trigger.repository_key,
            candidate_commit,
            resolution.resolved_commit,
        )
        if relation in {GitRelation.EXACT, GitRelation.ANCESTOR} and distance is not None:
            ranked.append(RankedStand(candidate, relation, distance))
            continue
        if relation in _SHARED_HISTORY:
            shared.append(RankedStand(candidate, relation, None))
        code = _EXCLUSION_FOR_RELATION[relation]
        exclusions.append(CandidateExclusion(candidate.stand_id, code, f"git relation is {relation.value}"))

    fallback = ""
    if ranked:
        ranked.sort(
            key=lambda item: (
                0 if item.relation == GitRelation.EXACT else 1,
                item.distance,
                item.candidate.priority,
                item.candidate.stand_id,
            )
        )
        winner = ranked[0]
    elif shared and _names_default_branch(trigger, history):
        # Nothing runs at or behind the mainline head, so the request is answered by the freshest
        # deployment that shares its history. The winner keeps no exclusion row: it was tested.
        winner = _freshest(shared, trigger, history)
        fallback = DEFAULT_BRANCH_FRESHEST
        exclusions = [row for row in exclusions if row.stand_id != winner.candidate.stand_id]
    else:
        raise StandSelectionError(CandidateExclusionCode.NO_ELIGIBLE_STAND, tuple(exclusions))
    return StandSelection(
        winner=winner.candidate,
        relation=winner.relation,
        distance=winner.distance,
        exclusions=tuple(exclusions),
        trigger_resolution=resolution,
        fallback=fallback,
    )


class LocalGitHistory:
    """Git ancestry service restricted to operator-configured local mirrors."""

    def __init__(self, repositories: dict[str, Path], *,
                 timeout_seconds: int = kernel_mod.HANG_BACKSTOP_SECONDS):
        self._repositories = {key: Path(value).resolve() for key, value in repositories.items()}
        self._timeout_seconds = timeout_seconds

    def _run(self, repository_key: str, *args: str) -> subprocess.CompletedProcess[str] | None:
        repository = self._repositories.get(repository_key)
        if repository is None or not (repository / ".git").exists():
            return None
        try:
            return subprocess.run(
                ["git", "-C", str(repository), *args],
                capture_output=True,
                text=True,
                timeout=self._timeout_seconds,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None

    def resolve_trigger(self, trigger: DastTrigger, *, resolved_at: str) -> DastTriggerResolution | None:
        if trigger.type == DastTriggerType.GIT_HASH:
            result = self._run(trigger.repository_key, "cat-file", "-e", f"{trigger.ref}^{{commit}}")
            resolved_commit = trigger.ref if result and result.returncode == 0 else None
        elif trigger.type == DastTriggerType.GIT_TAG:
            # `^{commit}` dereferences an annotated tag to the commit it points at (and is a no-op
            # for a lightweight tag). A tag must resolve in exactly one namespace to be unambiguous.
            resolved = set()
            result = self._run(trigger.repository_key, "rev-parse", "--verify", f"refs/tags/{trigger.ref}^{{commit}}")
            if result and result.returncode == 0 and len(result.stdout.strip()) == 40:
                resolved.add(result.stdout.strip().lower())
            resolved_commit = resolved.pop() if len(resolved) == 1 else None
        else:
            # Prefer the canonical remote-tracking ref (origin/<branch>): it reflects the commit the
            # branch actually points at upstream / on the deployed build. Fall back to
            # refs/heads/<branch> for a bare mirror (where refs live under heads). A divergent local
            # working branch never overrides origin — otherwise a stale local checkout would reject
            # an otherwise-valid branch trigger.
            resolved_commit = None
            for ref_name in (f"refs/remotes/origin/{trigger.ref}", f"refs/heads/{trigger.ref}"):
                result = self._run(trigger.repository_key, "rev-parse", "--verify", f"{ref_name}^{{commit}}")
                if result and result.returncode == 0 and len(result.stdout.strip()) == 40:
                    resolved_commit = result.stdout.strip().lower()
                    break
        if resolved_commit is None:
            return None
        return DastTriggerResolution(
            type=trigger.type,
            ref=trigger.ref,
            resolved_commit=resolved_commit,
            resolved_at=resolved_at,
        )

    def default_branch(self, repository_key: str) -> str:
        """The mirror's default branch from `refs/remotes/origin/HEAD`, empty when it holds no such
        ref. Writing that ref belongs to `stand_resolution.freshen_mirror`: this class stays local."""
        result = self._run(repository_key, "symbolic-ref", "--short", "refs/remotes/origin/HEAD")
        if not result or result.returncode:
            return ""
        return result.stdout.strip().removeprefix("origin/")

    def committed_at(self, repository_key: str, commit: str) -> int | None:
        """The commit's own commit date as a unix timestamp, or None when the mirror cannot resolve it."""
        result = self._run(repository_key, "log", "-1", "--format=%ct", f"{commit}^{{commit}}")
        if not result or result.returncode:
            return None
        stamp = result.stdout.strip()
        return int(stamp) if stamp.isdigit() else None

    def relation(
        self, repository_key: str, candidate_commit: str, trigger_commit: str
    ) -> tuple[GitRelation, int | None]:
        if candidate_commit == trigger_commit:
            exists = self._run(repository_key, "cat-file", "-e", f"{trigger_commit}^{{commit}}")
            return (GitRelation.EXACT, 0) if exists and exists.returncode == 0 else (GitRelation.UNRESOLVED, None)
        candidate_exists = self._run(repository_key, "cat-file", "-e", f"{candidate_commit}^{{commit}}")
        trigger_exists = self._run(repository_key, "cat-file", "-e", f"{trigger_commit}^{{commit}}")
        if not candidate_exists or not trigger_exists or candidate_exists.returncode or trigger_exists.returncode:
            return GitRelation.UNRESOLVED, None
        ancestor = self._run(repository_key, "merge-base", "--is-ancestor", candidate_commit, trigger_commit)
        if ancestor and ancestor.returncode == 0:
            distance = self._run(repository_key, "rev-list", "--count", f"{candidate_commit}..{trigger_commit}")
            if distance and distance.returncode == 0 and distance.stdout.strip().isdigit():
                return GitRelation.ANCESTOR, int(distance.stdout.strip())
            return GitRelation.UNRESOLVED, None
        descendant = self._run(repository_key, "merge-base", "--is-ancestor", trigger_commit, candidate_commit)
        if descendant and descendant.returncode == 0:
            return GitRelation.DESCENDANT, None
        merge_base = self._run(repository_key, "merge-base", candidate_commit, trigger_commit)
        if merge_base and merge_base.returncode == 0:
            return (GitRelation.DIVERGENT, None)
        return (GitRelation.UNRESOLVED, None)
