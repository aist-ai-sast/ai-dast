import os
import random
import subprocess

from dastlib import stand_resolution as stand_resolution_mod
from dastlib.integration_contract import DastTrigger, DastTriggerResolution
from dastlib.stand_selection import (
    SELECTION_WIRE_KEYS,
    CandidateExclusionCode,
    GitRelation,
    LocalGitHistory,
    StandCandidate,
    StandEligibilityPolicy,
    StandSelection,
    StandSelectionError,
    ranked_selection,
    select_nearest_eligible_stand,
)

TRIGGER_SHA = "f" * 40


class _History:
    def __init__(self, relations, *, default_branch="main", commit_dates=None):
        self.relations = relations
        self.default = default_branch
        self.commit_dates = commit_dates or {}
        self.calls = []

    def resolve_trigger(self, trigger, *, resolved_at):
        return DastTriggerResolution(trigger.type, trigger.ref, TRIGGER_SHA, resolved_at)

    def relation(self, repository_key, candidate_commit, trigger_commit):
        self.calls.append((repository_key, candidate_commit, trigger_commit))
        return self.relations[candidate_commit]

    def default_branch(self, repository_key):
        return self.default

    def committed_at(self, repository_key, commit):
        return self.commit_dates.get(commit)


def _candidate(stand_id, commit, *, labels=None, priority=100):
    return StandCandidate(
        stand_id=stand_id,
        source_commits={"acme-backend": commit},
        labels=labels or {"autonomous": "approved", "ownership": "shared"},
        priority=priority,
    )


def test_safety_filter_runs_before_history_resolution_and_fails_closed():
    unsafe = _candidate("dev-personal", "a" * 40, labels={"ownership": "personal"})
    safe = _candidate("qa-shared", "b" * 40)
    history = _History({"b" * 40: (GitRelation.ANCESTOR, 2)})

    result = select_nearest_eligible_stand(
        candidates=[unsafe, safe],
        trigger=DastTrigger("acme-backend", "GIT_BRANCH", "main"),
        eligibility=StandEligibilityPolicy(
            required_labels={"autonomous": "approved", "ownership": "shared"},
            denied_labels={"ownership": {"personal", "developer"}},
        ),
        history=history,
    )

    assert result.winner.stand_id == "qa-shared"
    assert [call[1] for call in history.calls] == ["b" * 40]
    assert result.exclusions[0].code == CandidateExclusionCode.EXPLICITLY_DENIED


def test_selector_prefers_exact_then_nearest_ancestor_and_is_order_independent():
    candidates = [
        _candidate("qa-far", "a" * 40),
        _candidate("qa-near", "b" * 40),
        _candidate("qa-exact-z", TRIGGER_SHA, priority=20),
        _candidate("qa-exact-a", "e" * 40, priority=10),
    ]
    relations = {
        "a" * 40: (GitRelation.ANCESTOR, 7),
        "b" * 40: (GitRelation.ANCESTOR, 1),
        TRIGGER_SHA: (GitRelation.EXACT, 0),
        "e" * 40: (GitRelation.EXACT, 0),
    }
    winners = set()
    for seed in range(20):
        shuffled = list(candidates)
        random.Random(seed).shuffle(shuffled)
        selected = select_nearest_eligible_stand(
            candidates=shuffled,
            trigger=DastTrigger("acme-backend", "GIT_HASH", TRIGGER_SHA),
            eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
            history=_History(relations),
        )
        winners.add(selected.winner.stand_id)
    assert winners == {"qa-exact-a"}


def test_descendant_divergent_and_unresolved_are_never_selected():
    candidates = [
        _candidate("newer", "a" * 40),
        _candidate("other-branch", "b" * 40),
        _candidate("missing", "c" * 40),
    ]
    history = _History(
        {
            "a" * 40: (GitRelation.DESCENDANT, None),
            "b" * 40: (GitRelation.DIVERGENT, None),
            "c" * 40: (GitRelation.UNRESOLVED, None),
        }
    )

    try:
        select_nearest_eligible_stand(
            candidates=candidates,
            trigger=DastTrigger("acme-backend", "GIT_HASH", TRIGGER_SHA),
            eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
            history=history,
        )
    except StandSelectionError as exc:
        assert exc.code == CandidateExclusionCode.NO_ELIGIBLE_STAND
        assert {item.code for item in exc.exclusions} == {
            CandidateExclusionCode.DESCENDANT,
            CandidateExclusionCode.DIVERGENT,
            CandidateExclusionCode.UNRESOLVED_COMMIT,
        }
    else:
        raise AssertionError("unsafe git relations must not select a stand")


def test_default_branch_trigger_scans_the_freshest_stand_that_shares_the_ref_history():
    """A mainline trigger asks for what is deployed now, so a release-branch stand answers it."""
    candidates = [
        _candidate("release-old", "a" * 40),
        _candidate("release-new", "b" * 40),
        _candidate("missing", "c" * 40),
    ]
    history = _History(
        {
            "a" * 40: (GitRelation.DIVERGENT, None),
            "b" * 40: (GitRelation.DIVERGENT, None),
            "c" * 40: (GitRelation.UNRESOLVED, None),
        },
        default_branch="develop",
        commit_dates={"a" * 40: 1_700_000_000, "b" * 40: 1_800_000_000},
    )

    selected = select_nearest_eligible_stand(
        candidates=candidates,
        trigger=DastTrigger("acme-backend", "GIT_BRANCH", "develop"),
        eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
        history=history,
    )

    assert selected.winner.stand_id == "release-new"
    assert selected.relation == GitRelation.DIVERGENT
    assert selected.fallback == "default-branch-freshest"
    assert selected.to_wire()["fallback"] == "default-branch-freshest"
    # The stand that was tested carries no exclusion; the ones that lost still explain themselves.
    assert {row.stand_id: row.code for row in selected.exclusions} == {
        "release-old": CandidateExclusionCode.DIVERGENT,
        "missing": CandidateExclusionCode.UNRESOLVED_COMMIT,
    }


def test_a_stand_deployed_ahead_of_the_mainline_head_also_answers_a_default_branch_trigger():
    """The other half of the relaxation: a stand ahead of the ref is tested, not refused.

    A deployed merge the mirror's default branch has not caught up with is a routine estate state, and
    it is the admission where the tested build carries commits the trigger never named — so it owes
    its own evidence.
    """
    history = _History(
        {"a" * 40: (GitRelation.DESCENDANT, None)},
        default_branch="develop",
        commit_dates={"a" * 40: 1_800_000_000},
    )

    selected = select_nearest_eligible_stand(
        candidates=[_candidate("ahead", "a" * 40)],
        trigger=DastTrigger("acme-backend", "GIT_BRANCH", "develop"),
        eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
        history=history,
    )

    assert selected.winner.stand_id == "ahead"
    assert selected.relation == GitRelation.DESCENDANT
    assert selected.fallback == "default-branch-freshest"
    assert selected.exclusions == ()


def test_the_newest_commit_wins_across_both_shared_history_relations():
    """A stand ahead of the ref and one on a release line compete on commit date alone."""
    candidates = [_candidate("ahead", "a" * 40), _candidate("release", "b" * 40)]
    relations = {"a" * 40: (GitRelation.DESCENDANT, None), "b" * 40: (GitRelation.DIVERGENT, None)}
    trigger = DastTrigger("acme-backend", "GIT_BRANCH", "develop")
    eligibility = StandEligibilityPolicy(required_labels={"autonomous": "approved"})

    newer_release = select_nearest_eligible_stand(
        candidates=candidates,
        trigger=trigger,
        eligibility=eligibility,
        history=_History(
            relations,
            default_branch="develop",
            commit_dates={"a" * 40: 1_700_000_000, "b" * 40: 1_800_000_000},
        ),
    )
    newer_ahead = select_nearest_eligible_stand(
        candidates=candidates,
        trigger=trigger,
        eligibility=eligibility,
        history=_History(
            relations,
            default_branch="develop",
            commit_dates={"a" * 40: 1_800_000_000, "b" * 40: 1_700_000_000},
        ),
    )

    assert newer_release.winner.stand_id == "release"
    assert newer_ahead.winner.stand_id == "ahead"


def test_the_fallback_stays_deterministic_when_no_commit_date_can_be_read():
    """With the dates unreadable the winner is still one specific stand, by priority then id.

    Two candidates share the winning priority, so the id decides — which is the tie-break that runs in
    production, where every live candidate carries the same priority.
    """
    candidates = [
        _candidate("zulu", "a" * 40, priority=100),
        _candidate("mercury", "b" * 40, priority=10),
        _candidate("alpha", "c" * 40, priority=10),
    ]
    relations = {commit * 40: (GitRelation.DIVERGENT, None) for commit in "abc"}

    winners = set()
    for seed in range(10):
        shuffled = list(candidates)
        random.Random(seed).shuffle(shuffled)
        selected = select_nearest_eligible_stand(
            candidates=shuffled,
            trigger=DastTrigger("acme-backend", "GIT_BRANCH", "develop"),
            eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
            history=_History(relations, default_branch="develop", commit_dates={}),
        )
        winners.add(selected.winner.stand_id)

    assert winners == {"alpha"}


def test_a_stand_at_or_behind_the_default_branch_wins_over_a_shared_history_stand():
    candidates = [_candidate("behind", "a" * 40), _candidate("release", "b" * 40)]
    history = _History(
        {"a" * 40: (GitRelation.ANCESTOR, 5), "b" * 40: (GitRelation.DIVERGENT, None)},
        default_branch="develop",
        commit_dates={"b" * 40: 1_800_000_000},
    )

    selected = select_nearest_eligible_stand(
        candidates=candidates,
        trigger=DastTrigger("acme-backend", "GIT_BRANCH", "develop"),
        eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
        history=history,
    )

    assert selected.winner.stand_id == "behind"
    assert selected.fallback == ""


def test_only_a_default_branch_trigger_relaxes_the_ranking():
    """A tag, a commit or a topic branch names one version, and nothing else answers for it."""
    for trigger in (
        DastTrigger("acme-backend", "GIT_TAG", "26.2.0"),
        DastTrigger("acme-backend", "GIT_HASH", TRIGGER_SHA),
        DastTrigger("acme-backend", "GIT_BRANCH", "feature/x"),
    ):
        history = _History(
            {"b" * 40: (GitRelation.DIVERGENT, None)},
            default_branch="develop",
            commit_dates={"b" * 40: 1_800_000_000},
        )
        try:
            select_nearest_eligible_stand(
                candidates=[_candidate("release", "b" * 40)],
                trigger=trigger,
                eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
                history=history,
            )
        except StandSelectionError as exc:
            assert exc.code == CandidateExclusionCode.NO_ELIGIBLE_STAND
        else:
            raise AssertionError(f"{trigger.type} must not admit a divergent stand")


def test_the_relaxation_admits_neither_an_unknown_commit_nor_an_unapproved_stand():
    eligibility = StandEligibilityPolicy(required_labels={"autonomous": "approved"})
    trigger = DastTrigger("acme-backend", "GIT_BRANCH", "develop")
    cases = (
        (
            _candidate("missing", "c" * 40),
            _History({"c" * 40: (GitRelation.UNRESOLVED, None)}, default_branch="develop"),
            CandidateExclusionCode.UNRESOLVED_COMMIT,
        ),
        (
            _candidate("unapproved", "b" * 40, labels={"autonomous": "denied"}),
            _History({"b" * 40: (GitRelation.DIVERGENT, None)}, default_branch="develop"),
            CandidateExclusionCode.MISSING_SAFETY_LABEL,
        ),
    )
    for candidate, history, expected in cases:
        try:
            select_nearest_eligible_stand(
                candidates=[candidate],
                trigger=trigger,
                eligibility=eligibility,
                history=history,
            )
        except StandSelectionError as exc:
            assert exc.code == CandidateExclusionCode.NO_ELIGIBLE_STAND
            assert {row.code for row in exc.exclusions} == {expected}
        else:
            raise AssertionError(f"{candidate.stand_id} must not be selected")


def test_local_git_history_distinguishes_exact_ancestor_descendant_divergent_and_missing(tmp_path):
    repository = tmp_path / "app"
    repository.mkdir()

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(repository), *args],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Contract Test")
    (repository / "file.txt").write_text("base\n", encoding="utf-8")
    git("add", "file.txt")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")
    (repository / "file.txt").write_text("main\n", encoding="utf-8")
    git("commit", "-q", "-am", "main")
    main = git("rev-parse", "HEAD")
    git("checkout", "-q", "-b", "other", base)
    (repository / "other.txt").write_text("other\n", encoding="utf-8")
    git("add", "other.txt")
    git("commit", "-q", "-m", "other")
    other = git("rev-parse", "HEAD")

    history = LocalGitHistory({"app": repository})
    hash_resolution = history.resolve_trigger(
        DastTrigger("app", "GIT_HASH", main),
        resolved_at="2026-07-25T00:00:00Z",
    )
    branch_resolution = history.resolve_trigger(
        DastTrigger("app", "GIT_BRANCH", "other"),
        resolved_at="2026-07-25T00:00:00Z",
    )
    assert hash_resolution.resolved_commit == main
    assert branch_resolution.resolved_commit == other
    assert history.relation("app", main, main) == (GitRelation.EXACT, 0)
    assert history.relation("app", base, main) == (GitRelation.ANCESTOR, 1)
    assert history.relation("app", main, base) == (GitRelation.DESCENDANT, None)
    assert history.relation("app", other, main) == (GitRelation.DIVERGENT, None)
    assert history.relation("app", "0" * 40, main) == (GitRelation.UNRESOLVED, None)


def _release_line_repository(tmp_path):
    """A real mirror whose release branch diverged from the default branch — the estate's own shape.

    Returns the mirror path and the two commits: the default branch's tip and the release branch's,
    each with a fixed commit date so ranking is observable.
    """
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "develop", str(origin)], check=True)
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", str(origin), str(work)], check=True)

    def git(*args, when=""):
        env = {**os.environ, "GIT_COMMITTER_DATE": when, "GIT_AUTHOR_DATE": when} if when else None
        return subprocess.run(
            ["git", "-C", str(work), *args], check=True, capture_output=True, text=True, env=env,
        ).stdout.strip()

    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Contract Test")
    (work / "f.txt").write_text("base\n", encoding="utf-8")
    git("add", "f.txt")
    git("commit", "-q", "-m", "base", when="1700000000 +0000")
    fork_point = git("rev-parse", "HEAD")
    (work / "f.txt").write_text("mainline\n", encoding="utf-8")
    git("commit", "-q", "-am", "mainline", when="1750000000 +0000")
    develop_tip = git("rev-parse", "HEAD")
    git("checkout", "-q", "-b", "release-1", fork_point)
    (work / "r.txt").write_text("release\n", encoding="utf-8")
    git("add", "r.txt")
    git("commit", "-q", "-m", "release", when="1800000000 +0000")
    release_tip = git("rev-parse", "HEAD")
    git("push", "-q", "origin", "develop", "release-1")
    mirror = tmp_path / "mirror"
    subprocess.run(["git", "clone", "-q", str(origin), str(mirror)], check=True)
    return mirror, develop_tip, release_tip


def test_local_git_history_reads_the_default_branch_and_commit_dates(tmp_path):
    """The two git facts the fallback tier ranks on, against a real clone."""
    mirror, _develop_tip, release_tip = _release_line_repository(tmp_path)

    history = LocalGitHistory({"app": mirror})
    assert history.default_branch("app") == "develop"
    assert history.committed_at("app", release_tip) == 1800000000
    assert history.committed_at("app", "0" * 40) is None

    # `origin/HEAD` is written by clone alone and this class never asks the remote for it, so a mirror
    # lacking the ref answers empty — which is what turns the relaxation off rather than guessing.
    subprocess.run(
        ["git", "-C", str(mirror), "symbolic-ref", "-d", "refs/remotes/origin/HEAD"], check=True
    )
    assert history.default_branch("app") == ""
    assert LocalGitHistory({"app": tmp_path / "absent"}).default_branch("app") == ""


def test_the_projected_key_set_is_the_one_the_producer_writes():
    """A field added to `to_wire` without being named in the tuple would travel nowhere."""
    selection = StandSelection(
        winner=StandCandidate(stand_id="qa", source_commits={"app": "a" * 40}),
        relation=GitRelation.EXACT,
        distance=0,
        exclusions=(),
    )

    assert set(selection.to_wire()) == set(SELECTION_WIRE_KEYS)
    assert ranked_selection(selection.to_wire()) == selection.to_wire()


def test_freshening_a_mirror_restores_the_default_branch_the_relaxation_reads(tmp_path):
    """A mirror without `origin/HEAD` is repaired on the host path, where the network is."""
    mirror, _develop_tip, _release_tip = _release_line_repository(tmp_path)
    subprocess.run(
        ["git", "-C", str(mirror), "symbolic-ref", "-d", "refs/remotes/origin/HEAD"], check=True
    )
    history = LocalGitHistory({"app": mirror})
    assert history.default_branch("app") == ""

    stand_resolution_mod.freshen_mirror(mirror)

    assert history.default_branch("app") == "develop"


def test_the_real_git_history_ranks_a_release_stand_for_a_default_branch_trigger(tmp_path):
    """The ranker and the git facts, composed — the estate case that this relaxation exists for.

    Ranking against a fake cannot catch a disagreement between the two about what a repository key is
    or what a relation means, and that disagreement would surface only when the relaxation is needed.
    """
    mirror, develop_tip, release_tip = _release_line_repository(tmp_path)
    history = LocalGitHistory({"app": mirror})

    selected = select_nearest_eligible_stand(
        candidates=[
            StandCandidate(
                stand_id="release-stand", source_commits={"app": release_tip},
                labels={"autonomous": "approved"},
            ),
        ],
        trigger=DastTrigger("app", "GIT_BRANCH", "develop"),
        eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
        history=history,
    )

    assert selected.trigger_resolution.resolved_commit == develop_tip
    assert selected.winner.stand_id == "release-stand"
    assert selected.relation == GitRelation.DIVERGENT
    assert selected.fallback == "default-branch-freshest"

    # The same estate, triggered by the release tag instead: one exact version, so no relaxation.
    subprocess.run(
        ["git", "-C", str(mirror), "tag", "release-1.0", release_tip], check=True
    )
    try:
        select_nearest_eligible_stand(
            candidates=[
                StandCandidate(
                    stand_id="release-stand", source_commits={"app": develop_tip},
                    labels={"autonomous": "approved"},
                ),
            ],
            trigger=DastTrigger("app", "GIT_TAG", "release-1.0"),
            eligibility=StandEligibilityPolicy(required_labels={"autonomous": "approved"}),
            history=history,
        )
    except StandSelectionError as exc:
        assert exc.code == CandidateExclusionCode.NO_ELIGIBLE_STAND
        assert [row.code for row in exc.exclusions] == [CandidateExclusionCode.DIVERGENT]
    else:
        raise AssertionError("a tag trigger must not admit a divergent stand")


def test_local_git_history_fails_closed_on_timeout_and_os_error(monkeypatch, tmp_path):
    repository = tmp_path / "app"
    (repository / ".git").mkdir(parents=True)
    history = LocalGitHistory({"app": repository}, timeout_seconds=1)
    trigger = DastTrigger("app", "GIT_HASH", TRIGGER_SHA)

    monkeypatch.setattr(
        "dastlib.stand_selection.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(subprocess.TimeoutExpired("git", 1)),
    )
    assert history.resolve_trigger(trigger, resolved_at="2026-07-25T00:00:00Z") is None
    assert history.relation("app", TRIGGER_SHA, TRIGGER_SHA) == (GitRelation.UNRESOLVED, None)

    monkeypatch.setattr(
        "dastlib.stand_selection.subprocess.run",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("git unavailable")),
    )
    assert history.resolve_trigger(trigger, resolved_at="2026-07-25T00:00:00Z") is None


def test_branch_resolution_skips_malformed_refs_and_prefers_origin(monkeypatch, tmp_path):
    repository = tmp_path / "app"
    (repository / ".git").mkdir(parents=True)
    history = LocalGitHistory({"app": repository})
    trigger = DastTrigger("app", "GIT_BRANCH", "main")

    # A ref that does not resolve to a full 40-char commit is skipped in both namespaces -> None.
    monkeypatch.setattr(
        history,
        "_run",
        lambda *args: subprocess.CompletedProcess(args, 0, stdout="short-sha\n", stderr=""),
    )
    assert history.resolve_trigger(trigger, resolved_at="2026-07-25T00:00:00Z") is None

    # origin/<branch> is authoritative: a divergent local refs/heads/<branch> never overrides it,
    # so a stale working checkout cannot reject an otherwise-valid branch trigger.
    results = iter(
        [
            subprocess.CompletedProcess([], 0, stdout=f"{'a' * 40}\n", stderr=""),  # refs/remotes/origin/main
            subprocess.CompletedProcess([], 0, stdout=f"{'b' * 40}\n", stderr=""),  # refs/heads/main (ignored)
        ]
    )
    monkeypatch.setattr(history, "_run", lambda *args: next(results))
    resolution = history.resolve_trigger(trigger, resolved_at="2026-07-25T00:00:00Z")
    assert resolution is not None
    assert resolution.resolved_commit == "a" * 40
