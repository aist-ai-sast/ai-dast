"""Unit tests for host-side live stand resolution. The version endpoint is mocked; these assert
that the candidate pool is exactly the tier's DECLARED stands, that each one's deployed commit is
resolved live, and that the fail-closed paths hold.

The spec fixture is owned by this file (a synthetic target, real `TargetSpec`), so the tier-stand
accessor under test is the production one while no assertion depends on a product spec's contents.
"""

from types import SimpleNamespace

import pytest
from dastlib import (
    kernel as kernel_mod,
    source_pin as source_pin_mod,
    stand_resolution,
)
from dastlib.integration_contract import DastTrigger, DastTriggerResolution, DastTriggerType
from dastlib.registry.targets import IntegrationDynamicConfig, TargetSpec
from dastlib.stand_resolution import StandInventoryResolver
from dastlib.stand_selection import GitRelation, StandEligibilityPolicy, select_nearest_eligible_stand


def _spec(stands=("alpha", "beta")):
    return TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "repos": {"probe-repo": "probe-repo"},
            "assets": [{"id": "app"}],
            "source_pin": [{
                "method": "version-endpoint", "endpoint": "GET /probe/version", "repo": "probe-repo",
                "asset": "app",
            }],
            "environments": {
                "default_tier": "test",
                "test": {
                    "aws_profile": "probe-profile",
                    "stands": list(stands),
                    "addresses": {"app": "https://{stand}.example.test"},
                },
            },
        }
    )


@pytest.fixture(autouse=True)
def shell_calls(monkeypatch):
    """What these cases asked the shell to run, and nothing actually run.

    `stand_resolution` reaches the shell through `kernel.sh`, so a fake `ctx` carrying an `sh` attribute
    intercepts nothing — it lets these cases run `git fetch --all` against the hardcoded paths in the
    fixtures below, on whatever box the suite runs on. Two of them do reach that fetch (through
    `resolve_stand_for_trigger`) and ignore what it returns, which is why the stub answers rather than
    raising. Autouse, so a case added later cannot shell out by forgetting to stub.

    It records the commands rather than only answering, because the stub and a real call that failed both
    produce the empty string: a case asserting on the RESULT cannot tell an intercepted call from an escaped
    one, and a case asserting on this list can.
    """
    issued = []

    def record(cmd, cwd=None, timeout=60):
        issued.append(list(cmd))
        return ""

    monkeypatch.setattr(kernel_mod, "sh", record)
    return issued


def _locations():
    """Where the repositories are, as the resolver now takes them: arguments, not attributes on a ctx."""
    return {"project_root": "/tmp", "repos": {"probe-repo": "probe-repo"}}


def _eligibility():
    return StandEligibilityPolicy(required_labels={"env": "test"})


def _pin(commit, repo="probe-repo"):
    """What the pin resolver hands back for one repository on one stand."""
    return source_pin_mod.SourcePinResult(
        target="probe-target",
        repo=repo,
        commit=commit,
        method=source_pin_mod.SourcePinMethod.VERSION_ENDPOINT,
    )


def _cfg():
    return IntegrationDynamicConfig(
        tier="test",
        resolver=StandInventoryResolver.DEPLOYED_STANDS,
        commit_repo="probe-repo",
        default_labels={"env": "test"},
    )


def test_candidates_are_the_declared_stands_with_each_commit_resolved(monkeypatch):
    commits = {"https://alpha.example.test": "a" * 40, "https://beta.example.test": "b" * 40}
    monkeypatch.setattr(
        stand_resolution.source_pin_mod,
        "resolve_source_pin",
        lambda spec_, addresses, **kw: _pin(commits[addresses["app"]]),
    )
    out, _refusals = stand_resolution.resolve_live_candidates(_spec(), _cfg(), **_locations())
    assert [c.stand_id for c in out] == ["alpha", "beta"]
    assert out[0].commit_for("probe-repo") == "a" * 40
    assert out[0].source_commits == {"probe-repo": "a" * 40}
    assert out[0].labels == {"env": "test"}


def _two_component_spec():
    """A stand running two components, each its own asset publishing its own version endpoint."""
    return TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "repos": {"portal": "portal", "backend": "backend"},
            "assets": [{"id": "portal"}, {"id": "backend"}],
            "source_pin": [
                {
                    "method": "version-endpoint", "endpoint": "GET /static/version.txt", "repo": "portal",
                    "asset": "portal",
                },
                {
                    "method": "version-endpoint", "endpoint": "GET /build/version", "repo": "backend",
                    "asset": "backend",
                },
            ],
            "environments": {
                "default_tier": "test",
                "test": {
                    "stands": ["alpha"],
                    "addresses": {
                        "portal": "https://{stand}.example.test",
                        "backend": "https://api.{stand}.example.test",
                    },
                },
            },
        }
    )


def test_a_stand_running_two_components_is_selectable_by_either_component(monkeypatch):
    """Each declared pin is read against the stand's addresses, so a trigger on the second component's
    repository ranks that stand on that component's commit."""
    commits = {"portal": "a" * 40, "backend": "b" * 40}
    read = []

    def fake(spec_, addresses, *, repo="", **kw):
        read.append((repo, dict(addresses)))
        return _pin(commits[repo], repo=repo)

    monkeypatch.setattr(stand_resolution.source_pin_mod, "resolve_source_pin", fake)
    cfg = IntegrationDynamicConfig(
        tier="test", resolver=StandInventoryResolver.DEPLOYED_STANDS, commit_repo="portal",
        default_labels={"env": "test"},
    )

    candidates, _refusals = stand_resolution.resolve_live_candidates(
        _two_component_spec(), cfg, **_locations())

    assert [c.stand_id for c in candidates] == ["alpha"]
    assert candidates[0].source_commits == {"portal": "a" * 40, "backend": "b" * 40}
    stand_addresses = {"portal": "https://alpha.example.test", "backend": "https://api.alpha.example.test"}
    assert read == [("portal", stand_addresses), ("backend", stand_addresses)]

    class _History:
        def resolve_trigger(self, trigger, *, resolved_at):
            return DastTriggerResolution(trigger.type, trigger.ref, "b" * 40, resolved_at)

        def relation(self, repository_key, candidate_commit, trigger_commit):
            assert (repository_key, candidate_commit) == ("backend", "b" * 40)
            return (GitRelation.EXACT, 0)

        def default_branch(self, repository_key):
            return "main"

        def committed_at(self, repository_key, commit):
            return 0

    selection = select_nearest_eligible_stand(
        candidates=candidates,
        trigger=DastTrigger("backend", DastTriggerType.GIT_BRANCH, "main"),
        eligibility=_eligibility(),
        history=_History(),
    )

    assert selection.winner.stand_id == "alpha"


def test_a_deployed_stand_the_tier_does_not_declare_never_becomes_a_candidate(monkeypatch):
    # The bound on an unattended run: the pin resolver here succeeds for ANY address, so an undeclared
    # stand would be selectable if the pool were discovered instead of declared.
    monkeypatch.setattr(
        stand_resolution.source_pin_mod,
        "resolve_source_pin",
        lambda spec_, addresses, **kw: _pin("c" * 40),
    )
    out, _refusals = stand_resolution.resolve_live_candidates(
        _spec(stands=("alpha",)), _cfg(), **_locations())
    assert [c.stand_id for c in out] == ["alpha"]


def test_a_trigger_on_a_repository_no_stand_reported_is_refused_naming_that_repository(monkeypatch):
    """The fail-closed arm that makes the wider declared key set safe to advertise.

    The catalogue advertises every declared repository, so a trigger on one the stands report no
    commit for is admitted and must then lose HERE, naming itself. Without this arm the candidate
    ranks on an empty commit and is selected anyway.
    """
    monkeypatch.setattr(
        stand_resolution.source_pin_mod,
        "resolve_source_pin",
        lambda spec_, addresses, *, repo="", **kw: (
            _pin("a" * 40, repo=repo) if repo == "portal"
            else (_ for _ in ()).throw(source_pin_mod.SourcePinError("no endpoint"))
        ),
    )
    cfg = IntegrationDynamicConfig(
        tier="test", resolver=StandInventoryResolver.DEPLOYED_STANDS, commit_repo="portal",
        default_labels={"env": "test"},
    )
    candidates, _refusals = stand_resolution.resolve_live_candidates(
        _two_component_spec(), cfg, **_locations())
    assert candidates[0].source_commits == {"portal": "a" * 40}

    class _History:
        def resolve_trigger(self, trigger, *, resolved_at):
            return DastTriggerResolution(trigger.type, trigger.ref, "b" * 40, resolved_at)

        def relation(self, repository_key, candidate_commit, trigger_commit):
            raise AssertionError("a candidate with no commit for the trigger must never be ranked")

        def default_branch(self, repository_key):
            return "main"

        def committed_at(self, repository_key, commit):
            return 0

    with pytest.raises(stand_resolution.StandSelectionError) as refusal:
        select_nearest_eligible_stand(
            candidates=candidates,
            trigger=DastTrigger("backend", DastTriggerType.GIT_BRANCH, "main"),
            eligibility=_eligibility(),
            history=_History(),
        )

    mismatched = [
        row for row in refusal.value.exclusions
        if row.code is stand_resolution.CandidateExclusionCode.REPOSITORY_MISMATCH
    ]
    assert mismatched, refusal.value.exclusions
    assert all("backend" in row.detail for row in mismatched)


def test_a_pin_entry_that_could_not_be_read_is_named_rather_than_dropped(monkeypatch):
    """A secondary entry's refusal leaves a candidate that looks complete.

    Swallowing it makes an unreachable version endpoint indistinguishable from a stand that does not
    run that component, and the run is then attributed to a commit map missing a repository.
    """
    def fake(spec_, addresses, *, repo="", **kw):
        if repo == "backend":
            raise source_pin_mod.SourcePinError("could not GET /backend/version")
        return _pin("a" * 40, repo=repo)

    monkeypatch.setattr(stand_resolution.source_pin_mod, "resolve_source_pin", fake)
    cfg = IntegrationDynamicConfig(
        tier="test", resolver=StandInventoryResolver.DEPLOYED_STANDS, commit_repo="portal",
        default_labels={"env": "test"},
    )
    trigger = DastTrigger("backend", DastTriggerType.GIT_BRANCH, "main")

    with pytest.raises(stand_resolution.StandSelectionError) as refusal:
        stand_resolution.resolve_stand_for_trigger(
            _two_component_spec(), cfg, _eligibility(), trigger, **_locations())

    named = [row for row in refusal.value.exclusions if "backend" in row.detail]
    assert any("could not GET" in row.detail for row in named), refusal.value.exclusions


def test_a_refusal_names_the_stand_whose_deployed_commit_could_not_be_read(monkeypatch):
    """A dropped stand never reaches the ranker, so the refusal has to name it here or name nothing —
    leaving an operator unable to tell an unreadable stand from a target with no stands."""
    monkeypatch.setattr(
        stand_resolution.source_pin_mod,
        "resolve_source_pin",
        lambda *a, **k: (_ for _ in ()).throw(source_pin_mod.SourcePinError("could not GET version")),
    )
    trigger = DastTrigger("probe-repo", DastTriggerType.GIT_BRANCH, "main")

    with pytest.raises(stand_resolution.StandSelectionError) as refusal:
        stand_resolution.resolve_stand_for_trigger(
            _spec(), _cfg(), _eligibility(), trigger, **_locations())

    named = {(row.stand_id, row.code) for row in refusal.value.exclusions}
    assert named == {
        ("alpha", stand_resolution.CandidateExclusionCode.COMMIT_RESOLUTION_FAILED),
        ("beta", stand_resolution.CandidateExclusionCode.COMMIT_RESOLUTION_FAILED),
    }


def test_a_declared_stand_whose_commit_cannot_be_resolved_is_dropped(monkeypatch):
    def fake(spec_, addresses, **kw):
        if "beta" in addresses["app"]:
            raise source_pin_mod.SourcePinError("could not GET version")
        return _pin("d" * 40)

    monkeypatch.setattr(stand_resolution.source_pin_mod, "resolve_source_pin", fake)
    out, _refusals = stand_resolution.resolve_live_candidates(_spec(), _cfg(), **_locations())
    assert [c.stand_id for c in out] == ["alpha"]


def test_a_tier_with_one_fixed_host_yields_exactly_that_host(monkeypatch):
    # A target deployed at a single fixed endpoint has no stand rotation: the tier IS the stand, so
    # the pool is that one host and nothing else can be reached through this path.
    fixed = TargetSpec.from_mapping(
        {
            "name": "probe-target",
            "repos": {"probe-repo": "probe-repo"},
            "assets": [{"id": "app"}],
            "source_pin": [{
                "method": "version-endpoint", "endpoint": "GET /probe/version", "repo": "probe-repo",
                "asset": "app",
            }],
            "environments": {
                "default_tier": "live",
                "live": {"addresses": {"app": "https://only.example.test"}, "rules": "controlled-write"},
            },
        }
    )
    seen = []

    def fake(spec_, addresses, **kw):
        seen.append(addresses["app"])
        return _pin("f" * 40)

    monkeypatch.setattr(stand_resolution.source_pin_mod, "resolve_source_pin", fake)
    cfg = IntegrationDynamicConfig(
        tier="live",
        resolver=StandInventoryResolver.DEPLOYED_STANDS,
        commit_repo="probe-repo",
        default_labels={},
    )
    out, _refusals = stand_resolution.resolve_live_candidates(fixed, cfg, **_locations())
    assert [c.stand_id for c in out] == ["live"]
    assert seen == ["https://only.example.test"]


def test_a_tier_declaring_no_stands_is_fail_closed(monkeypatch):
    monkeypatch.setattr(
        stand_resolution.source_pin_mod,
        "resolve_source_pin",
        lambda *a, **k: _pin("e" * 40),
    )
    out, _refusals = stand_resolution.resolve_live_candidates(_spec(stands=()), _cfg(), **_locations())
    assert out == []


def test_local_build_presents_one_candidate_at_the_resolved_trigger_commit(monkeypatch):
    # local-build has no deployed stand to enumerate: the local instance is built from the requested
    # ref, so the single candidate's commit IS that ref (ranker then matches it EXACT).
    spec = SimpleNamespace(
        repos={"core": "core"},
        environments={},
        resolve_environment=lambda *a, **k: SimpleNamespace(host="https://127.0.0.1:7001"),
    )
    cfg = IntegrationDynamicConfig(
        tier="local",
        resolver=StandInventoryResolver.LOCAL_BUILD,
        commit_repo="core",
        default_labels={"autonomous": "approved"},
    )

    class _FakeHistory:
        def __init__(self, repos):
            pass

        def resolve_trigger(self, trigger, *, resolved_at):
            return SimpleNamespace(resolved_commit="a" * 40)

        def default_branch(self, repository_key):
            return ""

        def committed_at(self, repository_key, commit):
            return None

    monkeypatch.setattr(stand_resolution, "LocalGitHistory", _FakeHistory)
    captured = {}

    def fake_select(*, candidates, trigger, eligibility, history, resolved_at):
        captured["candidates"] = candidates
        return "SELECTION"

    monkeypatch.setattr(stand_resolution, "select_nearest_eligible_stand", fake_select)
    trigger = SimpleNamespace(repository_key="core", type="GIT_TAG", ref="release/1.0")
    out = stand_resolution.resolve_stand_for_trigger(spec, cfg, object(), trigger, **_locations())
    assert out == "SELECTION"
    assert len(captured["candidates"]) == 1
    assert captured["candidates"][0].stand_id == "local"
    assert captured["candidates"][0].commit_for("core") == "a" * 40
    assert captured["candidates"][0].source_commits == {"core": "a" * 40}


def test_the_ranker_is_fed_after_the_commit_repository_is_fetched(monkeypatch, shell_calls):
    """The trigger's ref is ranked against a repository that has just been updated, not a stale clone.

    `resolve_stand_for_trigger` fetches the commit repository before ranking, because the ranker walks git
    ancestry: a clone that has not seen the requested tag ranks every live stand as unrelated, and an
    unattended run then selects nothing or selects by the wrong distance. Nothing asserted that the fetch
    happens — and because a failed fetch and a stubbed one both answer with the empty string, no assertion on
    the ranking result could have.
    """
    monkeypatch.setattr(stand_resolution, "resolve_live_candidates", lambda *a, **k: ([object()], ()))
    monkeypatch.setattr(stand_resolution, "select_nearest_eligible_stand", lambda **kw: "SELECTION")
    trigger = SimpleNamespace(repository_key="probe-repo", type="GIT_TAG", ref="v1.2.3")

    stand_resolution.resolve_stand_for_trigger(_spec(), _cfg(), object(), trigger, **_locations())

    fetches = [cmd for cmd in shell_calls if "fetch" in cmd]
    assert fetches, f"the commit repository was never fetched before ranking; issued: {shell_calls}"
    assert any("probe-repo" in " ".join(cmd) for cmd in fetches), (
        f"the fetch did not target the trigger's commit repository: {fetches}"
    )
