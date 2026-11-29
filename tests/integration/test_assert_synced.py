import subprocess

import pytest
from dastlib.domain.source_models import SourceOrigin
from dastlib.run import snapshot_runtime, snapshot_sources


def _git(*args, cwd):
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr}"
    return result.stdout.strip()


def _sources_root(tmp_path):
    """Where the engine resolves a logical repo name to a clone. Stated here so the fixture cannot drift
    from `layout.target_repo_dir` without this file failing."""
    root = tmp_path / "source-target"
    root.mkdir(exist_ok=True)
    return root


def _make_origin_and_clone(tmp_path, branch="main"):
    origin = tmp_path / "origin.git"
    clone = _sources_root(tmp_path) / "clone"
    _git("init", "--bare", "-q", str(origin), cwd=tmp_path)
    _git("clone", "-q", str(origin), str(clone), cwd=tmp_path)
    _git("config", "user.email", "t@t.com", cwd=clone)
    _git("config", "user.name", "t", cwd=clone)
    _git("checkout", "-q", "-b", branch, cwd=clone)
    (clone / "f.txt").write_text("hi\n")
    _git("add", "f.txt", cwd=clone)
    _git("commit", "-q", "-m", "init", cwd=clone)
    _git("push", "-q", "origin", branch, cwd=clone)
    return origin, clone


@pytest.mark.integration
def test_assert_synced_ok_when_head_matches_origin(tmp_path):
    origin, clone = _make_origin_and_clone(tmp_path)
    checkout = _sources_root(tmp_path) / "checkout"
    _git("clone", "-q", str(origin), str(checkout), cwd=tmp_path)
    _git("checkout", "-q", "main", cwd=checkout)

    result = snapshot_runtime.assert_synced(
        "proj", "main", project_root=str(tmp_path), repos={"proj": "checkout"}
    )

    assert result.ok is True
    assert result.head == result.origin_head
    assert result.head == _git("rev-parse", "HEAD", cwd=clone)


@pytest.mark.integration
def test_first_source_acquisition_recovers_then_uses_the_ordinary_sync(tmp_path):
    origin, upstream = _make_origin_and_clone(tmp_path)
    checkout = _sources_root(tmp_path) / "acquired"
    arguments = {"project_root": str(tmp_path), "repos": {"app": "acquired"}, "guard": lambda: None}
    with pytest.raises(ValueError, match="initial revision"):
        snapshot_sources.acquire_source_checkout(
            "app", SourceOrigin(remote=str(origin), initial_ref="missing-release"), **arguments,
        )
    assert not checkout.exists(), "an incomplete acquisition must not become a run's source checkout"
    source = SourceOrigin(remote=str(origin), initial_ref="main")
    head = snapshot_sources.acquire_source_checkout("app", source, **arguments)
    assert head == _git("rev-parse", "HEAD", cwd=upstream)
    (checkout / "f.txt").write_text("local work from another run\n")
    assert snapshot_sources.acquire_source_checkout("app", source, **arguments) == head
    assert (checkout / "f.txt").read_text() == "local work from another run\n"
    (upstream / "new-file.txt").write_text("new upstream source\n")
    _git("add", "new-file.txt", cwd=upstream)
    _git("commit", "-q", "-m", "next version", cwd=upstream)
    _git("push", "-q", "origin", "main", cwd=upstream)
    synced = snapshot_runtime.assert_synced("app", "main", project_root=str(tmp_path), repos={"app": "acquired"})
    assert synced.ok, synced.reason
    assert synced.head != head
    assert (checkout / "new-file.txt").read_text() == "new upstream source\n"
    assert (checkout / "f.txt").read_text() == "local work from another run\n"


@pytest.mark.integration
def test_assert_synced_moves_the_checkout_to_new_upstream_commits(tmp_path):
    origin, clone = _make_origin_and_clone(tmp_path)
    checkout = _sources_root(tmp_path) / "checkout"
    _git("clone", "-q", str(origin), str(checkout), cwd=tmp_path)
    _git("checkout", "-q", "main", cwd=checkout)
    stale_head = _git("rev-parse", "HEAD", cwd=checkout)

    (clone / "f.txt").write_text("updated\n")
    _git("commit", "-q", "-am", "update", cwd=clone)
    _git("push", "-q", "origin", "main", cwd=clone)

    result = snapshot_runtime.assert_synced(
        "proj", "main", project_root=str(tmp_path), repos={"proj": "checkout"}
    )

    assert result.ok is True
    assert result.head != stale_head
    assert result.head == _git("rev-parse", "HEAD", cwd=clone)


@pytest.mark.integration
def test_assert_synced_fails_when_not_a_git_checkout(tmp_path):
    (tmp_path / "notrepo").mkdir()
    result = snapshot_runtime.assert_synced(
        "proj", "main", project_root=str(tmp_path), repos={"proj": "notrepo"}
    )

    assert result.ok is False
    assert "not a git checkout" in result.reason


@pytest.mark.integration
def test_assert_synced_fails_when_the_repository_has_no_remote(tmp_path):
    checkout = _sources_root(tmp_path) / "checkout"
    _git("init", "-q", str(checkout), cwd=tmp_path)
    _git("config", "user.email", "t@t.com", cwd=checkout)
    _git("config", "user.name", "t", cwd=checkout)
    (checkout / "f.txt").write_text("hi\n")
    _git("add", "f.txt", cwd=checkout)
    _git("commit", "-q", "-m", "init", cwd=checkout)

    result = snapshot_runtime.assert_synced(
        "proj", "main", project_root=str(tmp_path), repos={"proj": "checkout"}
    )

    assert result.ok is False
    assert "git fetch" in result.reason


@pytest.mark.integration
def test_assert_synced_recovers_a_mirror_left_detached_off_the_branch(tmp_path):
    """The state every run leaves behind: the mirror detached at the commit that run pinned.

    A pinned commit is routinely not an ancestor of the branch the next run is for — two stands running
    two release branches is the ordinary case — and from there a pull merges or refuses, so Phase 1
    blocked on a mirror that only needed moving. Synchronising must reach the branch tip from that state.
    """
    origin, clone = _make_origin_and_clone(tmp_path)
    checkout = _sources_root(tmp_path) / "checkout"
    _git("clone", "-q", str(origin), str(checkout), cwd=tmp_path)

    _git("checkout", "-q", "-b", "release", cwd=clone)
    (clone / "f.txt").write_text("release only\n")
    _git("commit", "-q", "-am", "release work", cwd=clone)
    _git("push", "-q", "origin", "release", cwd=clone)
    _git("fetch", "-q", "origin", cwd=checkout)
    off_branch = _git("rev-parse", "origin/release", cwd=checkout)
    _git("checkout", "-q", "--detach", off_branch, cwd=checkout)

    _git("checkout", "-q", "main", cwd=clone)
    (clone / "g.txt").write_text("main only\n")
    _git("add", "g.txt", cwd=clone)
    _git("commit", "-q", "-m", "main work", cwd=clone)
    _git("push", "-q", "origin", "main", cwd=clone)

    result = snapshot_runtime.assert_synced(
        "proj", "main", project_root=str(tmp_path), repos={"proj": "checkout"}
    )

    assert result.ok is True
    assert result.head == _git("rev-parse", "main", cwd=clone)
    assert result.head != off_branch


@pytest.mark.integration
def test_assert_synced_puts_the_checkout_on_a_tag_the_trigger_named(tmp_path):
    """A run triggered by a tag or a commit must be built from it, not from a branch head.

    `origin/<ref>` does not exist for a tag, so resolving only that name would send a tag-triggered run
    to the repository's default branch — a verdict about code the run never read.
    """
    origin, clone = _make_origin_and_clone(tmp_path)
    checkout = _sources_root(tmp_path) / "checkout"
    _git("clone", "-q", str(origin), str(checkout), cwd=tmp_path)
    tagged = _git("rev-parse", "HEAD", cwd=clone)
    _git("tag", "release_1.0", cwd=clone)
    _git("push", "-q", "origin", "release_1.0", cwd=clone)

    (clone / "f.txt").write_text("after the tag\n")
    _git("commit", "-q", "-am", "later work", cwd=clone)
    _git("push", "-q", "origin", "main", cwd=clone)

    result = snapshot_runtime.assert_synced(
        "proj", "release_1.0", project_root=str(tmp_path), repos={"proj": "checkout"}
    )

    assert result.ok is True
    assert result.head == tagged
