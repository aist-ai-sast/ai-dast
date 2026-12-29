"""What a run's white-box analysis is attributed to: the commit `source_pin` resolves and checks out.

`A130` records why these exist. This module decides which commit a whole run's findings are attributed to,
and every in-suite call site replaced it with a stub, so neither the freshness gate — the authenticated
`git fetch` before the branch tip is read — nor the refusal to check out a commit the repository does not
have was ever executed. A pin recorded for a tree standing at something else attributes every finding in
that run to a commit the analysis never read.

The repositories are real ones built under `tmp_path` and the origin is a local bare clone, so the fetch
runs for real with no network and no credentials.
"""

import json
import ssl
import subprocess
import urllib.request
from types import SimpleNamespace

import pytest
from dastlib import credentialed_http as credentialed_http_mod, source_pin as source_pin_mod
from dastlib.cli import commands
from dastlib.gateway import stand_resolution
from dastlib.layout import resolve_project_layout
from dastlib.registry.targets import TargetSpec


def _git(*args, cwd):
    result = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, f"git {' '.join(args)} failed: {result.stderr}"
    return result.stdout.strip()


def _origin_and_checkout(tmp_path, branch="main"):
    """A bare origin, a working clone that pushes to it, and a second clone the pin resolves against."""
    origin = tmp_path / "origin.git"
    author = tmp_path / "author"
    # Under the sources root, because that is where the engine resolves a logical repo name to a clone.
    checkout = tmp_path / "source-target" / "probe-repo"
    checkout.parent.mkdir(parents=True, exist_ok=True)
    _git("init", "--bare", "-q", str(origin), cwd=tmp_path)
    _git("clone", "-q", str(origin), str(author), cwd=tmp_path)
    _git("config", "user.email", "t@example.invalid", cwd=author)
    _git("config", "user.name", "t", cwd=author)
    _git("checkout", "-q", "-b", branch, cwd=author)
    (author / "f.txt").write_text("one\n")
    _git("add", "f.txt", cwd=author)
    _git("commit", "-q", "-m", "one", cwd=author)
    _git("push", "-q", "origin", branch, cwd=author)
    _git("clone", "-q", str(origin), str(checkout), cwd=tmp_path)
    _git("checkout", "-q", branch, cwd=checkout)
    return origin, author, checkout


def _spec(method=None, **source_pin):
    """A one-entry spec. `method=None` declares no method, which is how a committed-file entry reads.

    A version-endpoint entry reads the address of the asset it names, so it names the spec's one asset.
    """
    entry = {"repo": "probe-repo", **source_pin}
    if method is not None:
        entry["method"] = method
    if method == "version-endpoint":
        entry.setdefault("asset", "app")
    return TargetSpec.from_mapping({
        "name": "probe-target",
        "repos": {"probe-repo": "probe-repo"},
        "assets": [{"id": "app"}],
        "source_pin": [entry],
    })


def test_cli_pins_and_gateway_claims_sources_in_the_instance_not_the_engine(tmp_path, capsys):
    instance = tmp_path / "instance"
    instance.mkdir()
    _origin, author, checkout = _origin_and_checkout(instance)
    spec = _spec("branch-tip", branch="main")
    runtime = SimpleNamespace(
        layout=resolve_project_layout({
            "DAST_PROJ": str(tmp_path / "engine"), "DAST_INSTANCE_ROOT": str(instance),
        }),
        settings=SimpleNamespace(repos=spec.repos),
        load_spec=lambda _name: spec,
    )
    commands.cmd_pin_source(SimpleNamespace(
        target=spec.name, host="", token_file="", fetch=False, no_checkout=False,
    ), runtime)
    assert json.loads(capsys.readouterr().out)["commit"] == _git("rev-parse", "HEAD", cwd=author)
    assert stand_resolution.source_mirrors_for_spec(runtime, spec) == frozenset({str(checkout.resolve())})


class _EndpointResponse:
    def __init__(self, payload):
        self.payload = payload

    def read(self):
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


def test_local_commit_resolver_rejects_empty_and_non_string_values(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *_args, **_kwargs: pytest.fail("Git must not be invoked"))

    for revision in (None, "", 123):
        assert source_pin_mod._resolve_local_commit("unused", revision) == "", revision


@pytest.mark.integration
def test_a_branch_tip_pin_fetches_and_leaves_the_repository_standing_at_the_resolved_commit(tmp_path):
    """The pin is what the run is attributed to, so the tree must actually be on it afterwards.

    The commit is pushed to the origin AFTER the checkout was cloned, so it is reachable only through the
    fetch: without that fetch the resolver would answer with the stale tip it already had, and the run would
    be attributed to a commit the analysis never read.
    """
    _origin, author, checkout = _origin_and_checkout(tmp_path)
    stale_head = _git("rev-parse", "HEAD", cwd=checkout)
    (author / "f.txt").write_text("two\n")
    _git("commit", "-q", "-am", "two", cwd=author)
    _git("push", "-q", "origin", "main", cwd=author)
    deployed = _git("rev-parse", "HEAD", cwd=author)

    result = source_pin_mod.resolve_source_pin(
        _spec("branch-tip", branch="main"),
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert result.commit == deployed
    assert result.commit != stale_head
    assert _git("rev-parse", "HEAD", cwd=checkout) == deployed
    assert result.checked_out is True


@pytest.mark.integration
def test_a_branch_the_origin_does_not_carry_refuses_instead_of_pinning(tmp_path):
    """A failed fetch is the freshness gate refusing, not an empty answer the caller reads as a pin."""
    _origin, _author, _checkout = _origin_and_checkout(tmp_path)

    with pytest.raises(source_pin_mod.SourcePinError) as refusal:
        source_pin_mod.resolve_source_pin(
            _spec("branch-tip", branch="no-such-branch"),
            project_root=str(tmp_path),
            repos={"probe-repo": "probe-repo"},
        )

    assert "git fetch origin no-such-branch" in str(refusal.value)


@pytest.mark.integration
def test_a_version_endpoint_naming_a_commit_the_repository_lacks_refuses_instead_of_pinning(tmp_path, monkeypatch):
    """The deployed stand can name a commit this checkout has never seen; that is a refusal, not a pin.

    Returning one would record a pin whose commit the tree is not on, and every finding in the run would be
    attributed to it.
    """
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    head_before = _git("rev-parse", "HEAD", cwd=checkout)
    absent_commit = "b" * 40

    class _Response:
        def read(self):
            return f'{{"revision": "{absent_commit}"}}'.encode()

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open",lambda *a, **k: _Response())

    with pytest.raises(source_pin_mod.SourcePinError) as refusal:
        source_pin_mod.resolve_source_pin(
            _spec("version-endpoint", endpoint="GET /probe/version"),
            addresses={"app": "https://stand.example.invalid"},
            project_root=str(tmp_path),
            repos={"probe-repo": "probe-repo"},
        )

    # The refusal names the absence rather than a failed checkout: the two are different diagnoses, and
    # only this one tells the caller the pin is unreachable until the mirror is fetched.
    assert f"commit {absent_commit} not present" in str(refusal.value)
    assert _git("rev-parse", "HEAD", cwd=checkout) == head_before


@pytest.mark.integration
def test_version_endpoint_checks_out_supported_response_formats(tmp_path, monkeypatch):
    formats = (
        '{{"revision": "{commit}"}}',
        "commit\t{commit}\nbranch: main\n",
        # A body that labels the commit `sha`, carries a `branch` line and pads the rest with lines
        # the two-token rule skips. `short-sha` holds an id the repository cannot resolve, so picking
        # it instead of `sha` raises rather than passing — a real 8-character prefix of the same
        # commit would expand back to it and prove nothing.
        "sha: {commit}\nshort-sha: deadbeef\n"
        "title: Merge branch 'cloud-staging' into 'cloud-main'\n"
        "author: A Developer <dev@example.invalid>\n"
        "description: \nbranch: cloud-main\n",
    )
    for index, body in enumerate(formats):
        case_root = tmp_path / str(index)
        case_root.mkdir()
        _origin, _author, checkout = _origin_and_checkout(case_root)
        commit = _git("rev-parse", "HEAD", cwd=checkout)

        response = _EndpointResponse(body.format(commit=commit).encode())
        monkeypatch.setattr(
            source_pin_mod.credentialed_http_mod,
            "no_redirect_open",
            lambda *a, _response=response, **k: _response,
        )

        result = source_pin_mod.resolve_source_pin(
            _spec("version-endpoint", endpoint="GET /probe/version"),
            addresses={"app": "https://stand.example.invalid"},
            project_root=str(case_root),
            repos={"probe-repo": "probe-repo"},
        )

        assert result.commit == commit, body
        assert result.checked_out is True
        assert _git("rev-parse", "HEAD", cwd=checkout) == commit


def test_the_version_endpoint_is_read_from_the_asset_it_names_not_another(tmp_path, monkeypatch):
    """On a tier of several assets the endpoint is fetched from the named asset's address, never another's."""
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    commit = _git("rev-parse", "HEAD", cwd=checkout)
    asked = []

    def opened(request, *_args, **_kwargs):
        asked.append(request.full_url)
        return _EndpointResponse(f'{{"revision": "{commit}"}}'.encode())

    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open", opened)
    spec = TargetSpec.from_mapping({
        "name": "probe-target",
        "repos": {"probe-repo": "probe-repo"},
        "assets": [{"id": "site"}, {"id": "api"}],
        "source_pin": [{"repo": "probe-repo", "method": "version-endpoint", "asset": "api",
                        "endpoint": "GET /probe/version"}],
    })

    source_pin_mod.resolve_source_pin(
        spec,
        addresses={"site": "https://site.example.invalid", "api": "https://api.example.invalid"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert asked and all(url.startswith("https://api.example.invalid/") for url in asked)


@pytest.mark.integration
def test_the_version_endpoint_is_fetched_over_verified_tls_and_never_follows_a_redirect(tmp_path, monkeypatch):
    """The endpoint is on the stand under test, which is the party this engine distrusts.

    Unverified TLS lets anything on the path answer for it, and a followed redirect replays the
    operator's bearer to whatever origin the stand names — so both are asserted on the call itself,
    which is the only place either is observable.
    """
    _origin_and_checkout(tmp_path)
    # A credentialed request is opened over https alone: `build_opener` keeps urllib's `file:`,
    # `ftp:` and `data:` handlers, and an `Authorization` header must not follow them.
    for refused in ("http://plain.invalid/v", "file:///etc/passwd", "ftp://h.invalid/x"):
        with pytest.raises(credentialed_http_mod.CredentialTransportRefused):
            credentialed_http_mod.no_redirect_open(urllib.request.Request(refused), timeout=1)

    opener = credentialed_http_mod._opener

    https = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert len(https) == 1, opener.handlers
    context = https[0]._context
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    # A redirect handler that returns None leaves the 3xx to the default error handler, so the call
    # raises rather than re-issuing the request — with its Authorization header — at the new origin.
    redirecting = [
        h for h in opener.handlers
        if isinstance(h, urllib.request.HTTPRedirectHandler)
        and h.redirect_request(object(), None, 302, "", {}, "https://elsewhere.invalid") is not None
    ]
    assert redirecting == []

    # The stub takes exactly what `OpenerDirector.open` takes, so a call passing anything else —
    # a per-call `context=`, which this opener rejects — raises here instead of being absorbed by a
    # wider signature and leaving a method that cannot run looking tested.
    seen = {}

    def _exactly_the_openers_signature(fullurl, data=None, timeout=None):
        seen["timeout"] = timeout
        return _EndpointResponse(b'{"revision": "' + b"f" * 40 + b'"}')

    monkeypatch.setattr(
        source_pin_mod.credentialed_http_mod, "no_redirect_open", _exactly_the_openers_signature
    )

    with pytest.raises(source_pin_mod.SourcePinError) as refusal:
        source_pin_mod.resolve_source_pin(
            _spec("version-endpoint", endpoint="GET /probe/version"),
            addresses={"app": "https://stand.example.invalid"},
            project_root=str(tmp_path),
            repos={"probe-repo": "probe-repo"},
        )

    assert "not present in" in str(refusal.value), refusal.value
    assert seen["timeout"] == source_pin_mod.VERSION_ENDPOINT_TIMEOUT_SECONDS


@pytest.mark.integration
def test_a_json_body_is_read_under_the_earliest_default_label_it_carries(tmp_path, monkeypatch):
    """Which commit a stand is pinned to when its body answers under more than one label.

    `commit` precedes `revision` in the engine's defaults, so a body carrying both must pin the
    `commit` value. The `revision` value is an id the repository cannot resolve, which is what makes
    reading the wrong label — or reordering the defaults — refuse instead of pinning something else.
    """
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    commit = _git("rev-parse", "HEAD", cwd=checkout)
    response = _EndpointResponse(
        json.dumps({"commit": commit, "revision": "b" * 40}).encode()
    )
    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open",lambda *a, **k: response)

    result = source_pin_mod.resolve_source_pin(
        _spec("version-endpoint", endpoint="GET /probe/version"),
        addresses={"app": "https://stand.example.invalid"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert result.commit == commit


@pytest.mark.integration
def test_a_spec_declared_commit_label_decides_which_value_the_body_is_read_under(tmp_path, monkeypatch):
    """A stand naming its commit under a label of its own is pinned without an engine change.

    The body also carries a `commit` line — the engine's own first default — holding an id the
    repository cannot resolve, so reading the default instead of the declared label refuses.
    """
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    commit = _git("rev-parse", "HEAD", cwd=checkout)
    response = _EndpointResponse(f"commit: deadbeef\nbuild-sha: {commit}\n".encode())
    monkeypatch.setattr(
        source_pin_mod.credentialed_http_mod, "no_redirect_open", lambda *a, **k: response
    )

    result = source_pin_mod.resolve_source_pin(
        _spec("version-endpoint", endpoint="GET /probe/version", commit_label="build-sha"),
        addresses={"app": "https://stand.example.invalid"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert result.commit == commit
    assert result.checked_out is True


@pytest.mark.integration
def test_version_endpoint_expands_an_unambiguous_commit_prefix(tmp_path, monkeypatch):
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    commit = _git("rev-parse", "HEAD", cwd=checkout)

    class _Response:
        def read(self):
            return f'{{"revision": "{commit[:12]}"}}'.encode()

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open",lambda *a, **k: _Response())

    result = source_pin_mod.resolve_source_pin(
        _spec("version-endpoint", endpoint="GET /probe/version"),
        addresses={"app": "https://stand.example.invalid"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert result.commit == commit
    assert result.checked_out is True


@pytest.mark.integration
def test_version_endpoint_fetches_a_commit_missing_from_the_checkout(tmp_path, monkeypatch):
    _origin, author, checkout = _origin_and_checkout(tmp_path)
    head_before = _git("rev-parse", "HEAD", cwd=checkout)
    (author / "f.txt").write_text("deployed\n")
    _git("commit", "-q", "-am", "deployed", cwd=author)
    _git("push", "-q", "origin", "main", cwd=author)
    deployed = _git("rev-parse", "HEAD", cwd=author)

    class _Response:
        def read(self):
            return (f"broken 'quote\nignored extra tokens here\ncommit {deployed}\n").encode()

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open",lambda *a, **k: _Response())

    result = source_pin_mod.resolve_source_pin(
        _spec("version-endpoint", endpoint="GET /probe/version"),
        addresses={"app": "https://stand.example.invalid"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
        fetch=True,
    )

    assert head_before != deployed
    assert result.commit == deployed
    assert result.checked_out is True
    assert _git("rev-parse", "HEAD", cwd=checkout) == deployed


@pytest.mark.integration
def test_version_endpoint_refuses_symbolic_revision_expressions(tmp_path, monkeypatch):
    for index, revision in enumerate(("HEAD", "main", "HEAD~0")):
        case_root = tmp_path / str(index)
        case_root.mkdir()
        _origin, _author, checkout = _origin_and_checkout(case_root)
        head_before = _git("rev-parse", "HEAD", cwd=checkout)

        response = _EndpointResponse(f'{{"revision": "{revision}"}}'.encode())
        monkeypatch.setattr(
            source_pin_mod.credentialed_http_mod,
            "no_redirect_open",
            lambda *a, _response=response, **k: _response,
        )

        with pytest.raises(source_pin_mod.SourcePinError):
            source_pin_mod.resolve_source_pin(
                _spec("version-endpoint", endpoint="GET /probe/version"),
                addresses={"app": "https://stand.example.invalid"},
                project_root=str(case_root),
                repos={"probe-repo": "probe-repo"},
            )

        assert _git("rev-parse", "HEAD", cwd=checkout) == head_before, revision


@pytest.mark.integration
def test_version_endpoint_refuses_non_string_revisions(tmp_path, monkeypatch):
    for index, revision in enumerate((123, True, ["deadbeef"])):
        case_root = tmp_path / str(index)
        case_root.mkdir()
        _origin, _author, checkout = _origin_and_checkout(case_root)
        head_before = _git("rev-parse", "HEAD", cwd=checkout)

        response = _EndpointResponse(json.dumps({"revision": revision}).encode())
        monkeypatch.setattr(
            source_pin_mod.credentialed_http_mod,
            "no_redirect_open",
            lambda *a, _response=response, **k: _response,
        )

        with pytest.raises(source_pin_mod.SourcePinError):
            source_pin_mod.resolve_source_pin(
                _spec("version-endpoint", endpoint="GET /probe/version"),
                addresses={"app": "https://stand.example.invalid"},
                project_root=str(case_root),
                repos={"probe-repo": "probe-repo"},
            )

        assert _git("rev-parse", "HEAD", cwd=checkout) == head_before, revision


def test_the_snapshot_finds_a_clone_at_the_sources_root_and_nowhere_else(tmp_path):
    """Every reader of a repo path resolves it the same way, or a run tests code it did not sync.

    `assert_synced` is the freshest-source gate, and it is one of six readers that resolved a clone at the
    project root before the one-root move. A reader left behind reports 'not a git checkout' for a repo that
    is present, which the orchestrator treats as a blocking sync failure — or, where the call degrades
    instead, records an empty commit and a run silently tests a stale tree. Fixture-relative tests cannot
    catch that, because they build the repo wherever the code looks; this one pins the location.
    """
    from dastlib.run import snapshot_runtime

    origin, checkout = _origin_and_checkout(tmp_path)[:2]
    _git("remote", "set-url", "origin", str(origin), cwd=checkout)

    at_root = snapshot_runtime.assert_synced(
        "probe-repo", "main", project_root=str(tmp_path), repos={"probe-repo": "probe-repo"})
    assert at_root.ok, at_root.reason
    assert at_root.path == str(tmp_path / "source-target" / "probe-repo"), (
        "the gate looked somewhere other than the sources root")

    # A clone left at the old project-root location is not found, so a stale layout fails loudly.
    stale = tmp_path / "stale"
    (stale / "source-target").mkdir(parents=True)
    (stale / "probe-repo" / ".git").mkdir(parents=True)
    refused = snapshot_runtime.assert_synced(
        "probe-repo", "main", project_root=str(stale), repos={"probe-repo": "probe-repo"})
    assert not refused.ok and "not a git checkout" in refused.reason


@pytest.mark.integration
def test_version_endpoint_hangs_off_the_site_root_when_the_run_hands_an_api_host(tmp_path, monkeypatch):
    """An asset's address carries the api prefix the target probes under.

    The declared endpoint is a path from the site root, so composing it onto the api prefix requests a
    URL the stand does not serve and Phase 1 aborts at the pin gate for every target whose address
    carries a path. This drives the pin with the address a run hands it and reads back both the URL
    fetched and the commit the tree landed on.
    """
    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    commit = _git("rev-parse", "HEAD", cwd=checkout)
    requested = []

    def _capture(request, *_args, **_kwargs):
        requested.append(request.full_url)
        return _EndpointResponse(f'{{"revision": "{commit}"}}'.encode())

    monkeypatch.setattr(source_pin_mod.credentialed_http_mod, "no_redirect_open",_capture)

    result = source_pin_mod.resolve_source_pin(
        _spec("version-endpoint", endpoint="GET /probe/version"),
        addresses={"app": "https://stand.example.invalid/partners/api"},
        project_root=str(tmp_path),
        repos={"probe-repo": "probe-repo"},
    )

    assert requested == ["https://stand.example.invalid/probe/version"]
    assert result.commit == commit
    assert _git("rev-parse", "HEAD", cwd=checkout) == commit


@pytest.mark.integration
def test_the_snapshot_records_the_commit_the_pin_left_the_repository_on(tmp_path):
    """`analysis_source_pin` is what writes the run's attributed commit into the snapshot.

    An empty record there attributes the run to nothing while every other phase still succeeds, so the
    recorded commit is asserted against the commit the pin actually checked out.
    """
    from dastlib.run import snapshot_runtime

    _origin, author, _checkout = _origin_and_checkout(tmp_path)
    (author / "f.txt").write_text("two\n")
    _git("commit", "-q", "-am", "two", cwd=author)
    _git("push", "-q", "origin", "main", cwd=author)
    deployed = _git("rev-parse", "HEAD", cwd=author)
    spec = _spec("branch-tip", branch="main")
    locations = {"project_root": str(tmp_path), "repos": {"probe-repo": "probe-repo"}}
    source_pin_mod.resolve_source_pin(spec, **locations)

    recorded = snapshot_runtime.analysis_source_pin(spec, **locations)

    assert recorded.repo == "probe-repo"
    assert recorded.commit == deployed[:12]
    assert "pinned HEAD" in recorded.resolved_from


@pytest.mark.integration
def test_the_snapshot_reads_a_committed_file_pin_from_the_file_the_spec_names(tmp_path):
    """The live shape of a target whose deployed commit is published in another repository's tree.

    Phase 1 checks nothing out for such an entry, so the snapshot is the only thing that attributes
    the run — and it has to read the commit out of the file rather than record the tree's own HEAD.
    """
    from dastlib.run import snapshot_runtime

    _origin, _author, checkout = _origin_and_checkout(tmp_path)
    deployed = "c" * 40
    (checkout / "conanfile.py").write_text(f'CLIENT_REVISION = "{deployed}"\n')
    spec = _spec(
        resolve_from={"repo": "probe-repo", "file": "conanfile.py", "at": "deployed-build-commit"},
        resolve_pattern=r'CLIENT_REVISION\s*=\s*"([0-9a-f]{40})"',
    )

    recorded = snapshot_runtime.analysis_source_pin(
        spec, project_root=str(tmp_path), repos={"probe-repo": "probe-repo"}
    )

    assert recorded.commit == deployed[:12]
    assert "conanfile.py" in recorded.resolved_from


@pytest.mark.integration
def test_a_pin_read_from_a_committed_file_refuses_here_instead_of_crashing(tmp_path):
    """A pin shape resolved by the snapshot, not here: `resolve_from` + `resolve_pattern`.

    Defaulting such a block to `version-endpoint` reaches the endpoint parser with no endpoint, and
    anything other than a `SourcePinError` crashes Phase 1 instead of degrading its gate.
    """
    _origin_and_checkout(tmp_path)

    with pytest.raises(source_pin_mod.SourcePinError) as refusal:
        source_pin_mod.resolve_source_pin(
            _spec(
                resolve_from={"repo": "probe-repo", "file": "conanfile.py", "at": "deployed-build-commit"},
                resolve_pattern=r'VERSION\s*=\s*"([0-9a-f]{40})"',
            ),
            addresses={"app": "https://stand.example.invalid"},
            project_root=str(tmp_path),
            repos={"probe-repo": "probe-repo"},
        )

    assert "pins from a committed file" in str(refusal.value)


@pytest.mark.integration
def test_a_target_declaring_no_pin_refuses_by_naming_the_absent_block(tmp_path):
    """A target that declares no pin is refused for the block it lacks, not for a field.

    This is the shape of every unpinned target: the key is omitted rather than carrying an entry. The
    refusal has to name the absent block, because `source_pin needs 'repo'` would send its reader after
    a misconfiguration that does not exist.
    """
    _origin_and_checkout(tmp_path)
    payload = {
        "name": "probe-target",
        "description": "a probe target",
        "component_type": "api-backend",
        "product_family": "probe",
        "environments": {
            "default_tier": "test",
            "test": {"addresses": {"probe": "https://h.invalid"}, "rules": "full"},
        },
        "repos": {"probe-repo": "probe-repo"},
        "sources": [{"repo": "probe-repo", "path": "src", "role": "the probe app"}],
        "assets": [{
            "id": "probe",
            "required_checks": [{"id": "PROBE", "what": "a check", "skill": "probe-skill"}],
        }],
    }

    with pytest.raises(source_pin_mod.SourcePinError) as refusal:
        source_pin_mod.resolve_source_pin(
            TargetSpec.from_mapping(payload),
            addresses={"probe": "https://h.invalid"},
            project_root=str(tmp_path),
            repos={"probe-repo": "probe-repo"},
        )

    assert "has no source_pin block" in str(refusal.value)
