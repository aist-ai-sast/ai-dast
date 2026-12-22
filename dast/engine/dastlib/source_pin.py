"""Resolve and validate pinned source revisions."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import urllib.request
from dataclasses import asdict, dataclass, replace
from urllib.parse import urlsplit, urlunsplit

from dastlib import (
    credentialed_http as credentialed_http_mod,
    kernel as kernel_mod,
    layout as layout_mod,
)

# The spec declares what a pin may say; this module only acts on it, so the vocabulary is imported
# in the same direction as the spec accessors this module calls.
from dastlib.registry.spec_models import SourcePinMethod
from dastlib.run import snapshot_sources as snapshot_sources_mod

#: How long a stand may take to answer its version endpoint. Deliberately not the process-wide hang
#: backstop: a stand that does not answer in seconds is a stand this run cannot pin, and waiting out
#: the backstop would hold the whole run for it.
VERSION_ENDPOINT_TIMEOUT_SECONDS = 25


class SourcePinError(Exception):
    """A target's source commit could not be resolved or checked out."""


@dataclass(frozen=True, slots=True)
class SourcePinResult:
    """One repository's deployed commit, and whether the repository is standing on it.

    `checked_out` is false exactly when the caller asked for no checkout; a checkout that did not
    land raises instead.
    """

    target: str
    repo: str
    commit: str
    method: SourcePinMethod
    branch: str = ""
    endpoint: str = ""
    head: str = ""
    checked_out: bool = False

    def to_wire(self):
        """The result as the mapping `dast pin-source` prints."""
        return asdict(self)


def _root_host(host):
    """The site root `host` sits on, which is what a version endpoint hangs off.

    A declared endpoint is a path from that root, while the host a caller supplies is `target_host` and
    may carry the api prefix the target probes under.
    """
    parsed = urlsplit(str(host or ""))
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", "")) if parsed.netloc else str(host or "")


def _resolve_local_commit(repo_path, revision):
    if not isinstance(revision, str) or not revision:
        return ""
    revision = revision.strip()
    resolved = subprocess.run(
        ["git", "-C", repo_path, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    return resolved.stdout.strip() if resolved.returncode == 0 else ""


def _resolve_object_id_commit(repo_path, revision):
    """Resolve a hash or hash prefix, rejecting symbolic Git revision syntax."""
    revision = revision.strip()
    commit = _resolve_local_commit(repo_path, revision)
    return commit if commit.casefold().startswith(revision.casefold()) else ""


def resolve_source_pin(
    spec, addresses=None, *, project_root, repos, branch="", token_file="", fetch=False, checkout=True, repo=""
):
    """Resolve (and optionally check out) a deployed commit for `spec`'s source_pin.

    Returns a SourcePinResult; raises SourcePinError on any failure. `addresses` maps asset id to its
    address on the stand being read; a version-endpoint entry reads the address of the asset it names.
    `repo` names which declared entry to resolve; the primary one by default.
    """
    sp = spec.source_pin_for(repo) if repo else spec.primary_source_pin()
    if sp is None:
        raise SourcePinError(
            f"target {spec.name!r} has no source_pin entry for {repo!r}" if repo
            else f"target {spec.name!r} has no source_pin block"
        )
    repo = sp.repo or ""
    if not repo:
        raise SourcePinError(f"source_pin needs 'repo' (got repo={repo!r})")
    rp = layout_mod.target_repo_dir(project_root, repos, repo)
    if not os.path.isdir(os.path.join(rp, ".git")):
        raise SourcePinError(f"repo {repo!r} is not a git checkout at {rp}")

    method = sp.resolution_method()
    if method is SourcePinMethod.COMMITTED_FILE:
        raise SourcePinError(
            f"target {spec.name!r} pins from a committed file (source_pin.resolve_from); the "
            "snapshot resolves that pin, so there is no deployed commit to check out here"
        )

    if method is SourcePinMethod.BRANCH_TIP:
        return _resolve_branch_tip(spec, sp, rp, repo, branch=branch, checkout=checkout)
    host = str((addresses or {}).get(sp.asset or "") or "")
    return _resolve_version_endpoint(
        spec, sp, rp, repo, host=host, token_file=token_file, fetch=fetch, checkout=checkout,
    )


def _checkout_resolved_commit(rp, repo, commit):
    """Leave `repo` standing on `commit` and return its HEAD, raising unless it landed there."""
    landed = snapshot_sources_mod.checkout_and_verify(rp, commit)
    if landed.error:
        raise SourcePinError(f"{repo}: {landed.error}")
    return landed.head


def _resolve_branch_tip(spec, sp, rp, repo, *, branch, checkout):
    branch = (branch or sp.branch or "main").strip()
    fe = subprocess.run(
        ["git", "-C", rp, "fetch", "--quiet", "origin", branch],
        capture_output=True, text=True, timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
    )
    if fe.returncode != 0:
        raise SourcePinError(
            f"git fetch origin {branch} in {repo}: {fe.stderr.strip() or fe.stdout.strip()} "
            f"(auth? configure git credential.helper / PAT for the source remote)"
        )
    commit = _resolve_local_commit(rp, f"origin/{branch}")
    if not commit:
        raise SourcePinError(f"could not resolve origin/{branch} in {repo} (got {commit!r})")
    result = SourcePinResult(
        target=spec.name, repo=repo, commit=commit, method=SourcePinMethod.BRANCH_TIP, branch=branch,
    )
    if not checkout:
        return result
    head = _checkout_resolved_commit(rp, repo, commit)
    origin_tip = kernel_mod.sh(["git", "-C", rp, "rev-parse", f"origin/{branch}"])
    if head != origin_tip:
        raise SourcePinError(
            f"origin/{branch} in {repo} moved to {origin_tip or '?'} while pinning {commit}"
        )
    return replace(result, head=head, checked_out=True)


def _bearer_token(token_file):
    """The bearer a version endpoint behind auth needs, from a file holding either a raw token or an
    OAuth token response. Empty when no file was named, and a JSON body carrying no `access_token`
    yields nothing rather than the file's own contents."""
    if not token_file:
        return ""
    try:
        with open(token_file, encoding="utf-8") as token_handle:
            raw = token_handle.read().strip()
    except (OSError, UnicodeDecodeError) as unreadable:
        raise SourcePinError(f"could not read token file {token_file}: {unreadable}") from unreadable
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return raw
    return payload.get("access_token", "") if isinstance(payload, dict) else ""


def _fetch_version_body(url, token):
    """The version endpoint's response body, over verified TLS and without following redirects."""
    request = urllib.request.Request(url, headers={"Accept": "application/json, text/plain, */*"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with credentialed_http_mod.no_redirect_open(
            request, timeout=VERSION_ENDPOINT_TIMEOUT_SECONDS
        ) as response:
            return response.read().decode("utf-8", "replace")
    except Exception as exc:
        raise SourcePinError(f"could not GET {url}: {exc}") from exc


def _revision_from_body(body, labels):
    """`(revision, branch)` read from a version endpoint's body under the first of `labels` it carries.

    A JSON object is read by key, any other body as `label: value` lines. Both answer an empty
    revision when no label matches, which the caller refuses on.
    """
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict):
        labelled = {key: value for key, value in payload.items() if isinstance(value, str)}
    else:
        labelled = {}
        for line in body.splitlines():
            try:
                tokens = shlex.split(line)
            except ValueError:
                continue
            if len(tokens) == 2:
                labelled[tokens[0].removesuffix(":")] = tokens[1]
    revision = next((labelled[label] for label in labels if labelled.get(label)), "")
    return revision, labelled.get("branch", "")


def _resolve_version_endpoint(spec, sp, rp, repo, *, host, token_file, fetch, checkout):
    declared = (sp.endpoint or "").split(None, 1)  # drop a leading "GET "
    endpoint = declared[-1].strip() if declared else ""
    if not endpoint:
        raise SourcePinError(f"source_pin method 'version-endpoint' needs 'endpoint' (got {endpoint!r})")
    if not host:
        raise SourcePinError(
            f"version-endpoint entry for {repo!r} reads asset {sp.asset!r}, which has no address on this stand"
        )
    url = _root_host(host).rstrip("/") + "/" + endpoint.lstrip("/")
    labels = sp.commit_labels()

    body = _fetch_version_body(url, _bearer_token(token_file))
    revision, branch = _revision_from_body(body, labels)
    if not revision:
        raise SourcePinError(
            f"no {' / '.join(labels)} parsed from {url} (body starts: {body[:120]!r})"
        )

    revision = revision.strip()
    commit = _resolve_object_id_commit(rp, revision)
    if not commit and fetch:
        kernel_mod.sh(["git", "-C", rp, "fetch", "--all", "--quiet"])
        commit = _resolve_object_id_commit(rp, revision)
    if not commit:
        raise SourcePinError(
            f"commit {revision} not present in {repo} (re-run with fetch); resolved from {url}"
        )

    result = SourcePinResult(
        target=spec.name, repo=repo, commit=commit, method=SourcePinMethod.VERSION_ENDPOINT,
        branch=branch, endpoint=endpoint,
    )
    if not checkout:
        return result
    return replace(result, head=_checkout_resolved_commit(rp, repo, commit), checked_out=True)
