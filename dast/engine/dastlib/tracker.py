"""Mechanical Jira collection and bounded queries over the stored run artifact."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, replace
from enum import StrEnum

from dastlib import (
    atlassian as atlassian_mod,
    kernel as kernel_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.artifact_models import TrackerSyncStatus as _SYNC
from dastlib.domain.resolved_target_models import ResolvedTarget
from dastlib.registry.spec_models import TrackerAssets, TrackerQuery
from dastlib.run import scoped_assets as scoped_assets_mod

#: Issue-tracker paging, used when the organisation states none. Named rather than written at the use
#: site so an organisation file and a test read the engine's number instead of restating it.
DEFAULT_PAGE_SIZE = 100
DEFAULT_MAX_ISSUES_PER_QUERY = 1000

ASSET_CLAUSE = "${asset_clause}"
KEY_CLAUSE = "${key_clause}"
JIRA_FIELDS = ["summary", "description", "status", "priority", "updated", "issuetype", "project", "labels"]


@dataclass(frozen=True)
class TrackerMatch:
    """One query that returned an issue, and the asset it was asked about; blank for the selecting query."""

    asset: str
    query_id: str
    purposes: tuple[str, ...]

    def to_wire(self) -> dict:
        return {"asset": self.asset, "query_id": self.query_id, "purposes": list(self.purposes)}


@dataclass(frozen=True)
class TrackerIssue:
    """One Jira issue and every query that returned it."""

    key: str
    summary: str
    status: str
    status_category: str
    priority: str
    updated: str
    issue_type: str
    project: str
    labels: tuple[str, ...]
    url: str
    matches: tuple[TrackerMatch, ...]

    @classmethod
    def from_jira(cls, raw: dict, *, site_url: str, match: TrackerMatch) -> TrackerIssue:
        """`match` comes from the exact asset-scoped JQL request that returned the issue. Inferring the asset
        from the subset of Jira text fields retained in this artifact loses matches from comments and
        environment, while binding a target-wide alias invents a concrete host."""
        fields = _object(raw, "fields")
        status = _object(fields, "status")
        key = str(raw.get("key") or "")
        return cls(
            key=key,
            summary=str(fields.get("summary") or ""),
            status=str(status.get("name") or ""),
            status_category=str(_object(status, "statusCategory").get("name") or ""),
            priority=str(_object(fields, "priority").get("name") or ""),
            updated=str(fields.get("updated") or ""),
            issue_type=str(_object(fields, "issuetype").get("name") or ""),
            project=str(_object(fields, "project").get("key") or ""),
            labels=tuple(str(value) for value in fields.get("labels") or []),
            url=atlassian_mod.issue_url(site_url, key) if key else "",
            matches=(match,),
        )

    def also_matched(self, other: TrackerIssue) -> TrackerIssue:
        return replace(self, matches=tuple(dict.fromkeys((*self.matches, *other.matches))))

    def to_wire(self) -> dict:
        return {
            **asdict(self),
            "labels": list(self.labels),
            "matched_assets": kernel_mod.dedup_keep_order(match.asset for match in self.matches if match.asset),
            "query_ids": kernel_mod.dedup_keep_order(match.query_id for match in self.matches),
            "purposes": kernel_mod.dedup_keep_order(
                purpose for match in self.matches for purpose in match.purposes),
            "matches": [match.to_wire() for match in self.matches],
        }


class _IssueLedger(dict[str, TrackerIssue]):
    """Issues by key, one entry per issue however many queries returned it."""

    def add(self, issue: TrackerIssue) -> None:
        known = self.get(issue.key)
        self[issue.key] = known.also_matched(issue) if known else issue


def _object(record: dict, name: str) -> dict:
    value = record.get(name)
    return value if isinstance(value, dict) else {}


@dataclass(frozen=True)
class TrackerQueryOutcome:
    record: dict
    issues: tuple[TrackerIssue, ...]
    failures: tuple[str, ...]


def _hostname(value: str) -> str:
    try:
        return (host_scope_mod.split_address(value).hostname or "").lower()
    except ValueError:
        return ""


def _asset_identity(value: str) -> str:
    return _hostname(value) or str(value).strip().lower()


def _selected_assets(*, runs_dir: str, run_id: str, source_file: str) -> list[str]:
    """Freeze the scenario-resolved selection before using it as this run's Jira surface."""
    if not source_file and not os.path.exists(run_folder.scoped_assets_file(runs_dir, run_id)):
        raise scoped_assets_mod.ScopedAssetsMismatch(
            "tracker-sync requires --assets-file before the run has a frozen selected surface"
        )
    rows = scoped_assets_mod.freeze_or_validate(
        runs_dir=runs_dir, run_id=run_id, source_file=source_file,
    )
    return [_asset_identity(str(value)) for value in rows if str(value).strip()]


def _asset_inputs(
    assets: TrackerAssets,
    resolved: ResolvedTarget,
    *,
    runs_dir: str,
    run_id: str,
    selected_assets_file: str,
) -> tuple[list[str], list[tuple[str, str]]]:
    bindings: list[tuple[str, str]] = []
    if assets.include_resolved_hosts:
        # Every host the run resolved: each asset's address on the tested tier, and the one host a run
        # without declared addresses was given.
        resolved_hosts = (*resolved.addresses.values(), resolved.target_host)
        bindings.extend((host, host) for host in kernel_mod.dedup_keep_order(map(_hostname, resolved_hosts)))
    if assets.include_selected_assets:
        bindings.extend(
            (asset, asset)
            for asset in _selected_assets(
                runs_dir=runs_dir,
                run_id=run_id,
                source_file=selected_assets_file,
            )
        )
    aliases = [str(value).strip() for value in assets.aliases if str(value).strip()]
    target_identity = _asset_identity(resolved.target_host or resolved.target_name)
    # A target-wide alias can select relevant Jira issues, but on a dynamic perimeter it does not name
    # which concrete selected host the issue is about. Keep it in JQL without inventing the target name as
    # a host; concrete selected terms remain the only asset bindings.
    alias_identity = "" if assets.include_selected_assets else target_identity
    bindings.extend((alias, alias_identity) for alias in aliases)
    bindings = list(dict.fromkeys(bindings))
    return kernel_mod.dedup_keep_order(term for term, _identity in bindings), bindings


def _jql_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def render_jql(template: str, asset_terms: list[str], *, keys: list[str] | None = None) -> str:
    if ASSET_CLAUSE not in template:
        return template.strip()
    if not asset_terms:
        raise ValueError("JQL requires ${asset_clause}, but this run resolved no asset terms")
    clause = "(" + " OR ".join(f'text ~ "{_jql_quote(term)}"' for term in asset_terms) + ")"
    if KEY_CLAUSE not in template:
        raise ValueError("JQL requires ${key_clause} for deterministic issue attribution")
    key_clause = "" if keys is None else (
        "AND key in (" + ", ".join(f'"{_jql_quote(key)}"' for key in keys) + ")"
    )
    return template.replace(ASSET_CLAUSE, clause).replace(KEY_CLAUSE, key_clause).strip()


def _request_groups(asset_bindings: list[tuple[str, str]]) -> list[tuple[str, list[str]]]:
    """Group equivalent terms while keeping each concrete asset identity in its own JQL request."""
    terms_by_identity: dict[str, list[str]] = {}
    for term, identity in asset_bindings:
        terms_by_identity.setdefault(identity, []).append(term)
    return [
        (identity, kernel_mod.dedup_keep_order(terms))
        for identity, terms in terms_by_identity.items()
    ]


class TrackerRequestKind(StrEnum):
    """What one Jira request of a query was asked for."""

    #: Which issues the query returns at all.
    SELECTION = "selection"
    #: Which of those issues are about one asset.
    ATTRIBUTION = "attribution"


@dataclass(frozen=True)
class TrackerRequest:
    """One Jira request, as the run's artifact records it."""

    kind: TrackerRequestKind
    asset: str = ""
    issue_count: int = 0
    truncated: bool = False
    jql: str = ""
    error: str | None = None

    @property
    def status(self) -> _SYNC:
        if self.error is not None:
            return _SYNC.FAILED
        return _SYNC.PARTIAL if self.truncated else _SYNC.COMPLETE

    def to_wire(self) -> dict:
        record = {"kind": self.kind.value, "asset": self.asset, "status": self.status.value,
                  "issue_count": self.issue_count}
        if self.error is not None:
            return record | {"error": self.error}
        return record | {"jql_sha256": hashlib.sha256(self.jql.encode()).hexdigest(), "truncated": self.truncated}


class _TrackerQueryRun:
    """One reviewed query against Jira: the issues it selects, then which asset each of them is about."""

    def __init__(self, query: TrackerQuery, *, client, client_failure, asset_terms, asset_bindings, page_size,
                 issue_limit):
        self.query = query
        self.client = client
        self.client_failure = client_failure
        self.asset_terms = asset_terms
        self.groups = _request_groups(asset_bindings) if ASSET_CLAUSE in query.jql else [("", asset_terms)]
        self.page_size = page_size
        self.issue_limit = issue_limit
        self.match = TrackerMatch("", query.id, tuple(str(purpose) for purpose in query.purposes))
        self.issues = _IssueLedger()
        self.requests: list[TrackerRequest] = []
        self.failures: list[str] = []

    def outcome(self) -> TrackerQueryOutcome:
        self._select()
        selected = list(self.issues)
        for asset, terms in (self.groups or [("", [])]) if selected else ():
            self._attribute(asset, terms, selected)
        statuses = [request.status for request in self.requests]
        usable = any(status.value in _SYNC.usable() for status in statuses)
        incomplete = any(status is not _SYNC.COMPLETE for status in statuses)
        status = _SYNC.COMPLETE if not incomplete else _SYNC.PARTIAL if usable else _SYNC.FAILED
        return TrackerQueryOutcome(
            record={
                "id": self.query.id,
                "purposes": list(self.match.purposes),
                "status": status.value,
                "issue_count": len(self.issues),
                "truncated": any(request.truncated for request in self.requests),
                "requests": [request.to_wire() for request in self.requests],
            },
            issues=tuple(self.issues.values()),
            failures=tuple(self.failures),
        )

    def _select(self):
        try:
            if self.client is None:
                raise atlassian_mod.AtlassianError(self.client_failure)
            jql = render_jql(self.query.jql, self.asset_terms)
            found = self._search(jql)
        except (atlassian_mod.AtlassianError, ValueError) as error:
            self._failed(TrackerRequestKind.SELECTION, "", error, source="selection")
            return
        for raw in found[: self.issue_limit]:
            issue = self._issue(raw, self.match)
            if issue.key:
                self.issues.add(issue)
        truncated = len(found) > self.issue_limit
        self.requests.append(TrackerRequest(
            TrackerRequestKind.SELECTION, issue_count=len(self.issues), truncated=truncated, jql=jql))
        if truncated:
            self.failures.append(
                f"{self.query.id}: ordered result exceeded the configured {self.issue_limit}-issue limit")

    def _attribute(self, asset, terms, selected):
        """Record which of the `selected` issues Jira returns for this asset's own terms."""
        try:
            jql = render_jql(self.query.jql, terms, keys=selected)
            found = self._search(jql)
        except (atlassian_mod.AtlassianError, ValueError) as error:
            self._failed(TrackerRequestKind.ATTRIBUTION, asset, error, source=asset or "unbound")
            return
        match = replace(self.match, asset=asset)
        attributed = [issue for raw in found if (issue := self._issue(raw, match)).key in self.issues]
        for issue in attributed:
            self.issues.add(issue)
        self.requests.append(TrackerRequest(
            TrackerRequestKind.ATTRIBUTION, asset=asset, issue_count=len(attributed), jql=jql))

    def _search(self, jql):
        """One more than the limit is asked for, which is how a longer result is told from a full one."""
        return self.client.jira_search(
            jql, fields=JIRA_FIELDS, page_size=self.page_size, limit=self.issue_limit + 1)

    def _issue(self, raw, match):
        return TrackerIssue.from_jira(raw, site_url=self.client.site_url, match=match)

    def _failed(self, kind, asset, error, *, source):
        self.failures.append(f"{self.query.id}/{source}: {error}")
        self.requests.append(TrackerRequest(kind, asset=asset, error=str(error)))


def known_issues_path(runs_dir: str, run_id: str) -> str:
    return run_folder.known_issues_file(runs_dir, run_id)


def cmd_tracker_sync(
    args,
    *,
    runs_dir: str,
    org: dict,
    project_root: str,
    database_path: str,
):
    path = known_issues_path(runs_dir, args.run_id)
    if os.path.exists(path) and not args.refresh:
        payload = kernel_mod.jload(path, {})
        print(
            f"tracker sync cached -> {path}  "
            f"({payload.get('status', 'unknown')}, {len(payload.get('issues') or [])} issue(s))"
        )
        return 0

    run_dir = run_folder.run_dir(runs_dir, args.run_id)
    armed = run_folder.armed_target_spec(runs_dir, args.run_id) or {}
    resolved = ResolvedTarget.model_validate(
        kernel_mod.jload(run_folder.resolved_target_file(runs_dir, args.run_id), {}))
    tracker = armed.get("tracker")
    if not os.path.isdir(run_dir) or not isinstance(tracker, dict) or not tracker.get("enabled"):
        print(f"tracker-sync: run {args.run_id!r} has no enabled armed target tracker", file=sys.stderr)
        return 3

    try:
        asset_terms, asset_bindings = _asset_inputs(
            TrackerAssets.model_validate(_object(tracker, "assets")),
            resolved,
            runs_dir=runs_dir,
            run_id=args.run_id,
            selected_assets_file=getattr(args, "assets_file", "") or "",
        )
    except scoped_assets_mod.ScopedAssetsMismatch as error:
        print(f"tracker-sync: {error}", file=sys.stderr)
        return 3
    org_tracker = org.get("tracker") if isinstance(org, dict) else None
    page_size = int((org_tracker or {}).get("page_size") or DEFAULT_PAGE_SIZE)
    issue_limit = int((org_tracker or {}).get("max_issues_per_query") or DEFAULT_MAX_ISSUES_PER_QUERY)
    query_records = []
    issues = _IssueLedger()
    failures = []
    try:
        client = atlassian_mod.client_from_org(org, "jira")
    except atlassian_mod.AtlassianError as error:
        client = None
        failures.append(str(error))

    for query in tracker.get("queries") or []:
        outcome = _TrackerQueryRun(
            TrackerQuery.armed(query),
            client=client,
            client_failure=failures[0] if client is None else "",
            asset_terms=asset_terms,
            asset_bindings=asset_bindings,
            page_size=page_size,
            issue_limit=issue_limit,
        ).outcome()
        failures.extend(outcome.failures)
        for issue in outcome.issues:
            issues.add(issue)
        query_records.append(outcome.record)
    usable_count = sum(record["status"] in _SYNC.usable() for record in query_records)
    status = _SYNC.COMPLETE.value if not failures else (
        _SYNC.PARTIAL.value if usable_count else _SYNC.FAILED.value
    )
    payload = {
        "version": 1,
        "run_id": args.run_id,
        "target_name": resolved.target_name or str(armed.get("name") or ""),
        "status": status,
        "fetched_at": kernel_mod.now_utc_z(),
        "asset_terms": asset_terms,
        "queries": query_records,
        "issues": [issues[key].to_wire() for key in sorted(issues)],
        "failures": failures,
    }
    redactor = secret_scrub_mod.project_redactor(project_root, database_path)
    payload = redactor.payload(payload)
    payload["redaction"] = redactor.status
    os.makedirs(os.path.dirname(path), exist_ok=True)
    kernel_mod.atomic_jdump(path, payload, sort_keys=True)
    print(f"tracker sync -> {path}  ({status}, {len(payload['issues'])} issue(s))")
    for failure in failures:
        print(f"  tracker source degraded: {failure}")
    return 0


def cmd_tracker_issues(args, *, runs_dir: str):
    payload = kernel_mod.jload(known_issues_path(runs_dir, args.run_id), {})
    if not isinstance(payload, dict) or "issues" not in payload:
        print(f"tracker-issues: run {args.run_id!r} has no tracker artifact", file=sys.stderr)
        return 3
    rows = [row for row in payload.get("issues") or [] if isinstance(row, dict)]
    if args.key:
        rows = [row for row in rows if row.get("key") == args.key]
    if args.asset and args.purpose:
        needle = _asset_identity(args.asset)
        rows = [
            row for row in rows
            if any(
                needle == _asset_identity(str(match.get("asset") or ""))
                and args.purpose in (match.get("purposes") or [])
                for match in row.get("matches") or []
                if isinstance(match, dict)
            )
        ]
    elif args.asset:
        needle = _asset_identity(args.asset)
        rows = [
            row
            for row in rows
            if needle in {_asset_identity(str(asset)) for asset in row.get("matched_assets") or []}
        ]
    if args.purpose and not args.asset:
        rows = [row for row in rows if args.purpose in (row.get("purposes") or [])]
    if args.candidate:
        terms = set(re.findall(r"[a-z0-9]{4,}", args.candidate.lower()))
        rows.sort(
            key=lambda row: -len(terms & set(re.findall(r"[a-z0-9]{4,}", str(row.get("summary") or "").lower())))
        )
    rows = rows[: args.limit]
    print(json.dumps({"status": payload.get("status"), "issues": rows}, indent=2))
    return 0
