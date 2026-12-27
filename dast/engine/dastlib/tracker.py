"""Mechanical Jira collection and bounded queries over the stored run artifact."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass

from dastlib import (
    atlassian as atlassian_mod,
    finding_sidecar,
    kernel as kernel_mod,
    org_config,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import host_scope as host_scope_mod
from dastlib.domain.artifact_models import TrackerSyncStatus as _SYNC
from dastlib.domain.check_result_models import ResultAddress, VerdictStatus
from dastlib.domain.workflow_models import RequiredOutput
from dastlib.findings import check_publication as check_publication_mod
from dastlib.run import lifecycle, scoped_assets as scoped_assets_mod
from dastlib.scenarios import registry as scenarios_registry_mod

#: Issue-tracker paging, used when the organisation states none. Named rather than written at the use
#: site so an organisation file and a test read the engine's number instead of restating it.
DEFAULT_PAGE_SIZE = 100
DEFAULT_MAX_ISSUES_PER_QUERY = 1000

ASSET_CLAUSE = "${asset_clause}"
KEY_CLAUSE = "${key_clause}"
JIRA_FIELDS = ["summary", "description", "status", "priority", "updated", "issuetype", "project", "labels"]


class TrackerRecordConflict(ValueError):
    """The finding was already bound to a different external issue."""


@dataclass(frozen=True)
class TrackerRecord:
    finding: str
    key: str
    url: str
    recorded_at: str
    source_verdict_id: str = ""


@dataclass(frozen=True)
class TrackerRecordPublication:
    record: TrackerRecord
    path: str
    rows: tuple[dict, ...]
    already_present: bool


@dataclass(frozen=True)
class TrackerQueryOutcome:
    record: dict
    issues: tuple[dict, ...]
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
    tracker: dict,
    resolved: dict,
    *,
    runs_dir: str,
    run_id: str,
    selected_assets_file: str,
) -> tuple[list[str], list[tuple[str, str]]]:
    assets = tracker.get("assets") if isinstance(tracker.get("assets"), dict) else {}
    bindings: list[tuple[str, str]] = []
    if assets.get("include_resolved_hosts", True):
        # Every host the run resolved: each asset's address on the tested tier, and the one host a run
        # without declared addresses was given.
        resolved_hosts = (*(resolved.get("addresses") or {}).values(), str(resolved.get("target_host") or ""))
        bindings.extend((host, host) for host in kernel_mod.dedup_keep_order(map(_hostname, resolved_hosts)))
    if assets.get("include_selected_assets"):
        bindings.extend(
            (asset, asset)
            for asset in _selected_assets(
                runs_dir=runs_dir,
                run_id=run_id,
                source_file=selected_assets_file,
            )
        )
    aliases = [str(value).strip() for value in assets.get("aliases") or [] if str(value).strip()]
    target_identity = _asset_identity(
        str(resolved.get("target_host") or resolved.get("target_name") or "")
    )
    # A target-wide alias can select relevant Jira issues, but on a dynamic perimeter it does not name
    # which concrete selected host can be re-tested. Keep it in JQL without inventing the target name as
    # a host; concrete selected terms remain the only regression bindings.
    alias_identity = "" if assets.get("include_selected_assets") else target_identity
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


def _normalise_issue(
    raw: dict,
    *,
    site_url: str,
    query: dict,
    matched_identity: str,
) -> dict:
    fields = raw.get("fields") if isinstance(raw.get("fields"), dict) else {}
    status = fields.get("status") if isinstance(fields.get("status"), dict) else {}
    status_category = status.get("statusCategory") if isinstance(status.get("statusCategory"), dict) else {}
    priority = fields.get("priority") if isinstance(fields.get("priority"), dict) else {}
    issue_type = fields.get("issuetype") if isinstance(fields.get("issuetype"), dict) else {}
    project = fields.get("project") if isinstance(fields.get("project"), dict) else {}
    summary = str(fields.get("summary") or "")
    key = str(raw.get("key") or "")
    return {
        "key": key,
        "summary": summary,
        "status": str(status.get("name") or ""),
        "status_category": str(status_category.get("name") or ""),
        "priority": str(priority.get("name") or ""),
        "updated": str(fields.get("updated") or ""),
        "issue_type": str(issue_type.get("name") or ""),
        "project": str(project.get("key") or ""),
        "labels": [str(value) for value in fields.get("labels") or []],
        "url": atlassian_mod.issue_url(site_url, key) if key else "",
        # This binding comes from the exact asset-scoped JQL request that returned the issue. Inferring it
        # from the subset of Jira text fields retained in this artifact loses matches from comments and
        # environment, while binding a target-wide alias invents a concrete regression host.
        "matched_assets": [matched_identity] if matched_identity else [],
        "query_ids": [str(query.get("id") or "")],
        "purposes": list(query.get("purposes") or []),
        "matches": [{
            "asset": matched_identity,
            "query_id": str(query.get("id") or ""),
            "purposes": list(query.get("purposes") or []),
            # The check this query declares for re-testing its issues, carried per match because that
            # is where the plan reads one: the issue itself records no work this engine performed.
            "skill": str(query.get("skill") or ""),
        }],
    }


def _merge_issue(existing: dict, incoming: dict) -> dict:
    for key in ("query_ids", "purposes", "matched_assets"):
        existing[key] = kernel_mod.dedup_keep_order([*(existing.get(key) or []), *(incoming.get(key) or [])])
    existing_matches = existing.setdefault("matches", [])
    seen = {
        (
            str(match.get("asset") or ""),
            str(match.get("query_id") or ""),
            tuple(match.get("purposes") or []),
        )
        for match in existing_matches
        if isinstance(match, dict)
    }
    for match in incoming.get("matches") or []:
        identity = (
            str(match.get("asset") or ""),
            str(match.get("query_id") or ""),
            tuple(match.get("purposes") or []),
        )
        if identity not in seen:
            existing_matches.append(match)
            seen.add(identity)
    return existing


def _request_groups(asset_bindings: list[tuple[str, str]]) -> list[tuple[str, list[str]]]:
    """Group equivalent terms while keeping each concrete regression identity in its own JQL request."""
    terms_by_identity: dict[str, list[str]] = {}
    for term, identity in asset_bindings:
        terms_by_identity.setdefault(identity, []).append(term)
    return [
        (identity, kernel_mod.dedup_keep_order(terms))
        for identity, terms in terms_by_identity.items()
    ]


def _run_tracker_query(
    query,
    *,
    client,
    client_failure,
    asset_terms,
    asset_bindings,
    page_size,
    issue_limit,
) -> TrackerQueryOutcome:
    query_id = str(query.get("id") or "")
    request_records = []
    issues_by_key: dict[str, dict] = {}
    failures = []
    groups = (
        _request_groups(asset_bindings)
        if ASSET_CLAUSE in str(query.get("jql") or "")
        else [("", asset_terms)]
    )
    if not groups:
        groups = [("", [])]
    selected_keys = []
    try:
        if client is None:
            raise atlassian_mod.AtlassianError(client_failure)
        combined_jql = render_jql(str(query.get("jql") or ""), asset_terms)
        raw_issues = client.jira_search(
            combined_jql,
            fields=JIRA_FIELDS,
            page_size=page_size,
            limit=issue_limit + 1,
        )
        selection_truncated = len(raw_issues) > issue_limit
        raw_issues = raw_issues[:issue_limit]
        selected = [
            _normalise_issue(raw, site_url=client.site_url, query=query, matched_identity="")
            for raw in raw_issues
        ]
        selected = [issue for issue in selected if issue["key"]]
        for issue in selected:
            if issue["key"] in issues_by_key:
                _merge_issue(issues_by_key[issue["key"]], issue)
            else:
                issues_by_key[issue["key"]] = issue
        selected_keys = list(issues_by_key)
        request_records.append({
            "kind": "selection",
            "asset": "",
            "jql_sha256": hashlib.sha256(combined_jql.encode()).hexdigest(),
            "status": _SYNC.PARTIAL.value if selection_truncated else _SYNC.COMPLETE.value,
            "issue_count": len(selected_keys),
            "truncated": selection_truncated,
        })
        if selection_truncated:
            failures.append(
                f"{query_id}: ordered result exceeded the configured {issue_limit}-issue limit"
            )
    except (atlassian_mod.AtlassianError, ValueError) as error:
        failures.append(f"{query_id}/selection: {error}")
        request_records.append({
            "kind": "selection",
            "asset": "",
            "status": _SYNC.FAILED.value,
            "error": str(error),
            "issue_count": 0,
        })

    for matched_identity, request_terms in (groups if selected_keys else []):
        try:
            jql = render_jql(
                str(query.get("jql") or ""), request_terms, keys=selected_keys
            )
            raw_issues = client.jira_search(
                jql,
                fields=JIRA_FIELDS,
                page_size=page_size,
                limit=issue_limit + 1,
            )
            normalised = [
                _normalise_issue(
                    raw,
                    site_url=client.site_url,
                    query=query,
                    matched_identity=matched_identity,
                )
                for raw in raw_issues
            ]
            normalised = [
                issue
                for issue in normalised
                if issue["key"] and issue["key"] in issues_by_key
            ]
            for issue in normalised:
                _merge_issue(issues_by_key[issue["key"]], issue)
            request_records.append({
                "kind": "attribution",
                "asset": matched_identity,
                "jql_sha256": hashlib.sha256(jql.encode()).hexdigest(),
                "status": _SYNC.COMPLETE.value,
                "issue_count": len(normalised),
                "truncated": False,
            })
        except (atlassian_mod.AtlassianError, ValueError) as error:
            failures.append(f"{query_id}/{matched_identity or 'unbound'}: {error}")
            request_records.append({
                "kind": "attribution",
                "asset": matched_identity,
                "status": _SYNC.FAILED.value,
                "error": str(error),
                "issue_count": 0,
            })

    successful_requests = sum(
        record["status"] in _SYNC.usable() for record in request_records
    )
    query_failed = any(record["status"] != _SYNC.COMPLETE.value for record in request_records)
    return TrackerQueryOutcome(
        record={
            "id": query_id,
            "purposes": list(query.get("purposes") or []),
            "status": _SYNC.PARTIAL.value if query_failed and successful_requests else (
                _SYNC.FAILED.value if query_failed else _SYNC.COMPLETE.value
            ),
            "issue_count": len(issues_by_key),
            "truncated": any(record.get("truncated") for record in request_records),
            "requests": request_records,
        },
        issues=tuple(issues_by_key.values()),
        failures=tuple(failures),
    )


def known_issues_path(runs_dir: str, run_id: str) -> str:
    return run_folder.known_issues_file(runs_dir, run_id)


def cmd_tracker_record(args, *, runs_dir: str, org: dict, redactor):
    """Record the external issue created for one confirmed perimeter finding."""
    try:
        record = store_tracker_record(
            runs_dir, args.run_id, finding=args.finding, key=args.key, url=args.url,
            org=org, redactor=redactor)
    except TrackerRecordConflict as error:
        print(f"tracker-record: {error}", file=sys.stderr)
        return 4
    except ValueError as error:
        print(f"tracker-record: {error}", file=sys.stderr)
        return 3
    print(f"tracker record -> {record.key}")
    return 0


def store_tracker_record(runs_dir, run_id, *, finding, key, url, org, redactor, source_verdict_id=""):
    """Validate and idempotently persist an already-created external issue identity."""
    with lifecycle.transaction(runs_dir, run_id):
        publication = validate_tracker_record(
            runs_dir, run_id, finding=finding, key=key, url=url, org=org, redactor=redactor,
            source_verdict_id=source_verdict_id)
        rows = list(publication.rows)
        if not publication.already_present:
            rows.append(asdict(publication.record))
        payload = kernel_mod.json_file_or_default(publication.path, {})
        payload.update(version=1, run_id=run_id, records=rows)
        lifecycle.atomic_store(publication.path, payload)
        return publication.record


def record_matches(results, record, source_verdict_id):
    """Whether a stored tracker record is the external issue for the assigned source verdict among `results`."""
    return results.same_result(
        ResultAddress(verdict_id=source_verdict_id, item=record.get("finding", "")),
        ResultAddress(verdict_id=record.get("source_verdict_id", ""), item=record.get("finding", "")),
    )


def recorded_issues(runs_dir, run_id, source_verdict_id, results):
    """The keys of the external issues this run created for one verdict."""
    recorded = kernel_mod.json_file_or_default(run_folder.tracker_created_file(runs_dir, run_id), {})
    return tuple(
        row["key"] for row in recorded.get("records", [])
        if row.get("key") and record_matches(results, row, source_verdict_id)
    )


def _publication_source(runs_dir, run_id, finding, source_verdict_id):
    """The confirmed verdict an external issue is published for, and the run's verdicts it was read from.

    Read through the refusing reader, once, and handed to every later step: what follows writes an
    external issue, and a torn verdicts file must stop that rather than read as some other answer.
    """
    armed = run_folder.armed_target_spec(runs_dir, run_id) or {}
    tracker = armed.get("tracker") if isinstance(armed, dict) else None
    try:
        scenario = scenarios_registry_mod.resolve(
            scenarios_registry_mod.scenario_type_for(armed))
        tracker_owned = bool(scenario.audit_requirements().tracker_record)
    except (scenarios_registry_mod.UnknownScenario, ValueError):
        tracker_owned = False
    if not tracker_owned or not isinstance(tracker, dict) or not tracker.get("enabled"):
        raise ValueError("this scenario does not declare an enabled tracker workflow")
    results = check_publication_mod.recorded_results(runs_dir, run_id)
    source = results.select(verdict_id=source_verdict_id, item=finding)
    if source is None or source.status != VerdictStatus.VULN or source.item != finding:
        raise ValueError("finding is not a current confirmed vuln")
    return source, results


def validate_tracker_record(runs_dir, run_id, *, finding, key, url, org, redactor, source_verdict_id=""):
    """Validate one tracker binding without publishing it."""
    source, recorded = _publication_source(runs_dir, run_id, finding, source_verdict_id)
    if not re.fullmatch(r"[A-Z][A-Z0-9]+-\d+", key):
        raise ValueError("issue key is invalid")
    site = atlassian_mod.site_url(org or {})
    if not site or url != atlassian_mod.issue_url(site, key):
        raise ValueError("issue URL is outside the configured tracker")
    path = run_folder.tracker_created_file(runs_dir, run_id)
    payload = kernel_mod.json_file_or_default(path, {})
    rows = payload.get("records") if isinstance(payload, dict) else []
    rows = [row for row in (rows or []) if isinstance(row, dict)]
    assigned = ResultAddress(verdict_id=source.identity, item=finding)
    current = next(
        (
            row
            for row in rows
            if recorded.same_result(
                assigned, ResultAddress(verdict_id=row.get("source_verdict_id", ""), item=row.get("finding", ""))
            )
        ),
        None,
    )
    record = TrackerRecord(
        finding=redactor(str(finding)),
        key=redactor(str(key)),
        url=redactor(str(url)),
        recorded_at=kernel_mod.now_iso(),
        source_verdict_id=source.identity,
    )
    if current is not None and (
        current.get("key") != record.key or current.get("url") != record.url
    ):
        raise TrackerRecordConflict("finding already has a different tracker record")
    return TrackerRecordPublication(
        record=record,
        path=path,
        rows=tuple(rows),
        already_present=current is not None,
    )


def publish_report_issue(layout, run_id, job, finding, *, client_factory=atlassian_mod.client_from_org):
    """Create at most once; after an uncertain POST, reconcile its exact remote publication marker."""
    path = run_folder.tracker_created_file(layout.runs_dir, run_id)
    if not _publication_is_owed(layout, run_id, job, path):
        return
    org = org_config.load_org_config(layout.project_root)
    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    identity = hashlib.sha256(f"{run_id}:{job.source_verdict_id}".encode()).hexdigest()
    label = "dast-" + identity
    body = _issue_body(layout, run_id, finding, redactor=redactor, label=label)
    digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    marker = {"id": identity, "digest": digest}
    body["properties"] = [{"key": "dast-publication", "value": marker}]
    try:
        client = client_factory(org, "jira_write")
    except atlassian_mod.AtlassianError as error:
        raise ValueError(f"tracker publication credentials unavailable: {error}") from error
    intent = _record_publication_intent(layout, run_id, job, path, identity=identity, digest=digest)
    if intent.already_published:
        return
    key = _create_or_reconcile(client, prior=intent.prior, body=body, label=label, marker=marker)
    store_tracker_record(layout.runs_dir, run_id, finding=job.queue_item, source_verdict_id=job.source_verdict_id,
                         key=key, url=atlassian_mod.issue_url(client.site_url, key), org=org, redactor=redactor)


@dataclass(frozen=True)
class _PublicationIntent:
    """What this run's own intent ledger says about one external issue.

    `prior` is the intent an earlier attempt recorded and could not confirm — its presence is what
    sends the next attempt to reconcile the remote issue instead of creating a second one.
    """

    already_published: bool
    prior: dict | None = None


def _publication_is_owed(layout, run_id, job, path):
    """Whether this job still owes an external issue, and may ask for one."""
    if RequiredOutput.TRACKER_RECORD_INPUTS not in job.required_outputs:
        return False
    if not job.source_verdict_id:
        raise ValueError("tracker publication requires an engine-assigned source verdict ID")
    _source, results = _publication_source(layout.runs_dir, run_id, job.queue_item, job.source_verdict_id)
    with lifecycle.transaction(layout.runs_dir, run_id):
        recorded = kernel_mod.json_file_or_default(path, {})
        if _has_record_for(recorded, job.source_verdict_id):
            return False
    matches = finding_sidecar.for_result_identity(
        finding_sidecar.for_run(layout.reports_dir, run_id), item=job.queue_item,
        target=job.scope[0], verdict_id=job.source_verdict_id,
        results=results,
    )
    # The applicator must publish the validated local report before requesting an external write.
    return len(matches) == 1


def _has_record_for(payload, source_verdict_id):
    return any(row.get("source_verdict_id") == source_verdict_id for row in payload.get("records", []))


def _issue_body(layout, run_id, finding, *, redactor, label):
    armed = run_folder.armed_target_spec(layout.runs_dir, run_id) or {}
    publication = (armed.get("tracker") or {}).get("publication")
    if not isinstance(publication, dict):
        raise ValueError("tracker.publication needs an explicit project_key and issue_type_id")
    from dastlib.registry.spec_models import TrackerPublication

    policy = TrackerPublication.model_validate(publication)
    return redactor.payload({
        "fields": {
            "project": {"key": policy.project_key}, "issuetype": {"id": policy.issue_type_id},
            "summary": str(finding["title"])[:255], "labels": [label],
            "description": {"type": "doc", "version": 1, "content": [{
                "type": "codeBlock", "content": [{"type": "text", "text": json.dumps(finding, ensure_ascii=False)}],
            }]},
        },
    })


def _record_publication_intent(layout, run_id, job, path, *, identity, digest):
    """Write down what is about to be created, so an uncertain POST is reconciled rather than repeated."""
    with lifecycle.transaction(layout.runs_dir, run_id):
        payload = kernel_mod.json_file_or_default(path, {})
        if _has_record_for(payload, job.source_verdict_id):
            return _PublicationIntent(already_published=True)
        intents = payload.setdefault("publications", {})
        prior = intents.get(identity)
        if prior is not None and prior["digest"] != digest:
            raise TrackerRecordConflict("tracker publication content changed after its intent was recorded")
        if prior is None:
            intents[identity] = {"digest": digest, "source_verdict_id": job.source_verdict_id,
                                 "requested_at": kernel_mod.now_iso()}
            lifecycle.atomic_store(path, payload)
    return _PublicationIntent(already_published=False, prior=prior)


def _create_or_reconcile(client, *, prior, body, label, marker):
    """Create the issue, or find the one a previous uncertain attempt may already have created."""
    try:
        if prior is None:
            created = client.request_json("/rest/api/3/issue", method="POST", payload=body, idempotent=False)
            key = str(created.get("key") or "")
        else:
            found = client.jira_search(f'labels = "{label}"', fields=["key"], page_size=2, limit=2)
            if len(found) != 1:
                raise TrackerRecordConflict(
                    "uncertain tracker create; reconcile by exact publication marker before retry"
                )
            key = str(found[0].get("key") or "")
        if not re.fullmatch(r"[A-Z][A-Z0-9]+-\d+", key):
            raise TrackerRecordConflict("tracker did not return one valid issue key")
        proof = client.request_json(f"/rest/api/3/issue/{key}/properties/dast-publication")
        if proof.get("value") != marker:
            raise TrackerRecordConflict("remote issue does not prove the accepted publication identity")
    except atlassian_mod.AtlassianError as error:
        raise ValueError(f"tracker publication unconfirmed: {error}") from error
    return key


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
    resolved = kernel_mod.jload(run_folder.resolved_target_file(runs_dir, args.run_id), {})
    tracker = armed.get("tracker")
    if not os.path.isdir(run_dir) or not isinstance(tracker, dict) or not tracker.get("enabled"):
        print(f"tracker-sync: run {args.run_id!r} has no enabled armed target tracker", file=sys.stderr)
        return 3

    try:
        asset_terms, asset_bindings = _asset_inputs(
            tracker,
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
    issues_by_key: dict[str, dict] = {}
    failures = []
    try:
        client = atlassian_mod.client_from_org(org, "jira")
    except atlassian_mod.AtlassianError as error:
        client = None
        failures.append(str(error))

    for query in tracker.get("queries") or []:
        outcome = _run_tracker_query(
            query,
            client=client,
            client_failure=failures[0] if client is None else "",
            asset_terms=asset_terms,
            asset_bindings=asset_bindings,
            page_size=page_size,
            issue_limit=issue_limit,
        )
        failures.extend(outcome.failures)
        for issue in outcome.issues:
            if issue["key"] in issues_by_key:
                _merge_issue(issues_by_key[issue["key"]], issue)
            else:
                issues_by_key[issue["key"]] = issue
        query_records.append(outcome.record)
    usable_count = sum(record["status"] in _SYNC.usable() for record in query_records)
    status = _SYNC.COMPLETE.value if not failures else (
        _SYNC.PARTIAL.value if usable_count else _SYNC.FAILED.value
    )
    payload = {
        "version": 1,
        "run_id": args.run_id,
        "target_name": str(resolved.get("target_name") or armed.get("name") or ""),
        "status": status,
        "fetched_at": kernel_mod.now_utc_z(),
        "asset_terms": asset_terms,
        "queries": query_records,
        "issues": sorted(issues_by_key.values(), key=lambda issue: issue["key"]),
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
