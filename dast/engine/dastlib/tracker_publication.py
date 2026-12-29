"""The external issue a confirmed finding is published as, and the run's record of it."""

from __future__ import annotations

import hashlib
import json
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
from dastlib.domain.check_result_models import ResultAddress, VerdictStatus
from dastlib.domain.workflow_models import RequiredOutput
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry.spec_models import TrackerPublication
from dastlib.run import lifecycle
from dastlib.scenarios import registry as scenarios_registry_mod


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
