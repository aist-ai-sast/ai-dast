"""Schema and delivery-quality validation for AIST exports."""

from __future__ import annotations

import collections.abc
import math

from dastlib import finding_sidecar
from dastlib.domain import (
    aist_envelope as aist_envelope_mod,
    analysis_models as analysis_models_mod,
    finding_models as finding_models_mod,
    plan_models as plan_models_mod,
)
from dastlib.domain.aist_envelope import ExclusionCode, Refusal
from dastlib.domain.retest_models import RetestAnswer
from dastlib.findings.aist_models import (
    GENERIC_FINDING_FIELDS,
    PUBLISHED_WIDTHS,
    ReportValidation,
    RunMetadata,
)

# Each vocabulary is declared once, on the finding field that holds it.
SEVERITY_CHOICES = set(finding_sidecar.GRADES)
PROD_STATUS_CHOICES = set(analysis_models_mod.PROD_STATUSES)
CONTENT_REQUIRED = {"title", "severity", "description"}
#: The vocabularies `domain.plan_models` declares for the terminal outcome's quality fields. The
#: finalizer writes one value to the outcome and to the envelope, so refusing the envelope's copy here
#: against the same declaration is what keeps the two from drifting.
DELIVERY_QUALITIES = plan_models_mod.DELIVERY_QUALITIES
AUDIT_STATES = plan_models_mod.AUDIT_STATES
QUALITY_FIELDS = frozenset(plan_models_mod.QUALITY_FIELDS)


#: The width the consuming platform stores a section's `version` in.
SECTION_VERSION_WIDTH = 100


def envelope_findings(report):
    """Every finding an envelope carries, or None when it carries no findings list at all.

    An envelope published for a target declaring several repository keys groups its findings into one
    section per key; one declaring a single key, or none, carries a flat list. Every reader of a report
    asks this instead of one shape's key, because reading `findings` off a sectioned envelope answers
    "no findings" for a run that found some — which is worse than failing.

    None is the answer for an envelope that is neither shape, which is the condition its readers refuse
    on; an envelope that is a valid shape and carries nothing answers with an empty list.
    """
    if not isinstance(report, dict):
        return None
    sections = report.get("results")
    if isinstance(sections, list):
        return [
            finding
            for section in sections
            if isinstance(section, dict) and isinstance(section.get("findings"), list)
            for finding in section["findings"]
        ]
    flat = report.get("findings")
    return list(flat) if isinstance(flat, list) else None


def carries_results(report):
    """Whether an envelope has anything to deliver: a finding, or what a check said about a re-tested one."""
    retests = report.get("retests") if isinstance(report, dict) else None
    return bool(envelope_findings(report)) or any(
        RetestAnswer.model_validate(answer).answered for answer in retests or ())


def _is_choice(value, choices):
    return isinstance(value, collections.abc.Hashable) and value in choices


def _identity_and_content_errors(finding):
    errors = []
    for identity in ("item", "target", "check_id"):
        if not isinstance(finding.get(identity), str) or not finding[identity].strip():
            errors.append(Refusal(f"{identity} must be a nonblank string", ExclusionCode.INVALID_FIELD_VALUE))
    missing = sorted(
        key
        for key in CONTENT_REQUIRED
        if key not in finding or not isinstance(finding.get(key), str) or not finding.get(key).strip()
    )
    if missing:
        errors.append(Refusal(f"missing required field(s): {missing}", ExclusionCode.MISSING_REQUIRED_FIELD))
    return errors


def _declaration_and_choice_errors(finding):
    errors = []
    undeclared = sorted(set(finding) - GENERIC_FINDING_FIELDS)
    if undeclared:
        errors.append(Refusal(
            f"undeclared field(s): {undeclared} — every key is copied into the published envelope, and the "
            "consuming platform refuses a report carrying a field it has no column for. Declare the field on "
            "the finding field that feeds it (`published(...)`) and add it to `GenericFinding`, or drop it; "
            "`dast report-format` prints what is declared today",
            ExclusionCode.UNDECLARED_FIELD,
        ))
    if "severity" in finding and not _is_choice(finding["severity"], SEVERITY_CHOICES):
        errors.append(Refusal(
            f"severity {finding['severity']!r} not in {sorted(SEVERITY_CHOICES)}",
            ExclusionCode.INVALID_FIELD_VALUE,
        ))
    if not _is_choice(finding.get("prod_status"), (None, *PROD_STATUS_CHOICES)):
        errors.append(Refusal(
            f"prod_status {finding['prod_status']!r} not in {sorted(PROD_STATUS_CHOICES)}",
            ExclusionCode.INVALID_FIELD_VALUE,
        ))
    return errors


def _endpoint_and_impact_errors(finding):
    errors = []
    if finding.get("endpoints") is not None:
        endpoints = finding["endpoints"]
        if not isinstance(endpoints, list) or not all(isinstance(endpoint, dict) for endpoint in endpoints):
            errors.append(Refusal(
                "endpoints must be a list of structured endpoint mappings",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    if finding.get("impact") is not None:
        impact = finding["impact"]
        if not isinstance(impact, list) or not all(isinstance(item, str) for item in impact):
            errors.append(Refusal(
                "impact must be a list of bullet strings, not a single string",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    if finding.get("steps_to_reproduce") is not None:
        steps = finding["steps_to_reproduce"]
        if not isinstance(steps, list) or not all(isinstance(step, (str, dict)) for step in steps):
            errors.append(Refusal(
                "steps_to_reproduce must be a list of steps (strings or {action, request, expect} mappings), "
                "not a single string",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    return errors


def _reference_errors(finding):
    errors = []
    if finding.get("references") is not None:
        references = finding["references"]
        if not isinstance(references, list) or not all(isinstance(reference, str) for reference in references):
            errors.append(Refusal(
                "references must be a list of reference strings, not a single string",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    if finding.get("vulnerability_ids") is not None:
        identifiers = finding["vulnerability_ids"]
        if not isinstance(identifiers, list) or not all(isinstance(identifier, str) for identifier in identifiers):
            errors.append(Refusal(
                "vulnerability_ids must be a list of CVE identifier strings",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    return errors


def _score_errors(finding):
    errors = []
    if finding.get("cvssv3_score") is not None:
        try:
            numeric = math.isfinite(float(finding["cvssv3_score"]))
        except (TypeError, ValueError, OverflowError):
            numeric = False
        if not numeric:
            errors.append(Refusal(
                f"the CVSS score {finding['cvssv3_score']!r} is not numeric",
                ExclusionCode.INVALID_FIELD_VALUE,
            ))
    return errors


def authoring_errors(finding) -> tuple[str, ...]:
    """Every content rule the export applies to a finding, and the authoring vocabulary, by authored field.

    Applied at hand-in, because after it only a repair of the structured integration fields can still correct
    the finding.
    """
    published = aist_envelope_mod.project(finding)
    return (
        *finding_models_mod.integration_signal_errors(finding),
        # Includes the widths.
        *finding_models_mod.authored_vocabulary_errors(finding),
        # Only a published NUL refuses the finding; the paths named are the authored ones.
        *(aist_envelope_mod.nul_errors(finding.model_dump(by_alias=True)) if aist_envelope_mod.nul_errors(published)
          else ()),
        *_published_errors(published),
    )


def validate_generic_finding(finding):
    if not isinstance(finding, dict):
        return [Refusal("finding must be a mapping", ExclusionCode.CURATED_REPORT_INVALID)]
    return [
        *_identity_and_content_errors(finding),
        *_published_errors(finding),
        *aist_envelope_mod.nul_errors(finding),
        *aist_envelope_mod.width_errors(finding, PUBLISHED_WIDTHS),
    ]


def _published_errors(finding):
    return [
        *_declaration_and_choice_errors(finding),
        *_endpoint_and_impact_errors(finding),
        *_reference_errors(finding),
        *_score_errors(finding),
    ]


def _validate_summary_group(metadata, errors, *, prefix, required):
    present = set(required) & set(metadata)
    if present and present != set(required):
        errors.append(f"{prefix} fields must be present as one complete group")
        return
    if not present:
        return
    rows = metadata[required[0]]
    total = metadata[required[1]]
    truncated = metadata[required[2]]
    if not isinstance(rows, list):
        errors.append(f"{required[0]} must be a list")
        return
    if not isinstance(total, int) or isinstance(total, bool) or total < 1:
        errors.append(f"{required[1]} must be a positive integer")
    if not isinstance(truncated, bool):
        errors.append(f"{required[2]} must be boolean")
    elif isinstance(total, int) and not truncated and len(rows) != total:
        errors.append(f"{required[0]} length must equal {required[1]} when not truncated")
    if len(required) == 4 and not isinstance(metadata[required[3]], bool):
        errors.append(f"{required[3]} must be boolean")


def _report_finding_errors(findings, *, where="finding"):
    errors = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            errors.append(f"{where}[{index}] must be an object")
            continue
        missing = sorted(
            key for key in CONTENT_REQUIRED if not isinstance(finding.get(key), str) or not finding.get(key).strip()
        )
        if missing:
            errors.append(f"{where}[{index}] missing required fields {missing}")
    return errors


def _section_errors(sections, source_commits):
    """What refuses a sectioned envelope: an unnamed, repeated or unrevisioned repository.

    A section names the project the consuming platform files its findings against, so it needs a
    repository, one section per repository, and a revision for that repository in the run's own
    `source_commits` — without which the platform refuses the whole report rather than that section.

    Returns the structural errors and the per-finding content errors separately, because only the
    second kind answers "is each finding well formed", which is what `schema_valid` reports.
    """
    errors = []
    finding_errors = []
    seen = set()
    for index, section in enumerate(sections):
        if not isinstance(section, dict):
            errors.append(f"results[{index}] must be an object")
            continue
        repository = section.get("repository")
        if not isinstance(repository, str) or not repository.strip():
            errors.append(f"results[{index}] repository must be a nonblank string")
            continue
        if repository in seen:
            errors.append(f"results[{index}] repeats repository {repository!r}; one section per repository")
        seen.add(repository)
        if not isinstance(section.get("findings"), list):
            errors.append(f"results[{repository}] findings must be a list")
        version = section.get("version")
        if version is not None and (not isinstance(version, str) or len(version) > SECTION_VERSION_WIDTH):
            errors.append(
                f"results[{repository}] version must be a string of at most {SECTION_VERSION_WIDTH} characters"
            )
        if not str((source_commits or {}).get(repository) or "").strip():
            errors.append(f"results[{repository}] has no revision in dast_run_metadata.source_commits")
        finding_errors.extend(
            _report_finding_errors(section.get("findings") or (), where=f"finding[{repository}]")
        )
    return errors, finding_errors


def _report_metadata(report, errors, *, terminal_status):
    metadata = report.get("dast_run_metadata")
    if not isinstance(metadata, dict):
        errors.append("dast_run_metadata must be an object")
        metadata = {}
    quality_present = QUALITY_FIELDS & set(metadata)
    if terminal_status and quality_present != QUALITY_FIELDS:
        errors.append("terminal report requires the complete delivery quality group")
    elif quality_present and quality_present != QUALITY_FIELDS:
        errors.append("delivery quality fields must be present as one complete group")
    delivery = metadata.get("delivery_quality", plan_models_mod.DeliveryQuality.COMPLETE)
    audit_state = metadata.get("audit_state", plan_models_mod.AuditState.COMPLETE)
    complete = metadata.get("findings_complete", True)
    if delivery not in DELIVERY_QUALITIES:
        errors.append("delivery_quality is invalid")
    if audit_state not in AUDIT_STATES:
        errors.append("audit_state is invalid")
    if not isinstance(complete, bool):
        errors.append("findings_complete must be boolean")
        complete = False
    if metadata.get("excluded_findings_total"):
        complete = False
    _validate_summary_group(
        metadata,
        errors,
        prefix="operator_actions",
        required=(
            "operator_actions",
            "operator_actions_total",
            "operator_actions_truncated",
            "operator_actions_persisted",
        ),
    )
    _validate_summary_group(
        metadata,
        errors,
        prefix="excluded_findings",
        required=("excluded_findings", "excluded_findings_total", "excluded_findings_truncated"),
    )
    return complete, audit_state, delivery


def validate_report(report, *, terminal_status="", source_verified=False):
    if envelope_findings(report) is None:
        return ReportValidation(
            False,
            False,
            plan_models_mod.AuditState.UNAVAILABLE,
            False,
            plan_models_mod.DeliveryQuality.PARTIAL,
            ("report envelope must contain a findings list or repository sections",),
        )
    metadata = report.get("dast_run_metadata")
    sections = report.get("results")
    if isinstance(sections, list):
        source_commits = metadata.get("source_commits") if isinstance(metadata, dict) else {}
        structural, finding_errors = _section_errors(sections, source_commits)
    else:
        structural, finding_errors = [], _report_finding_errors(report["findings"])
    errors = [*finding_errors, *structural]
    complete, audit_state, delivery = _report_metadata(report, errors, terminal_status=terminal_status)
    return ReportValidation(
        # Whether each finding is well formed, which is a different question from whether the envelope
        # around them is — a reader of this flag acts on the findings, not on the sections.
        schema_valid=not finding_errors,
        findings_complete=complete,
        audit_state=audit_state,
        source_verified=bool(source_verified),
        delivery_quality=delivery,
        errors=tuple(errors),
    )


def with_terminal_metadata(report, *, delivery_quality, audit_state, findings_complete, operator_summary,
                           token_usage=None):
    """The report with its terminal metadata set; `token_usage`, when given, restates the run's spend, which
    the envelope assembled before the run's last sessions spent."""
    if not isinstance(report, dict):
        raise ValueError("terminal report must be an object")
    metadata = RunMetadata.of_report(report)
    metadata.delivery_quality = delivery_quality
    metadata.audit_state = audit_state
    metadata.findings_complete = bool(findings_complete)
    if token_usage is not None:
        metadata.token_usage = token_usage
    for key in (
        "operator_actions_persisted",
        "operator_actions",
        "operator_actions_total",
        "operator_actions_truncated",
    ):
        setattr(metadata, key, operator_summary.get(key))
    merged = dict(report["dast_run_metadata"])
    for key in (
        "operator_actions_persisted",
        "operator_actions",
        "operator_actions_total",
        "operator_actions_truncated",
    ):
        merged.pop(key, None)
    merged.update(metadata.model_dump(exclude_none=True))
    updated = dict(report)
    updated["dast_run_metadata"] = merged
    return updated
