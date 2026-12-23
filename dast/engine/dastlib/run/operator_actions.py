"""The owning accessor for operator work a run cannot safely perform itself."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.plan_models import RunPhase
from dastlib.domain.workflow_models import OperatorClassification, OperatorImpact
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.workflow import handlers as handlers_mod

#: The written form of each, for the validator's refusal and for callers that hold text.
CLASSIFICATIONS = frozenset(item.value for item in OperatorClassification)
IMPACTS = frozenset(item.value for item in OperatorImpact)


class OperatorActionInvalid(ValueError):
    """An operator issue does not satisfy the engine-owned artifact contract."""


def _bounded(value: Any, limit: int) -> str:
    return kernel_mod.one_line(value, limit)


@dataclass(frozen=True)
class OperatorAction:
    classification: str
    impact: str
    action_summary: str
    error: str
    phase: str = ""
    stage: str = ""
    job_id: str = ""
    session_id: str = ""
    evidence_refs: tuple[str, ...] = ()
    recovery_actions: tuple[dict[str, Any], ...] = ()
    authority_boundary: str = ""
    coverage_impact: str = ""
    findings_impact: str = ""
    audit_impact: str = ""
    delivery_impact: str = ""
    issue_id: str = ""
    #: What this action is about, when several actions share stage, job and error — one per resource a
    #: cleanup leaves to a person. It enters the identity only; `action_summary` is where a person reads it.
    subject: str = ""
    recorded_at: str = field(default_factory=kernel_mod.now_iso)

    def validated(self) -> OperatorAction:
        if self.classification not in CLASSIFICATIONS:
            raise OperatorActionInvalid(f"unknown operator-action classification {self.classification!r}")
        if self.impact not in IMPACTS:
            raise OperatorActionInvalid(f"unknown operator-action impact {self.impact!r}")
        if not self.action_summary.strip() or not self.error.strip():
            raise OperatorActionInvalid("operator action requires action_summary and error")
        return self

    def to_dict(self, redactor) -> dict[str, Any]:
        self.validated()
        payload = {
            "classification": self.classification,
            "impact": self.impact,
            "action_summary": _bounded(redactor(self.action_summary), 500),
            "error": _bounded(redactor(self.error), 2000),
            "phase": _bounded(self.phase, 32),
            "stage": _bounded(self.stage, 128),
            "job_id": _bounded(self.job_id, 128),
            "session_id": _bounded(self.session_id, 128),
            "evidence_refs": [_bounded(value, 300) for value in self.evidence_refs],
            "recovery_actions": redactor.payload(list(self.recovery_actions)),
            "authority_boundary": _bounded(redactor(self.authority_boundary), 1000),
            "coverage_impact": _bounded(redactor(self.coverage_impact), 500),
            "findings_impact": _bounded(redactor(self.findings_impact), 500),
            "audit_impact": _bounded(redactor(self.audit_impact), 500),
            "delivery_impact": _bounded(redactor(self.delivery_impact), 500),
            "recorded_at": self.recorded_at,
        }
        payload = {key: value for key, value in payload.items() if value not in ("", [], ())}
        issue_id = self.issue_id.strip()
        if not issue_id:
            identity = {key: payload.get(key) for key in ("classification", "impact", "stage", "job_id", "error")}
            if self.subject:
                # A subject-less action is identified by the five fields above alone, as its stored id is.
                identity["subject"] = self.subject
            canonical = json.dumps(
                identity,
                sort_keys=True,
                separators=(",", ":"),
            )
            issue_id = "issue-" + hashlib.sha256(canonical.encode()).hexdigest()[:16]
        payload["issue_id"] = _bounded(issue_id, 128)
        return payload


def cleanup_handoff(resource: str, detail: str, job_id: str, access: str = "") -> OperatorAction:
    """The action handing a person one run-created resource that Phase 9 recorded `unverified`, not removed.

    `detail` is what blocked the closer; `access`, when the engine knows it, names what reaches the
    resource. One action per resource, because `resource` is its subject.
    """
    summary = f"Remove, or confirm the absence of, run-created resource {resource}"
    return OperatorAction(
        classification=OperatorClassification.AUTHORITY_REQUIRED,
        impact=OperatorImpact.CLEANUP,
        action_summary=f"{summary}, with {access}" if access else summary,
        error=detail,
        subject=resource,
        phase=RunPhase.TEARDOWN,
        stage=handlers_mod.TEARDOWN_HANDLER_ID,
        job_id=job_id,
        authority_boundary=(
            "The access available to this run cannot remove the resource (read-only, or a removal the provider "
            "refused for permission), cannot prove its state, or finds its run marker missing or not this run's, "
            "and the run removed nothing"
        ),
    )


def stale_credentials(keys, reason: str, job_id: str) -> OperatorAction:
    """The action asking a person to free the store keys of accounts this run removed, when the store refused."""
    named = ", ".join(keys)
    return OperatorAction(
        classification=OperatorClassification.INFRASTRUCTURE,
        impact=OperatorImpact.CLEANUP,
        action_summary=f"Remove from the credentials store the records of accounts that no longer exist: {named}. "
        "While they stay, the next run takes the accounts as present and cannot sign in",
        error=reason,
        subject=named,
        phase=RunPhase.TEARDOWN,
        stage=handlers_mod.TEARDOWN_HANDLER_ID,
        job_id=job_id,
    )


def records(runs_dir: str, run_id: str) -> tuple[dict[str, Any], ...]:
    payload = lifecycle_mod.load_json(run_folder.operator_actions_file(runs_dir, run_id), {})
    rows = payload.get("issues") if isinstance(payload, dict) else ()
    return tuple(dict(row) for row in (rows or ()) if isinstance(row, dict))


def record(runs_dir: str, run_id: str, action: OperatorAction, *, redactor, event=None) -> dict[str, Any]:
    """Append one redacted issue idempotently and publish it through the existing event owner."""
    if redactor is None:
        raise OperatorActionInvalid("operator actions require the project credential redactor")
    row = action.to_dict(redactor)
    path = run_folder.operator_actions_file(runs_dir, run_id)
    with lifecycle_mod.transaction(runs_dir, run_id):
        payload = lifecycle_mod.load_json(path, {})
        payload = payload if isinstance(payload, dict) else {}
        issues = [dict(value) for value in payload.get("issues", ()) if isinstance(value, dict)]
        existing = next((value for value in issues if value.get("issue_id") == row["issue_id"]), None)
        if existing is None:
            issues.append(row)
            payload = {
                "version": 1,
                "run_id": run_id,
                "issues": issues,
                "updated_at": kernel_mod.now_iso(),
            }
            lifecycle_mod.atomic_store(path, payload)
        else:
            row = existing
    if event is not None:
        event(
            workflow_models_mod.WorkflowOperation.TERMINAL_ISSUE,
            f"{row['issue_id']} [{row['classification']}/{row['impact']}]: {row['action_summary']}",
            level=workflow_models_mod.EventLevel.ERROR,
        )
    return dict(row)


def compact_summary(runs_dir: str, run_id: str, *, limit: int = 100) -> dict[str, Any]:
    """Bounded deterministic report metadata; the durable artifact retains every full issue."""
    rows = sorted(records(runs_dir, run_id), key=lambda row: (
        str(row.get("classification") or ""), str(row.get("issue_id") or "")
    ))
    if not rows:
        return {}
    selected = rows[:max(int(limit), 0)]
    return {
        "operator_actions": [
            {
                "issue_id": row.get("issue_id"),
                "classification": row.get("classification"),
                "impact": row.get("impact"),
                "action_summary": row.get("action_summary"),
            }
            for row in selected
        ],
        "operator_actions_total": len(rows),
        "operator_actions_truncated": len(selected) < len(rows),
        "operator_actions_persisted": True,
    }
