"""Contract-specific preparation and publication of validated agent results."""

from __future__ import annotations

import collections
import sqlite3

from dastlib import (
    prepared_runbook,
    run_folder,
    tracker_publication,
)
from dastlib.domain import (
    agent_execution_models,
    check_result_models,
    runbook_artifact_models,
)
from dastlib.domain.workflow_models import (
    AgentContractName,
    EventLevel,
    JobSettlement,
    JobStatus,
    RefusedScopeRelation,
    RejectedProposal,
    ScopePublication,
    ScopeRelation,
    WorkflowOperation,
)
from dastlib.findings import (
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    activity_evidence as activity_evidence_mod,
    repair as repair_mod,
    repair_staging as repair_staging_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.workflow import (
    agent_check_admission as agent_check_admission_mod,
    agent_input_models as input_models_mod,
    engine_jobs as engine_jobs_mod,
    queue_review as queue_review_mod,
    relation_admission as relation_admission_mod,
)
from dastlib.workflow.agent_result_evidence import (
    apply_checks,
    apply_discovery,
    apply_report,
    apply_verification,
    prepare_discovery,
    prepare_verification,
    refresh_production_status,
    refuse_unproven_retest,
    reserved_revisions,
    store_redacted_json,
    validate_check_payload,
    validate_report,
    validate_research_evidence,
)
from dastlib.workflow.agent_result_models import (
    AgentResultApplicator,
    AgentResultInvalid,
    AgentResultRejected,
    AppliedContractResult,
    PreparedRunbookPublication,
)
from dastlib.workflow.errors import JobInvalid
from dastlib.workflow.result_identity import validates_production


def _announce(context, operation, message, *, level=EventLevel.INFO):
    """Publish one bounded operator line for a domain fact this applicator has just made canonical.

    Called after the owner's write, never before: an event announcing a verdict the store then refused
    would leave the operator holding a result that does not exist. This is the sole announcer of a domain
    outcome — the session's stream carries what the session said, this carries what the run decided.
    """
    context.store.record_event(context.run_id, operation, message, level=level, phase=context.job.phase)


def prepare_scope_and_jobs(store, layout, run_id, job, result):
    """Admit the relations this result proved, then the child jobs they let it address.

    Relations are judged before child jobs so a job in the same result can address an asset this result
    just proved.
    """
    relations, refused = _judged_relations(store, layout, run_id, job, result)
    rejected = [*_retained_rejections(store, job, result)]
    jobs = []
    for declared in result.new_jobs:
        candidate = agent_check_admission_mod.proposed_check(
            store, parent_job_id=job.job_id, objective=declared.objective, skill=declared.skill,
            scope=declared.scope, inputs=declared.inputs, repository=declared.repository,
        )
        # Only what this result proved. The store adds the armed surface and the accepted relations for
        # itself; handing it the whole engagement pool would let a child job scope a pool host for which
        # no relation was ever proved or recorded.
        admitted = store.prepare_proposal(run_id, candidate, additional_scope=tuple(row.asset for row in relations))
        (rejected if isinstance(admitted, RejectedProposal) else jobs).append(admitted)
    return ScopePublication(
        relations=tuple(relations), jobs=tuple(jobs), rejected=tuple(rejected), refused=tuple(refused))


def _judged_relations(store, layout, run_id, job, result):
    """`(accepted, refused)` for the result's scope relations, each judged by `relation_admission`, which
    also admits the relations accepted earlier in this same result: a later relation may be seeded from one.
    """
    available_evidence = activity_evidence_mod.citable(layout.runs_dir, run_id)
    accepted_rows, refused_rows = [], []
    for relation in result.scope_relations:
        # Integrity, not scope: a relation citing evidence the trail does not hold is a false statement,
        # so the whole result is refused. A true relation the engagement does not admit is kept as a fact.
        if fault := activity_evidence_mod.fault(relation.evidence_seqs, available_evidence):
            raise AgentResultInvalid(f"the scope relation for {relation.asset!r} {fault}")
        try:
            accepted, because = relation_admission_mod.judge_related_asset(
                layout.runs_dir, run_id, asset=relation.asset, seed=str(relation.seed_asset or ""),
                also_admitted=tuple(row.asset for row in accepted_rows),
            )
        except (relation_admission_mod.RelationUnjudgeable, targets_mod.EngagementSpecUnreadable) as refusal:
            raise AgentResultInvalid(f"related assets cannot be judged: {refusal}") from refusal
        row = {**relation.model_dump(mode="json"), "parent_job_id": job.job_id}
        if not accepted:
            refused_rows.append(RefusedScopeRelation.model_validate({**row, "refused_because": because}))
            continue
        accepted_rows.append(ScopeRelation.model_validate({**row, "accepted_because": because}))
    return accepted_rows, refused_rows


def _retained_rejections(store, job, result):
    """The child proposals the result's own validation already refused, retained for the operator."""
    for raw, reason in result.rejected_new_jobs:
        authored = raw if isinstance(raw, dict) else {}
        texts = {key: value for key in ("objective", "skill", "repository")
                 if isinstance(value := authored.get(key), str)}
        lists = {key: value for key in ("scope", "inputs")
                 if isinstance(value := authored.get(key), list) and all(isinstance(item, str) for item in value)}
        candidate = engine_jobs_mod.agent_check_job(
            parent_job_id=job.job_id,
            objective=texts.get("objective", "Invalid child proposal requires operator correction"),
            skill=texts.get("skill", ""), scope=lists.get("scope", ()), inputs=lists.get("inputs", ()),
            repository=texts.get("repository", ""),
        )
        candidate.job_id = store.agent_job_id({"parent_job_id": job.job_id, "raw_proposal": raw})
        yield RejectedProposal(proposal=candidate, reason=reason, raw_proposal=raw, recorded_at=store.now())


def apply_scope_and_jobs(store, run_id, prepared):
    store.add_scope_relations_and_jobs(run_id, prepared)


def _prepare_runbook_publication(context, delta, *, require_postcondition=True):
    current = prepared_runbook.read(context.layout.runs_dir, context.run_id)
    # Refused for a failed job too: merging would drop one of the two, and nobody would then remove it.
    problems = tuple(
        f"resource {name!r} is listed more than once; give each its own key" for name in delta.repeated_resources()
    )
    merged = current.merged_with(delta)
    if require_postcondition:
        problems += context.store.environment_runbook_problems(context.job, merged, run_id=context.run_id)
    if problems:
        raise AgentResultInvalid("the run's runbook would not hold: " + "; ".join(problems))
    # The closer opens this path from its own working directory, so it is stored as the packet spells it.
    rows = [
        row.model_copy(update={"cleanup_runbook": reference})
        if (reference := context.store.cleanup_runbook_reference(row.cleanup_runbook, run_id=context.run_id))
        else row
        for row in merged.resources
    ]
    return PreparedRunbookPublication(
        merged.model_copy(update={"resources": rows}).model_dump(mode="json"),
        context.ignored_runbook_fields,
    )


def _prepare_account_runbook(context, payload, *, require_all_available):
    try:
        packet = agent_execution_models.AgentExecutionInput.model_validate_json(context.decision.agent_input)
        assigned = set(input_models_mod.AccountContext.handed(packet, "missing_account_refs") or ())
    except Exception as error:
        raise AgentResultInvalid(f"prepared account input is unavailable: {error}") from error
    identity = packet.identity
    if (
        identity.run_id,
        identity.job_id,
        identity.attempt,
        identity.agent_contract,
    ) != (context.run_id, context.job_id, context.job.attempt, AgentContractName.ACCOUNT_PROVISION):
        raise AgentResultInvalid("prepared account input identity differs from the held claim")
    accounts = payload.runbook.of_kind(runbook_artifact_models.ResourceKind.ACCOUNT)
    assigned_rows = [row for row in accounts if row.resource in assigned]
    unanswered = sorted(assigned - {row.resource for row in assigned_rows})
    if unanswered:
        raise AgentResultInvalid(
            "every assigned account ref needs a resource row of kind account under that exact ref; missing: "
            + ", ".join(unanswered)
        )
    if require_all_available and any(not row.usable for row in assigned_rows):
        raise AgentResultInvalid("completed account provisioning requires every ref available")
    available = activity_evidence_mod.citable(context.layout.runs_dir, context.run_id)
    unproven = [
        f"{row.resource} {fault}" for row in assigned_rows
        if row.usable and (fault := activity_evidence_mod.fault(row.evidence_seqs, available))
    ]
    if unproven:
        raise AgentResultInvalid(
            "every provisioned account ref needs `evidence_seqs` that prove it: " + "; ".join(unproven)
        )
    return _prepare_runbook_publication(
        context,
        payload.runbook,
        require_postcondition=require_all_available,
    )


def _prepared_account(context, payload, _additional_scope):
    return _prepare_account_runbook(context, payload, require_all_available=True)


def _prepared_failed_account(context, payload, _additional_scope):
    return _prepare_account_runbook(context, payload, require_all_available=False)


def _apply_account(context, _payload, prepared):
    store_redacted_json(
        run_folder.runbook_file(context.layout.runs_dir, context.run_id),
        prepared.payload,
        context.redactor,
    )
    if prepared.ignored_fields:
        _announce(
            context,
            WorkflowOperation.AGENT_RESULT_NORMALIZED,
            "ignored non-canonical runbook fields: " + ", ".join(prepared.ignored_fields),
            level=EventLevel.WARN,
        )
    return AppliedContractResult()


def _prepared_recon(_context, payload, _additional_scope):
    recon = payload.recon
    if not recon.target or not (recon.observations or recon.candidate_surfaces or recon.anomalies):
        raise AgentResultInvalid("recon result is empty or has no target")


def _apply_recon(context, payload, _prepared):
    artifact_store_mod.store_recon(
        context.layout.runs_dir,
        context.run_id,
        payload.recon.model_dump(by_alias=True, exclude_unset=True),
        redactor=context.redactor,
    )
    return AppliedContractResult()


def _prepared_environment(context, payload, _additional_scope):
    return _prepare_runbook_publication(
        context,
        payload.runbook,
    )


def _prepared_failed_environment(context, payload, _additional_scope):
    return _prepare_runbook_publication(
        context,
        payload.runbook,
        require_postcondition=False,
    )


def _apply_environment(context, payload, _prepared):
    return _apply_account(context, payload, _prepared)


def _prepared_change(_context, payload, _additional_scope):
    payload.analysis.model_dump(by_alias=True, exclude_unset=True)


def _apply_change(context, payload, _prepared):
    artifact_store_mod.store_change_analysis(
        context.layout.runs_dir,
        context.run_id,
        payload.analysis.model_dump(by_alias=True, exclude_unset=True),
        redactor=context.redactor,
    )
    return AppliedContractResult()


def _prepared_check(context, payload, _additional_scope):
    """Validate the verdicts and resolve the revisions they replace, before any write."""
    validate_check_payload(context.layout.runs_dir, context.run_id, context.job, payload.results)
    for entry in payload.results:
        try:
            check_publication_mod.validate_check(
                context.layout.runs_dir,
                context.run_id,
                entry.verdict,
                redactor=context.redactor,
            )
        except check_result_models.CheckResultOwnershipConflict as error:
            raise AgentResultRejected(str(error)) from error
        except ValueError as error:
            raise AgentResultInvalid(str(error)) from error
    return reserved_revisions(context.decision.agent_input, payload.results)


def _prepared_retest(context, payload, additional_scope):
    """A re-test closes a finding or says what of it remains, so its answer is held to more than a check's."""
    for entry in payload.results:
        refuse_unproven_retest(entry.verdict, entry.decision)
    return _prepared_check(context, payload, additional_scope)


def _apply_check(context, payload, prepared):
    publications = apply_checks(
        context.layout.runs_dir,
        context.run_id,
        context.job,
        payload.results,
        context.redactor,
        expected_revisions=prepared,
    )
    kind = "production validation" if validates_production(context.job) else "verdict"
    for publication in publications:
        record, superseded = publication.record, publication.superseded
        verb = "updated" if superseded else "recorded"
        _announce(
            context,
            WorkflowOperation.VERDICT_UPDATED if superseded else WorkflowOperation.VERDICT_RECORDED,
            f"{kind} {verb}: {record.status} — {record.target} — {record.item} "
            f"(check {record.check_id}, job {context.job_id})"
            + (f"; superseded statuses: {', '.join(row.status for row in superseded)}" if superseded else ""),
        )
        if validates_production(context.job):
            _refresh_reports(context, record)
    return AppliedContractResult()


def _refresh_reports(context, record):
    """Say which published reports took the re-test's answer. The verdict is already recorded, so a report that
    cannot be updated is announced rather than failing the job that settled it."""
    try:
        republished = refresh_production_status(context.layout, context.run_id, record, context.redactor)
    except (OSError, ValueError, sqlite3.Error) as error:
        _announce(
            context, WorkflowOperation.FINDING_STORED,
            f"the report of {record.item} was not updated to its production re-test: {error}", level=EventLevel.WARN,
        )
        return
    for finding in (row.finding for row in republished):
        _announce(
            context, WorkflowOperation.FINDING_STORED,
            f"report updated to its production re-test: {finding.prod_status or 'no production status'} — "
            f"{finding.target} — {finding.source_item}; its text was written before the re-test",
        )





def _prepared_discovery_result(context, payload, additional_scope):
    return prepare_discovery(
        context.store,
        context.layout,
        context.run_id,
        context.job,
        payload.discovery,
        context.redactor,
        additional_scope=additional_scope,
    )


def _apply_discovery_result(context, _payload, prepared):
    apply_discovery(
        context.layout,
        context.run_id,
        prepared,
        context.redactor,
    )
    return AppliedContractResult()


def _prepared_verify(context, payload, _additional_scope):
    return prepare_verification(
        context.layout.runs_dir,
        context.run_id,
        context.job,
        payload,
        context.redactor,
        context.decision.agent_input,
    )


def _apply_verify(context, payload, prepared):
    apply_verification(
        context.layout.runs_dir,
        context.run_id,
        context.job,
        payload,
        prepared,
        context.redactor,
    )
    _announce(
        context,
        WorkflowOperation.VERIFICATION_RECORDED,
        f"verification {payload.ruling}: {prepared.updated_verdict.target} — "
        f"{prepared.updated_verdict.item}; source verdict now {prepared.updated_verdict.status} "
        f"(job {context.job_id})",
    )
    return AppliedContractResult()


def _prepared_report(context, payload, _additional_scope):
    validate_report(
        context.layout,
        context.run_id,
        context.job,
        payload,
        context.redactor,
        context.decision.agent_input,
    )


def _apply_report_result(context, payload, _prepared):
    published = apply_report(
        context.layout,
        context.run_id,
        context.job,
        payload,
        context.redactor,
    )
    finding = published.finding
    # After the local report exists and before the job claims `tracker-record:inputs`: the host owns
    # this write so a lost response cannot create the issue twice.
    tracker_publication.publish_report_issue(
        context.layout, context.run_id, context.job, finding.model_dump(mode="json", exclude_unset=True),
    )
    # The finding says which of its fields carries the grade. The production status is named because whether
    # production is affected is what the operator reads this line for.
    parts = [
        part
        for part in (
            finding.authored_grade,
            finding.prod_status,
            finding.target,
            finding.source_item,
        )
        if part
    ]
    _announce(
        context,
        WorkflowOperation.FINDING_STORED,
        f"{payload.kind} finding stored: " + " — ".join(parts) + f" (job {context.job_id})",
    )
    return AppliedContractResult()


def proposed_rows(payload):
    """The rows of a close payload whose bodies the session drafted, before the payload is validated."""
    growth = payload.get("skill_growth")
    rows = growth.get("proposals") if isinstance(growth, dict) else None
    return rows if isinstance(rows, list) else ()


def prepared_close(context, payload, _additional_scope=()):
    """A close result validated for either outcome; a defect is one the session is asked to correct."""
    try:
        return teardown_mod.validate_close_result(context, payload, draft_fault=context.draft_fault)
    except ValueError as error:
        raise AgentResultInvalid(str(error)) from error


def _apply_close(context, _payload, prepared):
    teardown_mod.store_close_result(context, prepared)
    return AppliedContractResult()


def _prepared_queue_review(context, payload, _additional_scope):
    """The answer as it is to be recorded, or every reason it cannot be, for the same session to correct."""
    results = check_publication_mod.recorded_results(context.layout.runs_dir, context.run_id)
    packet = agent_execution_models.AgentExecutionInput.model_validate_json(context.decision.agent_input)
    found = queue_review_mod.faults(
        payload, results,
        questions=[row.question for row in input_models_mod.QueueReviewContext.handed(packet, "questions") or ()],
        verdicts=[row.verdict_id for row in input_models_mod.QueueReviewContext.handed(packet, "verdicts") or ()],
        job_id=context.job_id,
    )
    if found:
        raise AgentResultInvalid("; ".join(found))
    ceded = queue_review_mod.ceded_verdicts(payload, results, job_id=context.job_id)
    for verdict in ceded:
        results.replace(verdict)
    try:
        for verdict in ceded:
            check_publication_mod.refuse_unusable_cedes(verdict, results)
    except ValueError as error:
        raise AgentResultInvalid(str(error)) from error
    return ceded


def _apply_queue_review(context, payload, ceded):
    if ceded:
        check_publication_mod.record_checks(
            context.layout.runs_dir, context.run_id, ceded, redactor=context.redactor,
            author=context.job_id, attempt=context.job.attempt,
        )
    context.store.record_question_reviews(context.run_id, payload.questions)
    counts = collections.Counter(row.decision for row in payload.questions)
    _announce(
        context, WorkflowOperation.QUEUE_REVIEWED,
        "queue review: " + ", ".join(f"{counts[name]} {name}" for name in queue_review_mod.QuestionDecision)
        + f" question(s); {len(ceded)} verdict(s) leave a finding to another (job {context.job_id})",
    )
    return AppliedContractResult()


def _prepared_skill_audit(context, payload, _additional_scope):
    packet = agent_execution_models.AgentExecutionInput.model_validate_json(context.decision.agent_input)
    replaces = input_models_mod.SkillAuditContext.handed(packet, "replaces")
    return {**payload.model_dump(mode="json"), "replaces": replaces or ""}


def _apply_skill_audit(context, payload, prepared):
    # Named by the attempt that answered it, which the ledger assigned to this handout: the rulings are
    # then the record of how many times the subject was judged, and an attempt that was interrupted
    # before it answered leaves no file because it answered nothing.
    store_redacted_json(
        skill_updates_mod.ruling_file(context.layout.runs_dir, context.run_id, payload.path, context.job.attempt),
        prepared,
        context.redactor,
    )
    _announce(
        context,
        WorkflowOperation.SKILL_AUDIT_RECORDED,
        f"skill audit {payload.verdict}: {payload.path} — {payload.reason} (job {context.job_id})",
    )
    return AppliedContractResult()


def _prepared_skill_revision(context, payload, _additional_scope):
    if context.draft_fault:
        raise AgentResultInvalid(context.draft_fault)
    try:
        body = context.redactor(payload.content)
        # Judged before anything is written, so a body the host refuses goes back to its author as a reason.
        skill_updates_mod.revised_proposals(
            runs_dir=context.layout.runs_dir, project_root=context.layout.project_root,
            run_id=context.run_id, path=payload.path, content=body)
    except ValueError as error:
        raise AgentResultInvalid(str(error)) from error
    return {**payload.model_dump(mode="json"), "content": body}


def _apply_skill_revision(context, payload, prepared):
    skill_updates_mod.replace_proposal_body(
        runs_dir=context.layout.runs_dir,
        project_root=context.layout.project_root,
        run_id=context.run_id,
        path=payload.path,
        content=prepared["content"],
    )
    # Named by the attempt that answered, like the ruling it answers: it is what the loop reads to see
    # that this side has caught up, and what tells an operator which defects the revision claims to close.
    store_redacted_json(
        skill_updates_mod.revision_file(context.layout.runs_dir, context.run_id, payload.path, context.job.attempt),
        {"path": payload.path, "addressed": list(prepared["addressed"])},
        context.redactor,
    )
    _announce(
        context,
        WorkflowOperation.SKILL_REVISION_RECORDED,
        f"skill revision: {payload.path} — addressed {', '.join(prepared['addressed'])} (job {context.job_id})",
    )
    return AppliedContractResult()


def _prepared_repair(context, payload, _additional_scope):
    # Judged as it will be stored and published: a redaction marker can be longer than what it replaces.
    repair_result = context.redactor.payload(payload.repair_result.model_dump(mode="json"))
    try:
        return repair_mod.judge_handed_in(
            context.store, context.run_id, context.job, repair_result, redactor=context.redactor)
    except repair_mod.RepairPublicationError as error:
        raise AgentResultInvalid(str(error)) from error


def _apply_repair(context, _payload, prepared):
    settlement = prepared.model_dump(mode="json")
    result_path, _error_path = repair_staging_mod.submission_paths(
        context.layout.runs_dir,
        context.run_id,
        context.job_id,
        context.job.session_attempts.start,
    )
    store_redacted_json(result_path, settlement, context.redactor)
    try:
        context.store.complete(
            context.run_id,
            context.job_id,
            context.job.claim_token,
            JobSettlement.model_validate(settlement),
        )
    except JobInvalid as error:
        raise AgentResultInvalid(str(error)) from error
    return AppliedContractResult(status=JobStatus.PUBLICATION_PENDING)


def _prepared_research(context, payload, _additional_scope):
    validate_research_evidence(context.layout.runs_dir, context.run_id, payload)


def _apply_research(_context, payload, _prepared):
    return AppliedContractResult(
        settlement=JobSettlement(operator_objective_result=payload.model_dump(mode="json")),
    )


RECON_APPLICATOR = AgentResultApplicator(_prepared_recon, _apply_recon)
ACCOUNT_APPLICATOR = AgentResultApplicator(
    _prepared_account,
    _apply_account,
    prepare_failed=_prepared_failed_account,
)
ENVIRONMENT_APPLICATOR = AgentResultApplicator(
    _prepared_environment,
    _apply_environment,
    prepare_failed=_prepared_failed_environment,
)
CHANGE_APPLICATOR = AgentResultApplicator(_prepared_change, _apply_change)
CHECK_APPLICATOR = AgentResultApplicator(_prepared_check, _apply_check)
DISCOVERY_APPLICATOR = AgentResultApplicator(_prepared_discovery_result, _apply_discovery_result)
VERIFY_APPLICATOR = AgentResultApplicator(_prepared_verify, _apply_verify)
#: Every verdict-authoring contract applies through `_apply_check`; a re-test's answer is prepared by its own
#: stricter check.
PRODVAL_APPLICATOR = AgentResultApplicator(_prepared_check, _apply_check)
RETEST_APPLICATOR = AgentResultApplicator(_prepared_retest, _apply_check)
REPORT_APPLICATOR = AgentResultApplicator(_prepared_report, _apply_report_result)
CLOSE_APPLICATOR = AgentResultApplicator(prepared_close, _apply_close)
QUEUE_REVIEW_APPLICATOR = AgentResultApplicator(_prepared_queue_review, _apply_queue_review)
SKILL_AUDIT_APPLICATOR = AgentResultApplicator(_prepared_skill_audit, _apply_skill_audit)
SKILL_REVISION_APPLICATOR = AgentResultApplicator(_prepared_skill_revision, _apply_skill_revision)
REPAIR_APPLICATOR = AgentResultApplicator(_prepared_repair, _apply_repair)
RESEARCH_APPLICATOR = AgentResultApplicator(_prepared_research, _apply_research)
