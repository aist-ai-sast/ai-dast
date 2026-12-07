"""Contract-specific preparation and publication of validated agent results."""

from __future__ import annotations

import re

from dastlib import (
    kernel as kernel_mod,
    run_folder,
    tracker as tracker_mod,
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
    RejectedProposal,
    ScopeRelation,
    WorkflowOperation,
)
from dastlib.findings import (
    authored_artifact_store as artifact_store_mod,
    check_publication as check_publication_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    repair as repair_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.scenarios import base as scenarios_base_mod, registry as scenarios_registry_mod
from dastlib.workflow import (
    agent_check_admission as agent_check_admission_mod,
    engine_jobs as engine_jobs_mod,
    facts as workflow_facts_mod,
)
from dastlib.workflow.agent_result_evidence import (
    apply_checks,
    apply_discovery,
    apply_report,
    apply_verification,
    prepare_discovery,
    prepare_verification,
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
    PreparedCommonPublications,
    PreparedRunbookPublication,
)
from dastlib.workflow.agent_tool_growth import evidence_sequences as _evidence_sequences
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

    The permitted set is ordered: the frozen engagement this run was armed with, then the relations the
    ledger already accepted, then the relations prepared earlier in THIS result. Without the frozen
    engagement in it the first relation of a run has no admissible seed, because the ledger it would be
    proved from is empty until a relation is accepted.

    Relations are validated before child jobs so a job in the same result can address an asset this
    result just proved.
    """
    if result.scope_relations:
        # Only a relation is judged by the scenario, and a run with no frozen spec has no scenario to
        # judge it by: an empty spec reads as a blackbox target and would accept by the wrong rules.
        try:
            spec = targets_mod.launch_spec(layout.runs_dir, run_id)
        except targets_mod.LaunchSpecUnavailable as refusal:
            raise AgentResultInvalid(f"related assets cannot be judged: {refusal}") from refusal
        scenario = scenarios_registry_mod.resolve(scenarios_registry_mod.scenario_type_for(spec.to_dict()))
    permitted = (
        *workflow_facts_mod.engagement_assets(layout.runs_dir, run_id),
        *store.scope_relations(run_id),
    )
    available_evidence = _evidence_sequences(layout.runs_dir, run_id)
    relations = []
    for relation in result.scope_relations:
        cited = set(relation.evidence_seqs)
        if not cited or not cited <= available_evidence:
            raise AgentResultInvalid(f"related asset {relation.asset!r} needs existing PostToolUse evidence sequences")
        seed = str(relation.seed_asset or "")
        seeded, why = scenarios_base_mod.asset_is_within(seed, permitted)
        if not seeded:
            raise AgentResultInvalid(
                f"related asset {relation.asset!r} is seeded from {seed!r}, which this run has not admitted: {why}"
            )
        accepted, because = scenario.accepts_related_asset(
            spec, asset=relation.asset, discovered=permitted, workspace_dir=layout.operator_workspace_dir
        )
        if not accepted:
            raise AgentResultInvalid(f"related asset {relation.asset!r} was refused: {because}")
        relations.append(ScopeRelation.model_validate({
            **relation.model_dump(mode="json"), "parent_job_id": job.job_id, "accepted_because": because,
        }))
        permitted = (*permitted, relation.asset)
    jobs, rejected = [], []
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
        rejected.append(RejectedProposal(proposal=candidate, reason=reason, raw_proposal=raw,
                                         recorded_at=store.now()))
    for declared in result.new_jobs:
        candidate = agent_check_admission_mod.proposed_check(
            store, parent_job_id=job.job_id, objective=declared.objective, skill=declared.skill,
            scope=declared.scope, inputs=declared.inputs, repository=declared.repository,
        )
        # Only what this result proved. The store adds the armed surface and the accepted relations for
        # itself; handing it the whole engagement pool would let a child job scope a pool host for which
        # no relation was ever proved or recorded.
        admitted = store.prepare_proposal(
            run_id, candidate, additional_scope=tuple(row.asset for row in relations),
        )
        if isinstance(admitted, RejectedProposal):
            rejected.append(admitted)
        else:
            jobs.append(admitted)
    return PreparedCommonPublications(tuple(relations), tuple(jobs), tuple(rejected))


def apply_scope_and_jobs(store, run_id, prepared):
    store.add_scope_relations_and_jobs(run_id, prepared.relations, prepared.jobs, rejected=prepared.rejected)


def _merge_runbook_rows(current, update, key, *, preserve_current=False):
    merged = {key(row): row for row in current}
    for row in update:
        identity = key(row)
        if not preserve_current or identity not in merged:
            merged[identity] = row
    return list(merged.values())


def _stable_runbook_delta_rows(rows, field_name):
    identities = []
    for row in rows:
        identity = str(row.get("record_key") or row.get("resource") or "").strip()
        if not identity or (field_name == "fixture_ids" and re.fullmatch(r"item-\d+", identity)):
            raise AgentResultInvalid(f"runbook delta {field_name} rows need a stable explicit identity")
        identities.append(identity)
    if len(identities) != len(set(identities)):
        raise AgentResultInvalid(f"runbook delta {field_name} repeats an identity")


def _merge_runbook_payload(current, update):
    current_artifact = runbook_artifact_models.RunbookArtifact.model_validate(current)
    before = current_artifact.model_dump(
        by_alias=True,
        exclude_unset=True,
        include=set(runbook_artifact_models.RunbookArtifact.model_fields),
    )
    after = update.model_dump(by_alias=True, exclude_unset=True)
    merged = dict(before)
    keyed_fields = {
        "accounts_created": (lambda row: row.get("record_key"), False),
        "fixture_ids": (lambda row: row.get("record_key"), False),
        "dependency_ids": (lambda row: row.get("record_key"), False),
        "created_resources": (lambda row: row.get("resource"), True),
        "spec_edits": (lambda row: row.get("record_key"), False),
        "note_records": (lambda row: row.get("record_key"), False),
    }
    for field_name, (identity, preserve_current) in keyed_fields.items():
        delta = after.get(field_name, [])
        if not delta:
            continue
        _stable_runbook_delta_rows(delta, field_name)
        merged[field_name] = _merge_runbook_rows(
            before.get(field_name, []),
            delta,
            identity,
            preserve_current=preserve_current,
        )
    if after.get("summary_note"):
        merged["summary_note"] = after["summary_note"]
    merged_fields = {*keyed_fields, "summary_note"}
    ignored = tuple(
        sorted(
            field_name
            for field_name, value in after.items()
            if field_name not in merged_fields and value not in (None, "", [], {})
        )
    )
    return merged, ignored


def _prepare_runbook_publication(context, runbook, *, require_postcondition=True):
    current = kernel_mod.json_file_or_default(run_folder.runbook_file(context.layout.runs_dir, context.run_id), {})
    merged, ignored = _merge_runbook_payload(
        current if isinstance(current, dict) else {},
        runbook,
    )
    if require_postcondition:
        error = context.store.environment_runbook_error(context.job, merged, run_id=context.run_id)
        if error:
            raise AgentResultInvalid(f"merged environment runbook does not satisfy its required output: {error}")
    return PreparedRunbookPublication(
        merged,
        tuple(sorted({*ignored, *context.ignored_runbook_fields})),
    )


def _prepare_account_runbook(context, payload, *, require_all_available):
    try:
        packet = agent_execution_models.AgentExecutionInput.model_validate_json(context.decision.agent_input)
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
    assigned = set(packet.prepared_context.get("missing_account_refs") or [])
    returned = [row.ref for row in payload.accounts]
    if set(returned) != assigned or len(returned) != len(set(returned)):
        raise AgentResultInvalid("account result must cover every assigned ref exactly once")
    usable = agent_execution_models.AccountStatus.AVAILABLE
    if require_all_available and any(row.status != usable for row in payload.accounts):
        raise AgentResultInvalid("completed account provisioning requires every ref available")
    available = _evidence_sequences(context.layout.runs_dir, context.run_id)
    if any(
        row.status == usable and (not row.evidence_seqs or not set(row.evidence_seqs) <= available)
        for row in payload.accounts
    ):
        raise AgentResultInvalid("every provisioned account ref needs existing evidence sequences")
    recorded_refs = {row.record_key for row in payload.runbook.accounts_created}
    required_recorded = {row.ref for row in payload.accounts if row.status == usable}
    if not required_recorded <= recorded_refs:
        raise AgentResultInvalid("available account refs need matching records in the runbook delta")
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
    return reserved_revisions(context.decision.agent_input, payload.results)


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
    return AppliedContractResult()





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
    if prepared.dropped_fields:
        _announce(
            context,
            WorkflowOperation.AGENT_RESULT_NORMALIZED,
            "dropped discovery fields this contract does not accept: "
            + ", ".join(prepared.dropped_fields)
            + " — a lead belongs in new_checks",
            level=EventLevel.WARN,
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
    # Into the run's own stream, where an unattended run keeps it: what the engine measured and the
    # author wrote disagree here, and the operator reads this run's record rather than a job's stdout.
    for dispute in published.disputes:
        _announce(context, WorkflowOperation.FINDING_DISPUTED, dispute, level=EventLevel.WARN)
    # After the local report exists and before the job claims `tracker-record:inputs`: the host owns
    # this write so a lost response cannot create the issue twice.
    tracker_mod.publish_report_issue(
        context.layout, context.run_id, context.job, finding.model_dump(mode="json", exclude_unset=True),
    )
    # The finding says which of its fields carries the grade, so the line is assembled without asking the
    # kind again. Production applicability is named too, because whether production is affected is what
    # the operator reads a finding line for, and only the two shapes differ on where that sits.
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


def prepared_close(context, payload, _additional_scope=()):
    """A close result validated for either outcome; a defect is one the session is asked to correct."""
    try:
        return teardown_mod.validate_close_result(context, payload)
    except ValueError as error:
        raise AgentResultInvalid(str(error)) from error


def _apply_close(context, _payload, prepared):
    teardown_mod.store_close_result(context, prepared)
    return AppliedContractResult()


def _prepared_skill_audit(context, payload, _additional_scope):
    """The ruling, checked against the proposal this job was given rather than the one it names."""
    assigned = str(context.job.inputs[0]) if context.job.inputs else ""
    if payload.path != assigned:
        raise AgentResultInvalid(f"skill-audit ruling names {payload.path!r}, and this job audits {assigned!r}")
    return payload.model_dump(mode="json")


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
    """The revised body, checked against the proposal this job was given rather than the one it names."""
    assigned = str(context.job.inputs[0]) if context.job.inputs else ""
    if payload.path != assigned:
        raise AgentResultInvalid(f"skill revision names {payload.path!r}, and this job revises {assigned!r}")
    return payload.model_dump(mode="json")


def _apply_skill_revision(context, payload, prepared):
    skill_updates_mod.replace_proposal_body(
        runs_dir=context.layout.runs_dir,
        project_root=context.layout.project_root,
        run_id=context.run_id,
        path=payload.path,
        content=context.redactor(payload.content),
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
    repair_result = payload.repair_result.model_dump(mode="json")
    publications = repair_mod.validate_staged_candidates(
        context.store,
        context.run_id,
        context.job,
        context.job.attempt,
        repair_result,
    )
    authorized = {str(value) for value in getattr(context.job, "repair_destinations", ()) if value}
    if not authorized or {row.destination for row in publications} != authorized:
        raise AgentResultInvalid("repair publications do not match the engine-authorized destinations")
    return repair_result


def _apply_repair(context, _payload, prepared):
    result_path, _error_path = repair_mod.submission_paths(
        context.layout.runs_dir,
        context.run_id,
        context.job_id,
        context.job.attempt,
    )
    store_redacted_json(result_path, prepared, context.redactor)
    context.store.complete(
        context.run_id,
        context.job_id,
        context.job.claim_token,
        JobSettlement.model_validate(prepared),
    )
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
#: Both verdict-authoring contracts publish through one pair; which kind a job owes is its own
#: `agent_contract`, read where it matters rather than carried alongside as a flag.
PRODVAL_APPLICATOR = AgentResultApplicator(_prepared_check, _apply_check)
REPORT_APPLICATOR = AgentResultApplicator(_prepared_report, _apply_report_result)
CLOSE_APPLICATOR = AgentResultApplicator(prepared_close, _apply_close)
SKILL_AUDIT_APPLICATOR = AgentResultApplicator(_prepared_skill_audit, _apply_skill_audit)
SKILL_REVISION_APPLICATOR = AgentResultApplicator(_prepared_skill_revision, _apply_skill_revision)
REPAIR_APPLICATOR = AgentResultApplicator(_prepared_repair, _apply_repair)
RESEARCH_APPLICATOR = AgentResultApplicator(_prepared_research, _apply_research)
