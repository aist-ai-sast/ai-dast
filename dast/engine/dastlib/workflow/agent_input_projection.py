"""Pure and read-only context projection for named agent contracts."""

from __future__ import annotations

import dataclasses
import os
import re
from typing import Any

from dastlib import (
    layout as layout_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.domain import (
    check_result_models,
    finding_models as finding_models_mod,
    plan_models,
    runbook_artifact_models,
    target_context_models,
)
from dastlib.domain.workflow_models import (
    answerable_attempts,
    handouts_of,
)
from dastlib.findings import check_publication, run_insights as run_insights_mod
from dastlib.run import (
    repair as repair_mod,
    skill_updates as skill_updates_mod,
)
from dastlib.workflow import facts as facts_mod, skill_arguments
from dastlib.workflow.agent_input_context import (
    _assert_readable,
    _auth_projection,
    _change_facts,
    _discovery_facts,
    _evidence_for,
    _findings_only,
    _fixtures_by_key,
    _in_flight_checks,
    _job_repository,
    _launch_payload,
    _prepared_launch,
    _prepared_resources,
    _prepared_runbooks,
    _readable_source_checkouts,
    _recon_facts,
    _resolved_accounts,
    _resolved_auth_methods,
    _runbook_payload,
    _select_result,
    _settled_ledger,
    _skill_path,
    _tool_growth_projection,
    _tracker_projection,
    check_overlap,
    is_unread,
    select_plan_rows,
)
from dastlib.workflow.agent_input_models import (
    AccountContext,
    AgentInputBuildError,
    CededToReportedVerdict,
    ChangeContext,
    CheckContext,
    CloseContext,
    DecisionEvidence,
    DiscoveryContext,
    EnvironmentContext,
    PacketVerdict,
    ProdvalContext,
    ProjectionData,
    ReconContext,
    RepairContext,
    ReportContext,
    ResearchContext,
    RunbookInstructions,
    SkillAuditContext,
    SkillRevisionContext,
    VerdictEvidence,
    VerifyContext,
)


def project_recon(p, job):
    del job
    launch = _launch_payload(p)
    methodology = {
        "recon-phase-0": p.text(
            os.path.join(p.project_root, ".claude", "commands", "recon-orchestrator.md"),
            required=True,
        )
    }
    return ProjectionData(
        ReconContext(
            recon_collection=p.json(run_folder.recon_collection_file(p.runs_dir, p.run_id), required=True),
            auth_refs=_auth_projection(launch),
        ),
        methodology,
    )


def project_account(p, job):
    del job
    launch = _launch_payload(p)
    _launch, prepared = _prepared_launch(launch)
    tier = str(prepared.get("tier") or "")
    stand = str(prepared.get("stand") or "")
    auth = _auth_projection(launch)
    accounts = p.target_spec.accounts_for_tier(tier)
    setup = p.target_spec.auth.get("setup")
    by_key = {
        p.target_spec.account_key(row, stand=stand, tier=tier): {
            key: value for key, value in row.model_dump(mode="json", exclude_unset=True).items()
            if key in {"ref", "credential_ref", "tier", "scope", "method", "role", "privilege",
                       "required", "provisioning", "description", "note"}
        }
        for row in accounts
    }
    return ProjectionData(
        AccountContext(
            missing_account_refs=auth.missing_account_refs,
            provisioning_instructions=RunbookInstructions(
                records={ref: by_key.get(ref, {}) for ref in auth.missing_account_refs},
                documents=_prepared_runbooks(
                    p,
                    references=(setup,) if setup else (),
                    generic=("provision-test-account.md",),
                ),
            ),
            prepared_resources=_prepared_resources(
                _runbook_payload(p),
                account_refs=auth.missing_account_refs,
                include_fixtures=False,
                include_dependencies=False,
            ),
        )
    )


def project_environment(p, job):
    del job
    launch = _launch_payload(p)
    resolved = p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id), required=True)
    # A dependency's identity is its `target`, which is also the runbook's `dependency_ids` key.
    dependencies = tuple(
        target_context_models.DependencyReference.model_validate(row)
        for row in (resolved.get("depends_on") if isinstance(resolved, dict) else None) or ()
        if isinstance(row, dict)
    )
    current_runbook = runbook_artifact_models.RunbookArtifact.model_validate(_runbook_payload(p))
    existing = {row.record_key for row in current_runbook.dependency_ids}
    unmet = [row for row in dependencies if row.target not in existing]
    raw = p.target_spec.raw if isinstance(p.target_spec.raw, dict) else {}
    raw_setup = raw.get("setup")
    if raw_setup is None and isinstance(raw.get("build"), dict):
        raw_setup = raw["build"].get("setup")
    setup_refs = (
        [raw_setup] if isinstance(raw_setup, str) else (list(raw_setup) if isinstance(raw_setup, (list, tuple)) else [])
    )
    # The armed artifact is the one reading of the target's dependency rows: taking the setup
    # references from the live spec instead lets a spec edited after the run was armed disagree with
    # the records the agent receives, in the same function.
    setup_refs.extend(row.setup for row in dependencies if row.setup)
    return ProjectionData(
        EnvironmentContext(
            unmet_dependencies=tuple(unmet),
            setup_fixture_instructions=RunbookInstructions(
                records={
                    "dependencies": [
                        row.model_dump(by_alias=True, exclude_unset=True) for row in dependencies
                    ],
                    "integration": p.target_spec.integration,
                    "notes": p.target_spec.notes,
                },
                documents=_prepared_runbooks(
                    p,
                    references=setup_refs,
                ),
            ),
            prepared_resources=_prepared_resources(
                current_runbook.model_dump(by_alias=True, exclude_unset=True),
                dependency_refs=tuple(existing) + tuple(row.target for row in dependencies),
                include_resources=True,
            ),
            auth_refs=_auth_projection(launch),
            recon=p.json(run_folder.recon_file(p.runs_dir, p.run_id)),
        )
    )


def project_change(p, job):
    """Split the change artifact into the three things the contract names, each carried once.

    The diff is the bulk of this artifact, so carrying the whole
    artifact AND the diff again beside it sends that bulk twice for a job that reads it once. The
    collector that wrote the artifact already caps each file's excerpt and how many files it compares,
    so the diff arrives sized by its own owner and needs no second bound here.
    """
    change = p.json(run_folder.change_intelligence_file(p.runs_dir, p.run_id), required=True)
    # `changes` is the field the artifact's own model declares for the diff; a key no writer
    # produces would read as "no diff" and send the bulk twice.
    diff_key = "changes" if "changes" in change else ""
    return ProjectionData(
        ChangeContext(
            source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
            # The artifact's own model always carries this block, so a second source here would be a
            # different pin for the same run whenever the two disagreed.
            source_pin=change.get("source_pin") or {},
            change_intelligence={key: value for key, value in change.items() if key != diff_key},
            bounded_diff=change.get(diff_key) if diff_key else change,
            recon=p.json(run_folder.recon_file(p.runs_dir, p.run_id)),
        )
    )


def project_check(p, job):
    runbook = _runbook_payload(p)
    if not isinstance(runbook, dict) or is_unread(runbook):
        raise AgentInputBuildError("check requires the current prepared runbook")
    if job.plan_rows:
        rows = select_plan_rows(p.json(run_folder.check_plan_file(p.runs_dir, p.run_id), required=True), job)
        assignment = {"plan_rows": [row.model_dump(by_alias=True, exclude_unset=True) for row in rows]}
        skills = tuple(dict.fromkeys(row.skill for row in rows))
        targets = job.check_targets(rows)
        repository = _job_repository(rows)
        job_terms = (*job.inputs, *job.scope, *(row.item for row in rows))
    else:
        if not job.inputs or len(job.scope) != 1 or not str(job.skill).strip():
            raise AgentInputBuildError(
                "an agent-authored check needs source references, one scope asset and a skill; "
                f"got inputs={list(job.inputs)!r} scope={list(job.scope)!r} skill={job.skill!r}"
            )
        assignment = {"child_item": {"item": job.objective, "skill": job.skill, "asset": job.scope[0]}}
        skills = (job.skill,)
        targets = job.check_targets([])
        repository = job.repository
        job_terms = (*job.inputs, *job.scope)
    exact_terms = (*job_terms, *skills)
    # One asset, because the invocations below bind every skill's arguments to this asset's values. A
    # job carries as many SKILLS as its scenario grouped into it — a perimeter work unit holds every
    # skill for one asset — and each gets its own line.
    if len(targets) != 1:
        raise AgentInputBuildError(f"a check job runs against one asset; got targets={list(targets)!r}")
    skill_text = {skill: p.text(_skill_path(p.project_root, skill), required=True) for skill in skills}
    org = org_config_mod.load_org_config(p.instance_root)
    try:
        invocation = skill_arguments.invocations(
            skills,
            skill_text.__getitem__,
            skill_arguments.run_values(
                target=targets[0],
                callback=p.callback,
                work_dir=p.work_dir,
                operator=org_config_mod.operator_infrastructure(org),
                oob=(org or {}).get("oob") or {},
                fixtures=_fixtures_by_key(runbook),
                accounts=_resolved_accounts(p),
                excluded=facts_mod.engagement_boundary(p.runs_dir, p.run_id).excluded,
                auth_methods=_resolved_auth_methods(p),
                source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
                repository=repository,
                project_root=p.project_root,
                run_id=p.run_id,
                job_id=job.job_id,
            ),
        )
        # The union, because one job carries every skill for one asset and each asked for its own
        # fields. Identity fields are added by the caller, so a skill declaring nothing still knows
        # which asset and which tier it is on.
        context_fields = tuple(
            dict.fromkeys(field for text in skill_text.values() for field in skill_arguments.declared_context(text))
        )
    except (
        skill_arguments.SkillArgumentError,
        layout_mod.SourceLocationRefused,
        org_config_mod.OperatorInfrastructureInvalid,
    ) as error:
        # The org-config refusal is caught here for the same reason as the argument one: both say this
        # job cannot be built, and the caller's `except AgentInputBuildError` is what fails one job
        # rather than ending the run with the job still claimed. A typo in `org.yaml`'s operator block
        # would otherwise take down every run, not the one check that reads it. A `repos:` value that
        # resolves outside the sources root is the same shape, from the target spec instead.
        raise AgentInputBuildError(str(error)) from None
    overlap = check_overlap(
        p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[]),
        p.json(run_folder.workflow_jobs_file(p.runs_dir, p.run_id), default={}), targets, job.job_id,
    )
    prepared = CheckContext(
        prepared_resources=_prepared_resources(runbook),
        exact_assignment=assignment,
        callback=p.callback,
        recon=_recon_facts(p.json(run_folder.recon_file(p.runs_dir, p.run_id)), terms=exact_terms),
        change=_change_facts(p.json(run_folder.change_analysis_file(p.runs_dir, p.run_id)), terms=exact_terms),
        discovery=_discovery_facts(p.json(run_folder.discovery_file(p.runs_dir, p.run_id)), terms=exact_terms),
        overlap=overlap,
    )
    return ProjectionData(prepared, invocation=invocation, context_fields=context_fields)


def project_discovery(p, job):
    runbook = _runbook_payload(p)
    plan = p.json(run_folder.check_plan_file(p.runs_dir, p.run_id), required=True)
    parsed = plan_models.CheckPlan.model_validate(plan if isinstance(plan, dict) else {})
    worklist = [
        row.model_dump(by_alias=True, exclude_unset=True)
        for row in parsed.all_rows()
    ]
    _assert_readable(skill_arguments.checks_dir(p.project_root), p.boundary)
    try:
        skill_catalog = skill_arguments.check_catalog(p.project_root)
    except OSError as error:
        # One job fails loudly. A discovery agent handed an empty catalog proposes leads naming
        # checks that do not resolve, and the run reads as having found nothing to invoke.
        raise AgentInputBuildError(f"skill catalog is unreadable: {error}") from error
    if not skill_catalog:
        raise AgentInputBuildError("skill catalog is empty: this run can invoke no check")
    return ProjectionData(
        DiscoveryContext(
            source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
            prepared_resources=_prepared_resources(runbook),
            worklist=tuple(worklist),
            skill_catalog=skill_catalog,
            recon=p.json(run_folder.recon_file(p.runs_dir, p.run_id)),
            change=p.json(run_folder.change_analysis_file(p.runs_dir, p.run_id)),
            recorded_results=_settled_ledger(p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])),
            in_flight=_in_flight_checks(p.json(run_folder.workflow_jobs_file(p.runs_dir, p.run_id), default={})),
        )
    )


@dataclasses.dataclass(frozen=True)
class _Candidate:
    """The recorded verdict a verification, production validation or report is about, and what decided it."""

    verdict: check_result_models.PublishedCheckResult
    decision: Any
    evidence: list

    def packet(self, *, without=()):
        """The verdict as the job's packet shows it."""
        return PacketVerdict.of(self.verdict, without=without)


def _candidate_context(p, job):
    verdict = _select_result(p.json(run_folder.check_results_file(p.runs_dir, p.run_id), required=True), job)
    decisions = check_publication.load_decisions(p.runs_dir, p.run_id)
    return _Candidate(verdict=verdict, decision=decisions.get(verdict.identity), evidence=_evidence_for(p, verdict))


def project_verify(p, job):
    runbook = _runbook_payload(p)
    candidate = _candidate_context(p, job)
    return ProjectionData(
        VerifyContext(
            prepared_resources=_prepared_resources(runbook),
            candidate=candidate.packet(),
            decision_evidence=DecisionEvidence(decision=candidate.decision, evidence=candidate.evidence),
            tracker=_tracker_projection(
                p.json(run_folder.known_issues_file(p.runs_dir, p.run_id)),
                terms=(job.queue_item, *job.scope),
            ),
            discovery_origin=_discovery_facts(
                p.json(run_folder.discovery_file(p.runs_dir, p.run_id)),
                terms=(job.queue_item, *job.scope),
            ),
        )
    )


def project_prodval(p, job):
    runbook = _runbook_payload(p)
    candidate = _candidate_context(p, job)
    return ProjectionData(
        ProdvalContext(
            prepared_resources=_prepared_resources(runbook),
            source_verdict_evidence=VerdictEvidence(verdict=candidate.packet(), evidence=candidate.evidence),
            prod_access=p.json(run_folder.prod_access_file(p.runs_dir, p.run_id), required=True),
            validation_asset=str(job.validation_asset),
        )
    )


def _verification_for(p, job):
    from dastlib.domain.verify_artifact_models import VerificationArtifact

    verify_dir = run_folder.verify_dir(p.runs_dir, p.run_id)
    _assert_readable(verify_dir, p.boundary)
    try:
        names = sorted(name for name in os.listdir(verify_dir) if name.endswith(".json"))
    except OSError as error:
        raise AgentInputBuildError(f"verification directory is unreadable: {error}") from error
    matches = []
    results = check_result_models.RecordedCheckResults.from_list(
        p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])
    )
    for name in names:
        payload = p.json(os.path.join(verify_dir, name))
        if (
            isinstance(payload, dict)
            and VerificationArtifact.model_validate(payload).matches(
                item=job.queue_item, target=job.scope[0] if job.scope else "",
                source_verdict_id=job.source_verdict_id, results=results,
            )
        ):
            matches.append(payload)
    if len(matches) != 1:
        raise AgentInputBuildError(f"report needs one exact verification artifact, got {len(matches)}")
    return matches[0]


def project_report(p, job):
    candidate = _candidate_context(p, job)
    status = candidate.verdict.status
    report_kind = {
        check_result_models.VerdictStatus.VULN: finding_models_mod.ReportKind.CURATED,
        check_result_models.VerdictStatus.INCONCLUSIVE: finding_models_mod.ReportKind.INCONCLUSIVE,
    }.get(status)
    if report_kind is None:
        raise AgentInputBuildError(f"report source verdict has unsupported status: {status!r}")
    return ProjectionData(
        ReportContext(
            report_kind=report_kind,
            verdict=candidate.packet(without={"ceded"}),
            verification=(
                _verification_for(p, job) if report_kind == finding_models_mod.ReportKind.CURATED else None
            ),
            decision_trace=candidate.decision,
            cited_evidence=candidate.evidence,
            tracker=_tracker_projection(
                p.json(run_folder.known_issues_file(p.runs_dir, p.run_id)),
                terms=(job.queue_item, *job.scope),
            ),
            ceded_subjects=_reported_owners(p, candidate.verdict.ceded),
        )
    )


def _reported_owners(p, ceded_subjects):
    """The subjects a verdict ceded whose owner is itself reported.

    Decided here, when the report is written, by the rule that decides which verdicts are reported: an
    owner downgraded after the cede is no longer reported, and the subject then stays with the verdict
    that examined it rather than leaving the run with no report of it at all.
    """
    rows = check_result_models.RecordedCheckResults.from_list(
        p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])
    )
    owned = []
    for ceded in ceded_subjects:
        owner = rows.select(verdict_id=ceded.owner_verdict_id) if ceded.owner_verdict_id else None
        if owner is not None and run_insights_mod.qualifies_for_report(
            owner.status, owner.check_id, owner.hypothesis, owner.reasoning, item=owner.item
        ):
            owned.append(CededToReportedVerdict(ceded=ceded, owner_item=owner.item))
    return tuple(owned)


def project_close(p, job):
    del job
    runbook = _runbook_payload(p)
    runbook = runbook if isinstance(runbook, dict) else {}
    discovery = p.json(run_folder.discovery_file(p.runs_dir, p.run_id))
    return ProjectionData(
        CloseContext(
            created_resources=tuple(runbook.get("created_resources") or []),
            cleanup_instructions=tuple(
                row.get("cleanup_runbook")
                for row in runbook.get("created_resources") or []
                if isinstance(row, dict) and row.get("cleanup_runbook")
            ),
            discovery_tool_growth={
                "discovery": discovery,
                "tool_growth": _tool_growth_projection(p),
            },
            current_findings=_findings_only(p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])),
            skill_proposals=tuple(discovery.get("skill_growth") or ()) if isinstance(discovery, dict) else (),
        )
    )


def _proposal_under_audit(p, job):
    """The proposal one audit-loop job addresses, its two bodies, and the verdicts it cites.

    One reader for both halves of the loop: the auditor and the reviser are given the same proposal, and
    two readers of one artifact are how they come to be given different bodies.
    """
    proposed_path = str(job.inputs[0]) if job.inputs else ""
    growth = p.json(run_folder.skill_growth_file(p.runs_dir, p.run_id), required=True)
    proposals = growth.get("proposals") if isinstance(growth, dict) else None
    named = [
        row
        for row in (proposals if isinstance(proposals, list) else [])
        if isinstance(row, dict) and str(row.get("path") or "") == proposed_path
    ]
    if len(named) != 1:
        raise AgentInputBuildError(
            f"the skill audit loop needs one exact proposal for {proposed_path!r}, and the Phase 9 "
            f"artifact carries {len(named)}"
        )
    proposal = named[0]
    check_id = str(proposal.get("check_id") or "")
    verdicts = p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])
    return (
        proposed_path,
        str(proposal.get("content") or ""),
        p.text(os.path.join(p.project_root, proposed_path), required=True),
        [
            row
            for row in (verdicts if isinstance(verdicts, list) else [])
            if isinstance(row, dict) and str(row.get("check_id") or "") == check_id
        ],
    )


def _last_skill_ruling(p, proposed_path):
    """The last ruling answered on one proposal, or `{}` before the first — what both halves of the loop
    are answering.

    Bounded by the attempts the REVIEW has had, whichever side is asking — a file naming any other
    attempt is not a ruling this run produced, and a packet must not carry one to an agent that would act
    on it. Both the bound and the lookup are the ledger's own, so this packet cannot disagree with the
    loop about which ruling is the last one.
    """
    ledger = p.json(run_folder.workflow_jobs_file(p.runs_dir, p.run_id), default={})
    answered = skill_updates_mod.rulings_for(
        p.runs_dir,
        p.run_id,
        proposed_path,
        answerable_attempts(handouts_of(ledger, skill_updates_mod.audit_job_id(proposed_path))),
    )
    # The packet is JSON an agent reads, so the ruling leaves its model here and nowhere earlier:
    # every reader inside the engine asks the model, and only the serialization edge takes a dict.
    return answered[-1].model_dump(mode="json") if answered else {}


def project_skill_audit(p, job):
    """The one proposal this job rules on, beside the file it would replace.

    Both bodies in full: the rubric reads the file, and a summary of a replacement body is exactly what
    an audit cannot work from. One job per proposal per round, so each is one file against one file.
    """
    proposed_path, proposed_body, current_body, source_verdict = _proposal_under_audit(p, job)
    return ProjectionData(
        SkillAuditContext(
            proposed_path=proposed_path,
            proposed_body=proposed_body,
            current_body=current_body,
            source_verdict=source_verdict,
            # The file this job wrote on its last round, still holding that ruling: the applicator replaces
            # it only when this round settles.
            previous_ruling=_last_skill_ruling(p, proposed_path),
        )
    )


def project_skill_revision(p, job):
    """The rejected body and the ruling that rejected it, for the proposer to answer.

    The ruling is read from the file the audit job wrote, addressed by that job's id. The dispatcher hands
    this job out only after that audit settled, and reopens it when a newer ruling arrives, so the file
    holds the ruling this revision owes an answer to.
    """
    proposed_path, proposed_body, current_body, source_verdict = _proposal_under_audit(p, job)
    ruling = _last_skill_ruling(p, proposed_path)
    if not ruling:
        raise AgentInputBuildError(
            f"no ruling has been answered on {proposed_path!r}, so there are no defects to answer"
        )
    return ProjectionData(
        SkillRevisionContext(
            proposed_path=proposed_path,
            proposed_body=proposed_body,
            current_body=current_body,
            ruling=ruling,
            source_verdict=source_verdict,
        )
    )


def project_repair(p, job):
    destinations = tuple(getattr(job, "repair_destinations", []))
    sources = []
    evidence = []
    decision_keys = {str(row.key or "") for row in getattr(job, "repair_decision_keys", ()) if row.key}
    if "decisions.json" in destinations:
        decisions = check_publication.load_decisions(p.runs_dir, p.run_id)
        verdicts = check_result_models.RecordedCheckResults.from_list(
            p.json(run_folder.check_results_file(p.runs_dir, p.run_id), required=True)
        )
        exact = [
            row
            for row in verdicts.rows
            if row.identity in decision_keys or f"{row.target}|{row.item}" in decision_keys or row.item in decision_keys
        ]
        sources.append({
            "ref": "decisions.json", "current": decisions,
            "source_verdicts": [row.model_dump(mode="json", exclude_unset=True) for row in exact],
        })
        for verdict in exact:
            evidence.extend(_evidence_for(p, verdict))
    for destination in destinations:
        match = re.fullmatch(r"finding-reports/([^/]+)/([^/]+\.json)", destination)
        if match and p.reports_dir:
            try:
                source_path = repair_mod.authoritative_primary_source_path(
                    p.runs_dir, p.run_id, p.reports_dir, destination
                )
            except repair_mod.RepairPublicationError as error:
                raise AgentInputBuildError(str(error)) from error
            sources.append(
                {
                    "ref": destination,
                    "current": p.json(source_path, required=True),
                }
            )
    return ProjectionData(
        RepairContext(
            validation_failures=tuple(job.inputs),
            authoritative_source={
                "description": getattr(job, "repair_source", ""),
                "records": sources,
            },
            authorized_staged_destinations=destinations,
            existing_evidence=tuple(evidence),
        )
    )


def project_research(p, job):
    runbook = _runbook_payload(p)
    exact_terms = (*job.inputs, *job.scope)
    return ProjectionData(
        ResearchContext(
            source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
            recon=_recon_facts(p.json(run_folder.recon_file(p.runs_dir, p.run_id)), terms=exact_terms),
            change=_change_facts(p.json(run_folder.change_analysis_file(p.runs_dir, p.run_id)), terms=exact_terms),
            prepared_resources=_prepared_resources(runbook),
        )
    )
