"""Pure and read-only context projection for named agent contracts."""

from __future__ import annotations

import dataclasses
import os
from typing import Any

from dastlib import (
    kernel as kernel_mod,
    layout as layout_mod,
    org_config as org_config_mod,
    run_folder,
)
from dastlib.domain import (
    check_result_models,
    finding_models as finding_models_mod,
    plan_models,
    resolved_target_models,
    runbook_artifact_models,
)
from dastlib.domain.agent_execution_models import SkillGrowthArtifact
from dastlib.domain.analysis_models import DecisionTraceSet
from dastlib.domain.workflow_models import JobLedger
from dastlib.findings import check_publication
from dastlib.registry import targets as targets_mod
from dastlib.run import (
    repair as repair_mod,
    skill_updates as skill_updates_mod,
    teardown as teardown_mod,
)
from dastlib.workflow import facts as facts_mod, queue_review, skill_arguments
from dastlib.workflow.agent_input_context import (
    _assert_readable,
    _auth_projection,
    _change_facts,
    _discovery_facts,
    _evidence_for,
    _findings_only,
    _in_flight_checks,
    _job_repository,
    _launch_payload,
    _launch_preparation,
    _prepared_for_checks,
    _prepared_runbooks,
    _readable_source_checkouts,
    _recon_facts,
    _resolved_accounts,
    _resolved_auth_methods,
    _runbook,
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
    EarlierReview,
    EnvironmentContext,
    PacketVerdict,
    PreparedResources,
    ProdvalContext,
    ProjectionData,
    QueueReviewContext,
    ReceivedSubjects,
    ReconContext,
    RecordedFindingEvidence,
    RepairContext,
    RepairRecord,
    RepairSource,
    ReportContext,
    ReportedProduction,
    ResearchContext,
    RetestContext,
    ReviewQuestion,
    ReviewVerdict,
    RunbookInstructions,
    SkillAuditContext,
    SkillRevisionContext,
    VerdictEvidence,
    VerifyContext,
)
from dastlib.workflow.retested_finding import RetestedFindings, recorded_verdict


def project_recon(p, job):
    del job
    launch = _launch_payload(p)
    methodology = {
        "recon-phase-0": p.text(
            os.path.join(skill_arguments.commands_dir(p.project_root), "recon-orchestrator.md"),
            required=True,
        )
    }
    return ProjectionData(
        ReconContext(
            recon_collection=p.json(run_folder.recon_collection_file(p.runs_dir, p.run_id), required=True),
            auth_refs=_auth_projection(launch, _runbook(p)),
        ),
        methodology,
    )


def project_account(p, job):
    del job
    prepared = _launch_preparation(_launch_payload(p))
    tier, stand = prepared.tier, prepared.stand
    assigned = tuple(prepared.auth.missing_account_refs)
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
            missing_account_refs=assigned,
            provisioning_instructions=RunbookInstructions(
                records={ref: by_key.get(ref, {}) for ref in assigned},
                documents=_prepared_runbooks(
                    p,
                    references=(setup,) if setup else (),
                    generic=("provision-test-account.md",),
                ),
            ),
            prepared_resources=PreparedResources(
                resources=tuple(row for row in _runbook(p).resources if row.resource in assigned),
            ),
        )
    )


def project_environment(p, job):
    del job
    launch = _launch_payload(p)
    resolved = p.json(run_folder.resolved_target_file(p.runs_dir, p.run_id), required=True)
    dependencies = resolved_target_models.ResolvedTarget.model_validate(resolved).depends_on
    runbook = _runbook(p)
    prepared = {
        row.resource
        for row in runbook.of_kind(runbook_artifact_models.ResourceKind.DEPENDENCY)
        if row.usable
    }
    unmet = [row for row in dependencies if row.target not in prepared]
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
                    "integration": p.target_spec.integration,
                    "notes": p.target_spec.notes,
                },
                documents=_prepared_runbooks(
                    p,
                    references=setup_refs,
                ),
            ),
            prepared_resources=PreparedResources(
                resources=runbook.in_use(), values=runbook.values, notes=tuple(runbook.notes),
            ),
            auth_refs=_auth_projection(launch, runbook),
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
    if is_unread(_runbook_payload(p)):
        raise AgentInputBuildError("check requires the current prepared runbook")
    runbook = _runbook(p)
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
                prepared_values=runbook.values,
                accounts=_resolved_accounts(p),
                auth_methods=_resolved_auth_methods(p),
                source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
                repository=repository,
                project_root=p.project_root,
                env_rules=job.env_rules,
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
        prepared_resources=_prepared_for_checks(runbook),
        exact_assignment=assignment,
        callback=p.callback,
        recon=_recon_facts(p.json(run_folder.recon_file(p.runs_dir, p.run_id)), terms=exact_terms),
        change=_change_facts(p.json(run_folder.change_analysis_file(p.runs_dir, p.run_id)), terms=exact_terms),
        discovery=_discovery_facts(p.json(run_folder.discovery_file(p.runs_dir, p.run_id)), terms=exact_terms),
        overlap=overlap,
    )
    return ProjectionData(prepared, invocation=invocation, context_fields=context_fields)


def project_retest(p, job):
    [row] = select_plan_rows(p.json(run_folder.check_plan_file(p.runs_dir, p.run_id), required=True), job)
    retested = RetestedFindings(p.runs_dir, p.run_id).of(row.id)
    verdict = recorded_verdict(p.runs_dir, row)
    return ProjectionData(
        RetestContext(
            source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
            prepared_resources=_prepared_for_checks(_runbook(p)),
            finding=dict(retested.subject.finding) or {"title": row.item},
            address=row.target,
            note=retested.subject.note,
            callback=p.callback,
            original=_original_evidence(p.of_run(row.source_run), verdict) if verdict else None,
        )
    )


def _original_evidence(earlier, verdict):
    """What the finding rested on in the run that recorded it, with those of its cited rows still held."""
    decision = check_publication.load_decisions(earlier.runs_dir, earlier.run_id).get(verdict.identity)
    return RecordedFindingEvidence(
        verdict=PacketVerdict.of(verdict), decision=decision, evidence=_evidence_for(earlier, verdict, required=False))


def project_discovery(p, job):
    runbook = _runbook(p)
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
            prepared_resources=_prepared_for_checks(runbook),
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


#: What a verdict says about other verdicts. A report packet states the relations that hold instead.
_RELATIONS = {"ceded", "left_to_report"}


def _quoted(p, verdict, *, without=()):
    """A verdict quoted beside the job's own, with those of its cited rows that resolve."""
    return VerdictEvidence(
        verdict=PacketVerdict.of(verdict, without=without), evidence=_evidence_for(p, verdict, required=False))


def _recorded_results(p):
    return check_result_models.RecordedCheckResults.from_list(
        p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])
    )


def _candidate_context(p, job):
    verdict = _select_result(p.json(run_folder.check_results_file(p.runs_dir, p.run_id), required=True), job)
    decisions = check_publication.load_decisions(p.runs_dir, p.run_id)
    return _Candidate(verdict=verdict, decision=decisions.get(verdict.identity), evidence=_evidence_for(p, verdict))


def project_verify(p, job):
    runbook = _runbook(p)
    candidate = _candidate_context(p, job)
    return ProjectionData(
        VerifyContext(
            prepared_resources=_prepared_for_checks(runbook),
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
            refuted_by=tuple(
                _quoted(p, row, without=_RELATIONS) for row in _recorded_results(p).refuted_by(candidate.verdict)
            ),
        )
    )


def project_prodval(p, job):
    # No prepared resources: `prepared_runbook.held_for` states why a production re-test is given none.
    candidate = _candidate_context(p, job)
    return ProjectionData(
        ProdvalContext(
            source_verdict_evidence=VerdictEvidence(verdict=candidate.packet(), evidence=candidate.evidence),
            validation_asset=str(job.validation_asset),
        )
    )


def _verification_for(p, job, *, required):
    """The ruling on the reported verdict; an unconfirmed finding has one only when another verdict refuted it."""
    from dastlib.domain.verify_artifact_models import VerificationArtifact

    verify_dir = run_folder.verify_dir(p.runs_dir, p.run_id)
    if not required and not os.path.isdir(verify_dir):
        return None
    _assert_readable(verify_dir, p.boundary)
    try:
        names = sorted(name for name in os.listdir(verify_dir) if name.endswith(".json"))
    except OSError as error:
        raise AgentInputBuildError(f"verification directory is unreadable: {error}") from error
    matches = []
    results = _recorded_results(p)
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
    if not matches and not required:
        return None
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
    results = _recorded_results(p)
    in_their_stead = {row.identity for row in results.written_up_in(candidate.verdict)}
    return ProjectionData(
        ReportContext(
            report_kind=report_kind,
            verdict=candidate.packet(without=_RELATIONS),
            verification=_verification_for(p, job, required=report_kind == finding_models_mod.ReportKind.CURATED),
            decision_trace=candidate.decision,
            cited_evidence=candidate.evidence,
            production=_production(p, candidate.verdict),
            published_production=check_result_models.reported_production_answer(
                results, candidate.verdict, _production_surface(p)).status,
            tracker=_tracker_projection(
                p.json(run_folder.known_issues_file(p.runs_dir, p.run_id)),
                terms=(job.queue_item, *job.scope),
            ),
            ceded_subjects=tuple(
                CededToReportedVerdict(ceded=ceded, owner_item=owner.item)
                for ceded, owner in results.held_elsewhere(candidate.verdict)
            ),
            received_subjects=tuple(
                ReceivedSubjects(
                    subjects=subjects, source=_quoted(p, source, without=_RELATIONS),
                    production=_production(p, source)
                    if source.is_confirmed_finding and source.identity in in_their_stead else None,
                )
                for source, subjects in results.received_from(candidate.verdict)
            ),
        )
    )


def _production_surface(p):
    try:
        return targets_mod.production_surface_for_run(p.runs_dir, p.run_id)
    except targets_mod.ArmedSpecUnreadable as error:
        raise AgentInputBuildError(str(error)) from error


def _production(p, verdict):
    """The run's production answer for one finding, with the re-test it rests on."""
    answer = check_result_models.production_answer(_recorded_results(p).rows, verdict, _production_surface(p))
    return ReportedProduction(
        status=answer.status,
        reason=answer.reason,
        validations=tuple(_quoted(p, row) for row in answer.validations),
    )


def project_close(p, job):
    discovery = p.json(run_folder.discovery_file(p.runs_dir, p.run_id))
    removed = teardown_mod.removed_before(p.runs_dir, p.run_id, job_id=job.job_id, attempt=job.attempt)
    # A re-test has no findings of its own: its verdicts answer for the ones another run already learned from.
    findings = (
        _findings_only(p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[]))
        if facts_mod.run_work(p.runs_dir, p.run_id).skill_growth else ()
    )
    return ProjectionData(
        CloseContext(
            # Whatever is left out, the host records itself: what these rules keep, and what is already removed.
            resources=tuple(row for row in _runbook(p).removable(job.env_rules) if row.resource not in removed),
            discovery_tool_growth={
                "discovery": discovery,
                "tool_growth": _tool_growth_projection(p),
            },
            current_findings=findings,
            skill_proposals=tuple(discovery.get("skill_growth") or ()) if isinstance(discovery, dict) else (),
        )
    )


def _proposal_under_audit(p, job):
    """The proposal one audit-loop job addresses, its two bodies, and the verdicts it cites.

    One reader for both halves of the loop: the auditor and the reviser are given the same proposal, and
    two readers of one artifact are how they come to be given different bodies.
    """
    proposed_path = job.draft_path
    try:
        proposal = skill_updates_mod.proposal_for(
            SkillGrowthArtifact.model_validate(
                p.json(run_folder.skill_growth_file(p.runs_dir, p.run_id), required=True)), proposed_path)
    except ValueError as error:
        raise AgentInputBuildError(str(error)) from None
    verdicts = p.json(run_folder.check_results_file(p.runs_dir, p.run_id), default=[])
    return (
        proposed_path,
        proposal.content,
        p.text(os.path.join(p.project_root, proposed_path), required=True),
        [
            row
            for row in (verdicts if isinstance(verdicts, list) else [])
            if isinstance(row, dict) and str(row.get("check_id") or "") == proposal.check_id
        ],
    )


def _last_skill_ruling(p, proposed_path):
    """The last ruling answered on one proposal, or `{}` before the first: what both halves of the loop answer."""
    answered = skill_updates_mod.answered_rulings(p.runs_dir, p.run_id, proposed_path)
    # The packet is JSON an agent reads, so the ruling leaves its model here and nowhere earlier:
    # every reader inside the engine asks the model, and only the serialization edge takes a dict.
    return answered[-1].model_dump(mode="json") if answered else {}


def project_queue_review(p, job):
    """The review's inputs as short rows; the session opens a full verdict with `dast verdict`."""
    ledger = JobLedger.model_validate(p.json(run_folder.workflow_jobs_file(p.runs_dir, p.run_id), required=True))
    decisions = check_publication.load_decisions(p.runs_dir, p.run_id)
    given = set(job.inputs)
    traces = DecisionTraceSet.from_dict(decisions)
    rows = [
        ReviewVerdict(
            verdict_id=row.identity, check_id=row.check_id, target=row.target, status=row.status, item=row.item,
            summary=trace.summary if (trace := traces.get(row.identity)) is not None else "",
        )
        for row in queue_review.reviewable(_recorded_results(p))
    ]
    return ProjectionData(QueueReviewContext(
        questions=tuple(
            ReviewQuestion(
                question=row.proposal.job_id, proposed_by=row.proposal.parent_job_id, skill=row.proposal.skill,
                scope=tuple(row.proposal.scope), objective=row.proposal.objective, inputs=tuple(row.proposal.inputs),
                earlier_review=EarlierReview(
                    grounds=row.review.grounds, obstacle=row.review.obstacle, reason=row.review.reason,
                ) if row.review is not None else None,
            )
            for row in ledger.waiting_questions if row.proposal.job_id in given
        ),
        verdicts=tuple(row for row in rows if row.verdict_id in given),
        earlier_verdicts=tuple(row for row in rows if row.verdict_id not in given),
    ))


def project_skill_audit(p, job):
    """The one proposal this job rules on, whole, and what it changes in the file it would replace.

    One job per proposal per round, so each is one body against one file.
    """
    proposed_path, proposed_body, current_body, source_verdict = _proposal_under_audit(p, job)
    return ProjectionData(
        SkillAuditContext(
            proposed_path=proposed_path,
            proposed_body=proposed_body,
            draft_file=p.draft_file,
            changes=kernel_mod.text_diff(
                current_body, proposed_body, before_name="current", after_name="proposed"),
            replaces=kernel_mod.canonical_digest(current_body),
            source_verdict=source_verdict,
            previous_ruling=_last_skill_ruling(p, proposed_path),
        )
    )


def project_skill_revision(p, job):
    """The rejected body as a file, and the ruling that rejected it, for the proposer to answer.

    The dispatcher hands this job out only after that audit settled, and reopens it when a newer ruling
    arrives, so the last ruling is the one this revision owes an answer to.
    """
    proposed_path, _proposed_body, _current_body, source_verdict = _proposal_under_audit(p, job)
    ruling = _last_skill_ruling(p, proposed_path)
    if not ruling:
        raise AgentInputBuildError(
            f"no ruling has been answered on {proposed_path!r}, so there are no defects to answer"
        )
    return ProjectionData(
        SkillRevisionContext(
            proposed_path=proposed_path,
            draft_file=p.draft_file,
            ruling=ruling,
            source_verdict=source_verdict,
        )
    )


def project_repair(p, job):
    failures = list(job.inputs)
    records = []
    evidence = []
    repairable = ()
    for destination in job.repair_destinations:
        if destination == run_folder.DECISIONS_FILE:
            record, cited = _decisions_to_repair(p, job)
            evidence.extend(cited)
        else:
            record = _report_to_repair(p, destination)
            repairable = tuple(sorted(repair_mod.REPAIRABLE_PRIMARY_FIELDS))
            failures.extend(f"{destination}: {refusal}" for refusal in repair_mod.delivery_refusals(
                p.reports_dir, destination, record.current))
        records.append(record)
    return ProjectionData(
        RepairContext(
            validation_failures=tuple(failures),
            authoritative_source=RepairSource(description=job.repair_source, records=tuple(records)),
            authorized_staged_destinations=tuple(job.repair_destinations),
            repairable_fields=repairable,
            existing_evidence=tuple(evidence),
        )
    )


def _repair_record(p, destination, current, source_verdicts=()):
    return RepairRecord(
        ref=destination, current=current, source_verdicts=source_verdicts,
        before_sha256=repair_mod.current_sha256(p.runs_dir, p.run_id, p.reports_dir, destination))


def _decisions_to_repair(p, job):
    decision_keys = {str(row.key or "") for row in job.repair_decision_keys if row.key}
    verdicts = check_result_models.RecordedCheckResults.from_list(
        p.json(run_folder.check_results_file(p.runs_dir, p.run_id), required=True)
    )
    exact = [row for row in verdicts.rows if row.identity in decision_keys]
    record = _repair_record(
        p, run_folder.DECISIONS_FILE, check_publication.load_decisions(p.runs_dir, p.run_id),
        tuple(PacketVerdict.of(row) for row in exact))
    return record, [cited for verdict in exact for cited in _evidence_for(p, verdict)]


def _report_to_repair(p, destination):
    try:
        source_path = repair_mod.authoritative_primary_source_path(p.runs_dir, p.run_id, p.reports_dir, destination)
    except repair_mod.RepairPublicationError as error:
        raise AgentInputBuildError(str(error)) from error
    return _repair_record(p, destination, p.json(source_path, required=True))


def project_research(p, job):
    runbook = _runbook(p)
    exact_terms = (*job.inputs, *job.scope)
    return ProjectionData(
        ResearchContext(
            source_checkouts=_readable_source_checkouts(p, job_id=job.job_id),
            recon=_recon_facts(p.json(run_folder.recon_file(p.runs_dir, p.run_id)), terms=exact_terms),
            change=_change_facts(p.json(run_folder.change_analysis_file(p.runs_dir, p.run_id)), terms=exact_terms),
            prepared_resources=_prepared_for_checks(runbook),
        )
    )
