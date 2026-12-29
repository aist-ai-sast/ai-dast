"""Assemble template-ready data for run reports and the report hub."""

from __future__ import annotations

import os

from dastlib import (
    finding_sidecar as finding_sidecar_mod,
    kernel as kernel_mod,
    layout as layout_mod,
    report_tree,
    run_folder,
)
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    report_models as report_models_mod,
    target_context_models as target_context_models_mod,
)
from dastlib.domain.check_result_models import (
    NOT_DERIVED_VERDICT_SQL,
    VERDICT_STATUSES,
    VerdictStatus,
    cited_evidence_seqs,
)
from dastlib.findings import (
    agent_attribution as agent_attribution_mod,
    check_publication,
    production_gate as production_gate_mod,
    report_lookup as report_lookup_mod,
    run_insights as run_insights_mod,
)
from dastlib.registry import targets as targets_mod
from dastlib.reporting import evidence as evidence_mod, hub_projection as hub_projection_mod
from dastlib.reporting.command_display import describe_step
from dastlib.run import activity_writer as activity_writer_mod, artifact_facts as artifact_facts_mod
from dastlib.store import history_runtime as history_runtime_mod


def git_changes(repo_name, previous_ref, current_ref, paths, *, project_root, repos):
    """Real git change-set between two build commits, scoped to paths: the commit log + changed files."""
    if not (previous_ref and current_ref) or previous_ref == current_ref:
        return {"commits": [], "files": []}
    repo_path = layout_mod.target_repo_dir(project_root, repos, repo_name)
    if not os.path.isdir(os.path.join(repo_path, ".git")):
        return {"commits": [], "files": []}
    path_arguments = (["--"] + paths) if paths else []
    commits = (
        kernel_mod.sh(
            ["git", "-C", repo_path, "log", "--oneline", "--no-merges", f"{previous_ref}..{current_ref}"]
            + path_arguments
        )
        or ""
    ).splitlines()
    files = (
        kernel_mod.sh(
            ["git", "-C", repo_path, "diff", "--name-only", f"{previous_ref}..{current_ref}"] + path_arguments
        )
        or ""
    ).splitlines()
    return {"commits": [line for line in commits if line][:40], "files": [line for line in files if line][:80]}


def all_target_sources(targets_dir, load_spec):
    """{repo: {target_name: [paths]}} from every target.yaml — lets the diff scope git changes per component."""
    sources = {}
    try:
        names = [name for name in os.listdir(targets_dir) if os.path.isdir(os.path.join(targets_dir, name))]
    except Exception:
        return sources
    for name in names:
        try:
            spec = load_spec(name)
        except Exception:
            continue
        for source in spec.sources if spec else []:
            repo, path = source.get("repo"), source.get("path")
            if not repo:  # artifact row: nothing to map to a repository
                continue
            sources.setdefault(repo, {}).setdefault(name, [])
            if path:
                sources[repo][name].append(path)
    return sources


def known_product_families(*, targets_dir, reports_dir, load_spec):
    """Every program a finding report can be filed under, targets first and then the tree's own.

    A target's spec names its product family, so those come first and in the registry's order; a
    directory already in the report tree that no target maps to is appended, because a program whose
    target has been retired still has published reports a reader reaches from the hub.
    """
    families = kernel_mod.dedup_keep_order(
        [
            targets_mod.product_family_for_target(name, load_spec=load_spec, default="")
            for name in targets_mod.list_target_names(targets_dir)
        ]
    )
    extras = [name for name in report_tree.program_names(reports_dir) if name not in families]
    return families + extras


#: What the run report shows of a step's captured response, which is a longer excerpt than a finding
#: report's: this page is where a reader goes to see the command and its output in full.
_ACTIVITY_PREVIEW_BYTES = 6000


def _build_activity_entries(runs_dir, run_id, activity_rows):
    agent_index = agent_attribution_mod.agent_index(runs_dir, run_id)
    agent_labels = agent_attribution_mod.agent_labels(agent_index)

    def agent_label(agent_id):
        return agent_labels.get(agent_id, "") if agent_id else ""

    activities_by_seq = {}
    activities = []
    for seq, timestamp, command, exit_code, output_sha1, output_bytes, evidence_file, failed in activity_rows:
        label, clean_command = describe_step(command or "")
        agent_id = agent_index.seq_agent.get(seq, "")
        activity = report_models_mod.ActivityEntry(
            seq=seq,
            ts=timestamp,
            command=command or "",
            label=label,
            clean=clean_command,
            exit=exit_code,
            failed=bool(failed),
            sha1=output_sha1,
            bytes=output_bytes,
            evidence_file=evidence_file or "",
            response=evidence_mod.cited_response(
                runs_dir, run_id, evidence_file, limit=_ACTIVITY_PREVIEW_BYTES),
            agent=agent_id,
            agent_label=agent_label(agent_id),
        )
        activities_by_seq[str(seq)] = activity
        activities.append(activity)
    return agent_index, agent_label, activities_by_seq, activities


def _verdict_steps(asset, item, check_id, evidence_seqs, agent_index, activities_by_seq):
    """The steps shown against one verdict: its cited seqs, else the ones the audit's own rule resolves.

    The same resolver the audit and the decision trace use, so one `dast report` cannot publish a trace
    citing a probe beside a verdict whose step list renders empty.
    """
    steps = [
        activities_by_seq[str(seq)]
        for seq in cited_evidence_seqs(evidence_seqs)
        if str(seq) in activities_by_seq
    ]
    if steps:
        return steps
    return [
        activities_by_seq[str(seq)]
        for seq in agent_attribution_mod.verdict_evidence_seqs(asset, item, check_id, agent_index)
        if str(seq) in activities_by_seq
    ]


def _build_verdict_entries(
    db_connection,
    run_id,
    meta,
    activities_by_seq,
    agent_index,
    agent_label,
    decision_traces,
    *,
    runs_dir,
    reports_dir,
    load_spec,
    workspace_dir,
):
    verdict_rows = db_connection.execute(
        "SELECT target,item,status,hypothesis,reasoning,evidence_seqs,check_id,verdict_id "
        "FROM check_results WHERE run_id=? "
        f"AND {NOT_DERIVED_VERDICT_SQL}",
        (run_id,),
    ).fetchall()
    verdicts = []
    canonical_verdicts = check_publication.projected_recorded_results(runs_dir, run_id)
    published_findings = finding_sidecar_mod.for_run(reports_dir, run_id)
    status_counts = {}
    # Asked once for the whole run, from the run's own scenario, so a verdict's steps cite the probes the
    # audit credited rather than a second opinion formed here.
    program_name = meta.get("target") or ""
    # One answer for the whole run, so every verdict's report link points at the folder the writer
    # actually stored the finding in — a verdict's own `target` is the asset, never the program.
    product_family = targets_mod.program_for_run(
        run_id,
        load_spec=load_spec,
        runs_dir=runs_dir,
        target_names=(program_name,),
        default="misc",
    )
    assets = agent_attribution_mod.verdict_assets(
        [(row[0], row[6]) for row in verdict_rows],
        target_spec=load_spec(program_name) if program_name else None,
        workspace_dir=workspace_dir,
    )
    for target_name, item, status, hypothesis, reasoning, evidence_seqs, check_id, verdict_id in verdict_rows:
        status_counts[status] = status_counts.get(status, 0) + 1
        steps = _verdict_steps(
            assets.get(((target_name or ""), (check_id or "")), ""),
            item,
            check_id,
            evidence_seqs,
            agent_index,
            activities_by_seq,
        )
        # The recorder, not the prober: `steps` may come from the asset path, whose seqs belong to whoever
        # visited the asset rather than to whoever recorded the verdict.
        verdict_agent = agent_attribution_mod.verdict_recording_agent(item, check_id, agent_index) or (
            steps[0].agent if steps else ""
        )
        reported = None
        if status in (VerdictStatus.VULN, VerdictStatus.INCONCLUSIVE):
            # A finding another verdict's report carries is linked to that report.
            recorded = canonical_verdicts.select(verdict_id=verdict_id) if verdict_id else None
            told_by = next(iter(
                report_lookup_mod.told_by(published_findings, canonical_verdicts, recorded)
                if recorded is not None else ()), None)
            reported = report_lookup_mod.reported_finding(
                published_findings, reports_dir, product_family, run_id,
                told_by.item if told_by is not None else item, told_by.target if told_by is not None else target_name,
                verdict_id=told_by.identity if told_by is not None else verdict_id, results=canonical_verdicts,
            )
        decision = decision_traces.get(verdict_id)
        verdicts.append(
            report_models_mod.VerdictEntry(
                target=target_name,
                item=item,
                verdict_id=verdict_id or "",
                status=status,
                hypothesis=hypothesis or "",
                reasoning=reasoning or "",
                kind=("floor · " + check_id) if (check_id or "") else "beyond-floor",
                steps=steps,
                agent=verdict_agent,
                agent_label=agent_label(verdict_agent),
                report_href=report_lookup_mod.report_href(product_family, reported),
                prod_status=reported.prod_status if reported is not None else "",
                decision=decision,
            )
        )
    return verdicts, status_counts


def _integrity_summary(activities, verdicts):
    sequence_numbers = {int(activity.seq) for activity in activities if str(activity.seq).isdigit()}
    sequence_gaps = [
        n for n in range(1, (max(sequence_numbers) if sequence_numbers else 0) + 1) if n not in sequence_numbers
    ]
    backed_verdicts_ok = all(
        verdict.steps for verdict in verdicts if verdict.status in VERDICT_STATUSES
    )
    no_unverified = all(verdict.status != "UNVERIFIED" for verdict in verdicts)
    return report_models_mod.IntegritySummary(
        pass_value=(not sequence_gaps and backed_verdicts_ok and no_unverified),
        log_entries=len(activities),
        seq_gaps=len(sequence_gaps),
    )


def _previous_same_target_run(db_connection, run_id, target_name, *, runs_dir):
    ordered_run_ids = history_runtime_mod.ordered_runs(db_connection)
    previous_run_id = None
    if run_id in ordered_run_ids and ordered_run_ids.index(run_id) > 0:
        earlier = artifact_facts_mod.assessments(runs_dir, ordered_run_ids[: ordered_run_ids.index(run_id)])
        for candidate_run_id in reversed(earlier):
            if not target_name or (run_folder.meta(runs_dir, candidate_run_id).get("target") or "") == target_name:
                previous_run_id = candidate_run_id
                break
    return previous_run_id


def _source_head_deltas(target_name, current_snapshot, previous_snapshot, *, targets_dir, load_spec):
    current_source_heads = current_snapshot.get("baseline", {}).get("source_heads") or {}
    previous_source_heads = previous_snapshot.get("baseline", {}).get("source_heads") or {}
    target_sources = all_target_sources(targets_dir, load_spec)
    target_repos = {repo for repo, target_map in target_sources.items() if target_name and target_name in target_map}
    scoped_repos = sorted(
        ((set(current_source_heads) | set(previous_source_heads)) & target_repos)
        if target_repos
        else (set(current_source_heads) | set(previous_source_heads))
    )
    deltas = []
    for repo in scoped_repos:
        deltas.append(
            report_models_mod.SourceHeadDelta(
                repo=repo,
                prev=str(previous_source_heads.get(repo, ""))[:12],
                cur=str(current_source_heads.get(repo, ""))[:12],
                changed=(current_source_heads.get(repo) != previous_source_heads.get(repo)),
            )
        )
    return deltas, current_source_heads, previous_source_heads, target_sources


def _append_endpoint_drift_notes(
    change_summary, meta, previous_run_id, current_snapshot, previous_snapshot, *, runs_dir
):
    current_endpoints = run_folder.snapshot_endpoints(current_snapshot)
    previous_endpoints = run_folder.snapshot_endpoints(previous_snapshot)
    same_stand = (meta.get("stand") or "") == (run_folder.meta(runs_dir, previous_run_id).get("stand") or "")
    if not same_stand:
        change_summary.notes.append(
            f"Baseline {previous_run_id} ran on a different stand "
            f"({run_folder.meta(runs_dir, previous_run_id).get('stand') or '?'}) than this run "
            f"({meta.get('stand') or '?'}); endpoint and security-header drift aren't "
            "comparable across stands, so only source was diffed."
        )
    elif current_endpoints and previous_endpoints:
        change_summary.endpoints_added = sorted(current_endpoints - previous_endpoints)[:50]
        change_summary.endpoints_removed = sorted(previous_endpoints - current_endpoints)[:50]
    elif current_endpoints and not previous_endpoints:
        change_summary.notes.append(
            f"First endpoint inventory captured this run ({len(current_endpoints)} endpoints) "
            "— no prior inventory to diff against; future runs will show endpoint drift."
        )
    elif previous_endpoints and not current_endpoints:
        change_summary.notes.append(
            f"Endpoints were not captured in this run's snapshot (the prior run had "
            f"{len(previous_endpoints)}); endpoint drift not computed this run."
        )
    return same_stand, current_endpoints, previous_endpoints


def _append_mitigation_drift(change_summary, current_snapshot, previous_snapshot):
    current_headers = current_snapshot.get("headers", {})
    previous_headers = previous_snapshot.get("headers", {})
    for host in sorted(set(current_headers) | set(previous_headers)):
        current_host_headers = current_headers.get(host, {})
        previous_host_headers = previous_headers.get(host, {})
        for header_name in sorted(set(current_host_headers) | set(previous_host_headers)):
            if current_host_headers.get(header_name) != previous_host_headers.get(header_name):
                change_summary.mitigations.append(
                    f"{host} · {header_name}: "
                    f"'{str(previous_host_headers.get(header_name, '—'))[:40]}' → "
                    f"'{str(current_host_headers.get(header_name, '—'))[:40]}'"
                )


def _append_git_change_details(
    change_summary, current_source_heads, previous_source_heads, target_sources, *, project_root, repos
):
    for source_head in change_summary.source_heads:
        if not source_head.changed:
            continue
        repo_name = source_head.repo
        previous_ref = previous_source_heads.get(repo_name)
        current_ref = current_source_heads.get(repo_name)
        target_map = target_sources.get(repo_name, {})
        all_target_paths = sorted({path for target_paths in target_map.values() for path in target_paths})
        repo_changes = git_changes(
            repo_name, previous_ref, current_ref, all_target_paths, project_root=project_root, repos=repos
        )
        affected_targets = []
        for target, scoped_paths in target_map.items():
            scoped_changes = git_changes(
                repo_name,
                previous_ref,
                current_ref,
                scoped_paths,
                project_root=project_root,
                repos=repos,
            )
            if scoped_changes["commits"] or scoped_changes["files"]:
                affected_targets.append(target)
        change_summary.git_changes.append(
            report_models_mod.GitChange(
                repo=repo_name,
                prev=(previous_ref or "")[:10],
                cur=(current_ref or "")[:10],
                commits=repo_changes["commits"],
                files=repo_changes["files"],
                affected_targets=sorted(affected_targets),
            )
        )


def _archive_sources(runs_dir, run_id):
    context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    return {source.artifact: source.archive.sha256 for source in context.sources if source.archive is not None}


def _build_change_summary(run_id, meta, target_name, previous_run_id, *, settings, load_spec):
    layout = settings.layout
    change_summary = report_models_mod.ChangeSummary(
        has_prev=bool(previous_run_id),
        prev_run=previous_run_id or "",
    )
    current_snapshot = run_folder.snapshot(layout.runs_dir, run_id)
    current_endpoints_for_target = run_folder.snapshot_endpoints(current_snapshot)
    change_summary.endpoints_captured = bool(current_endpoints_for_target)
    archives = _archive_sources(layout.runs_dir, run_id)
    if archives:
        change_summary.notes.append(
            "Source archives (SHA-256): " + ", ".join(f"{name} {digest}" for name, digest in archives.items())
            + ". These snapshots have no Git history; deployed-build correspondence requires separate evidence."
        )
    if not previous_run_id:
        return change_summary

    previous_snapshot = run_folder.snapshot(layout.runs_dir, previous_run_id)
    (
        change_summary.source_heads,
        current_source_heads,
        previous_source_heads,
        target_sources,
    ) = _source_head_deltas(
        target_name,
        current_snapshot,
        previous_snapshot,
        targets_dir=layout.target_specs_dir,
        load_spec=load_spec,
    )
    same_stand, _current_endpoints, previous_endpoints = _append_endpoint_drift_notes(
        change_summary,
        meta,
        previous_run_id,
        current_snapshot,
        previous_snapshot,
        runs_dir=layout.runs_dir,
    )
    if same_stand:
        _append_mitigation_drift(change_summary, current_snapshot, previous_snapshot)
    change_summary.sources_changed = any(delta.changed for delta in change_summary.source_heads)
    previous_archives = _archive_sources(layout.runs_dir, previous_run_id)
    if archives or previous_archives:
        archives_changed = archives != previous_archives
        change_summary.sources_changed |= archives_changed
        change_summary.notes.append(
            "Archive source identities " + ("changed." if archives_changed else "are unchanged.")
        )
    _append_git_change_details(
        change_summary,
        current_source_heads,
        previous_source_heads,
        target_sources,
        project_root=layout.instance_root,
        repos=settings.repos,
    )
    if not (current_endpoints_for_target or previous_endpoints):
        change_summary.notes.append(
            "Endpoint inventory was not captured for either run (no API schema reachable for "
            "this target), so endpoint-level drift can't be computed — only source HEADs and "
            "live security headers were diffed."
        )
    if not change_summary.sources_changed and change_summary.source_heads:
        source_heads_summary = ", ".join(f"{delta.repo} {delta.cur}" for delta in change_summary.source_heads)
        change_summary.notes.append(
            f"Source code is unchanged since {previous_run_id}: {source_heads_summary}. "
            "(No new commits — a git pull would not change this.)"
        )
    if same_stand and not change_summary.mitigations:
        change_summary.notes.append("No security-header / mitigation changes on the snapshotted hosts.")
    return change_summary


def _regression_entries(db_connection, run_id):
    return [
        report_models_mod.RegressionEntry(finding=row[0], status=row[1])
        for row in db_connection.execute(
            "SELECT finding_id,status FROM finding_status WHERE run_id=?", (run_id,)
        ).fetchall()
    ]


def _finding_report_links(run_id, *, targets_dir, reports_dir, load_spec):
    finding_links = []
    for product_family in known_product_families(targets_dir=targets_dir, reports_dir=reports_dir, load_spec=load_spec):
        for filename in report_tree.program_report_names(reports_dir, product_family):
            if run_id in filename:
                finding_links.append(
                    report_models_mod.NamedHref(
                        label=filename[:-5],
                        href=f"../../{product_family}/{filename}",
                    )
                )
    return finding_links


def _separately_reported(verdicts, results, stored_findings):
    """The page's verdicts less those whose finding only another verdict's report tells."""
    elsewhere = {
        row.identity for row in results.rows
        if row.states_a_finding and row not in report_lookup_mod.told_by(stored_findings, results, row)
    }
    return [verdict for verdict in verdicts if verdict.verdict_id not in elsewhere]


def _finding_status_links(verdicts):
    return [
        report_models_mod.FindingLink(
            title=verdict.item, severity="", status=report_models_mod.FindingDisplayStatus.OPEN,
            href=verdict.report_href,
        )
        for verdict in verdicts
        if verdict.status == VerdictStatus.VULN
    ]


def executed_activity_rows(db_connection, run_id):
    """The run's command log as the report shows it: every call that ran, in sequence — a call the pre-tool
    guard refused ran nothing and has no place in it."""
    return db_connection.execute(
        "SELECT seq,ts,command,exit_code,out_sha1,out_bytes,evidence_file,failed FROM activity "
        f"WHERE run_id=? AND {activity_writer_mod.EXECUTED_SQL} ORDER BY CAST(seq AS INTEGER)",
        (run_id,),
    ).fetchall()


def build_run_data(db_connection, run_id, *, settings, load_spec):
    """Everything one run's report shows, as a payload the run template renders."""
    layout = settings.layout
    runs_dir = layout.runs_dir
    reports_dir = layout.reports_dir
    meta = run_folder.meta(runs_dir, run_id)
    activity_rows = executed_activity_rows(db_connection, run_id)
    agent_index, agent_label, activities_by_seq, activities = _build_activity_entries(runs_dir, run_id, activity_rows)
    decisions = analysis_models_mod.DecisionTraceSet.from_dict(
        check_publication.load_decisions(runs_dir, run_id)
    )
    verdicts, counts = _build_verdict_entries(
        db_connection,
        run_id,
        meta,
        activities_by_seq,
        agent_index,
        agent_label,
        decisions,
        runs_dir=runs_dir,
        reports_dir=reports_dir,
        load_spec=load_spec,
        workspace_dir=layout.operator_workspace_dir,
    )
    total = len(verdicts)
    not_tested_count = counts.get("not-tested", 0)
    integrity = _integrity_summary(activities, verdicts)
    target_name = meta.get("target") or ""
    previous_run_id = _previous_same_target_run(db_connection, run_id, target_name, runs_dir=runs_dir)
    changed = _build_change_summary(run_id, meta, target_name, previous_run_id, settings=settings, load_spec=load_spec)
    changed.analysis = analysis_models_mod.ChangeAnalysis.model_validate(
        kernel_mod.jload(run_folder.change_analysis_file(runs_dir, run_id), {})
    )
    regression = _regression_entries(db_connection, run_id)
    finding_links = _finding_report_links(
        run_id, targets_dir=layout.target_specs_dir, reports_dir=reports_dir, load_spec=load_spec
    )
    separate = _separately_reported(
        verdicts, check_publication.projected_recorded_results(runs_dir, run_id),
        finding_sidecar_mod.for_run(reports_dir, run_id),
    )
    findings = _finding_status_links(separate)
    distinct_findings = run_insights_mod.distinct_vulnerability_count(separate)
    target_context = target_context_models_mod.TargetRuntimeContext.model_validate(
        kernel_mod.jload(run_folder.target_context_file(runs_dir, run_id), {})
    )
    run_status = report_models_mod.RunStatusSummary(
        counts=counts,
        findings=findings,
        distinct_findings=distinct_findings,
        coverage=report_models_mod.CoverageSummary(
            done=total - not_tested_count, total=total, not_tested=not_tested_count
        ),
        integrity=integrity,
    )
    return report_models_mod.RunReportData(
        run_id=run_id,
        type=meta.get("run_type", ""),
        stand=meta.get("stand", ""),
        target_ctx=target_context.model_dump(by_alias=True, exclude_unset=True),
        connection=meta.get("connection", ""),
        date=meta.get("run_date", ""),
        source_heads=meta.get("source_heads", {}),
        status=run_status,
        exploration=run_insights_mod.exploration_metrics(db_connection, run_id, runs_dir=runs_dir),
        # Dumped here and only here: the page's payload is JSON, and the panel is a declared model
        # everywhere above it.
        prod_validation=production_gate_mod.prod_validation(
            check_publication.projected_recorded_results(runs_dir, run_id),
            production=targets_mod.production_surface_for_run(runs_dir, run_id),
        ).model_dump(mode="json"),
        agents=agent_attribution_mod.agent_summary([activity.model_dump(mode="json") for activity in activities]),
        changed=changed,
        regression=regression,
        verdicts=verdicts,
        activities=activities,
        findings_links=finding_links,
        hub_href="../../index.html",
    ).model_dump(mode="json", by_alias=True)


def build_hub_data(db_connection, *, layout, load_spec, engagement=""):
    """Every run and published report in the stable hub payload."""
    return hub_projection_mod.build_hub_data(
        db_connection,
        layout=layout,
        load_spec=load_spec,
        engagement=engagement,
        product_families=known_product_families,
    )


def clear_finding_drafts(reports_dir):
    """Remove obsolete ``_auto_`` drafts before the board rescans finding reports."""
    for program in report_tree.directory_names(reports_dir):
        directory = report_tree.program_dir(reports_dir, program)
        for filename in os.listdir(directory):
            if filename.startswith("_auto_"):
                try:
                    os.remove(os.path.join(directory, filename))
                except Exception:
                    pass
    return []
