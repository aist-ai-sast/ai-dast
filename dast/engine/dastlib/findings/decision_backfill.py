"""Backfill the decision traces of verdicts that carry none."""

from __future__ import annotations

import os

from dastlib import kernel as kernel_mod, run_folder
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.findings import agent_attribution as agent_attribution_mod, check_publication
from dastlib.run import lifecycle as lifecycle_mod


def _activity_seq_meta(runs_dir, run_id):
    """seq(str) -> (label, observed) from activity.jsonl. label = the command's intent;
    observed = a short excerpt of what the response showed (the decisive evidence)."""
    seq_meta = {}
    activity_path = run_folder.activity_log_file(runs_dir, run_id)
    if not os.path.exists(activity_path):
        return seq_meta
    for row, _line in kernel_mod.jsonl_rows(activity_path):
        if row is None:
            continue
        label = (row.get("description") or "").strip()
        if not label:
            command_text = (row.get("command") or "").strip()
            label = command_text.splitlines()[0] if command_text else "probe"
        tail = (row.get("out_tail") or "").strip()
        observed = tail.splitlines()[0].strip()[:100] if tail else ""
        exit_code = row.get("exit_code")
        if not observed and exit_code is not None:
            observed = f"exit {exit_code}"
        seq_meta[str(row.get("seq"))] = (label.replace("|", " ")[:70], observed.replace("|", " "))
    return seq_meta


def _backfill_seqs_for_verdict(evidence_seqs, asset, item, check_id, agent_index):
    """Prefer the seqs the agent explicitly flagged as evidence; fall back to its decisive probes.
    (evidence_seqs point at the confirming commands — not just the first-5-chronological.)

    The fallback resolves through the audit's own rule, so a trace and the audit agree about which probes
    back a verdict rather than each deciding for itself.
    """
    flagged = [str(seq) for seq in check_result_models.cited_evidence_seqs(evidence_seqs)]
    if flagged:
        return flagged[:6]
    probes = agent_attribution_mod.verdict_evidence_seqs(asset, item, check_id or None, agent_index)
    return [str(seq) for seq in probes][:5]


def _first_sentence(text, limit=280):
    text = (text or "").strip()
    for terminator in (". ", ".\n"):
        head = text.split(terminator, 1)[0]
        if 20 <= len(head) <= limit:
            return head + "."
    return text[:limit]


def _authored_traces_from_reasoning(runs_dir, history_db, run_id, traces, assets):
    """Opt-in past-run cleanup: upgrade a confirmed-vuln STUB to an authored trace using the
    check agent's OWN recorded reasoning (real analysis, not a command label) as the conclusion.
    Deliberately NOT part of the automatic report path — otherwise every vuln's reasoning would
    auto-satisfy the gate and the mandatory-authored-trace enforcement would be toothless."""
    seq_meta = _activity_seq_meta(runs_dir, run_id)
    agent_index = agent_attribution_mod.agent_index(runs_dir, run_id)
    connection = history_db.connect()
    upgraded = 0
    for target, item, check_id, reasoning, evidence_seqs, key in connection.execute(
        "SELECT target,item,check_id,reasoning,evidence_seqs,verdict_id FROM check_results "
        "WHERE run_id=? AND status=? "
        f"AND {check_result_models.NOT_DERIVED_VERDICT_SQL}",
        (run_id, check_result_models.VerdictStatus.VULN),
    ).fetchall():
        existing = traces.get(key)
        if existing and existing.is_adequate_for_finding():
            continue
        if not (reasoning or "").strip():
            continue
        flow = []
        for seq in _backfill_seqs_for_verdict(
            evidence_seqs, assets.get(((target or ""), (check_id or "")), ""), item, check_id, agent_index
        ):
            label, observed = seq_meta.get(str(seq), ("probe", ""))
            flow.append(
                analysis_models_mod.DecisionFlowStep(
                    seq=int(seq) if str(seq).isdigit() else seq, why=label, observed=observed
                )
            )
        if not flow:
            # source-review / white-box finding with no activity seq: the reasoning IS the step.
            flow = [analysis_models_mod.DecisionFlowStep(seq="—", why=_first_sentence(reasoning, 200))]
        traces.set(
            key,
            analysis_models_mod.DecisionTrace(
                verdict=VerdictStatus.VULN,
                summary=reasoning.strip()[:220],
                flow=flow,
                conclusion=_first_sentence(reasoning),
                origin=analysis_models_mod.ORIGIN_AUTHORED,
            ),
        )
        upgraded += 1
    connection.close()
    return upgraded


def backfill_decisions(
    run_id,
    *,
    runs_dir,
    history_db,
    from_reasoning=False,
    target_spec=None,
    workspace_dir="",
):
    """Derive a seq-linked white-box trace for every verdict that has none, and derive anew each derived one.

    Returns (authored, synthesized) — how many traces each half of the pass produced. An authored trace is kept.

    `target_spec` and `workspace_dir` are what the run's scenario needs to say which asset each verdict is on,
    so a trace cites the probes the audit credited. Without them every row falls to agent attribution, which
    is a trace with fewer steps rather than a trace citing the wrong ones.
    """
    traces = analysis_models_mod.DecisionTraceSet.from_dict(check_publication.load_decisions(runs_dir, run_id))
    authored = 0
    seq_meta = _activity_seq_meta(runs_dir, run_id)
    agent_index = agent_attribution_mod.agent_index(runs_dir, run_id)
    connection = history_db.connect()
    verdict_rows = connection.execute(
        "SELECT target,item,status,check_id,reasoning,evidence_seqs,verdict_id FROM check_results WHERE run_id=?",
        (run_id,),
    ).fetchall()
    assets = agent_attribution_mod.verdict_assets(
        [(row[0], row[3]) for row in verdict_rows], target_spec=target_spec, workspace_dir=workspace_dir
    )
    if from_reasoning:
        authored = _authored_traces_from_reasoning(runs_dir, history_db, run_id, traces, assets)
    synthesized = 0
    for target, item, status, check_id, reasoning, evidence_seqs, key in verdict_rows:
        if status not in (VerdictStatus.VULN, VerdictStatus.SAFE, VerdictStatus.INCONCLUSIVE):
            continue
        existing = traces.get(key)
        if existing and existing.origin != analysis_models_mod.ORIGIN_SYNTHESIZED:
            continue
        flow = []
        for seq in _backfill_seqs_for_verdict(
            evidence_seqs, assets.get(((target or ""), (check_id or "")), ""), item, check_id, agent_index
        ):
            label, observed = seq_meta.get(str(seq), ("probe", ""))
            flow.append(
                analysis_models_mod.DecisionFlowStep(
                    seq=int(seq) if str(seq).isdigit() else seq, why=label, observed=observed
                )
            )
        if not flow:
            flow = [analysis_models_mod.DecisionFlowStep(seq="—", why=(reasoning or item)[:80])]
        traces.set(
            key,
            analysis_models_mod.DecisionTrace(
                verdict=status,
                summary=(reasoning or "")[:160],
                flow=flow,
                conclusion="",  # synthesized: no author's conclusion sentence (never the bare status word)
                origin=analysis_models_mod.ORIGIN_SYNTHESIZED,
            ),
        )
        synthesized += 1
    connection.close()
    # The expensive report/database/activity work stays outside the lifecycle lock. Re-load before the
    # apply so a decision authored while this pass computed is never overwritten by a synthesized trace.
    with lifecycle_mod.transaction(runs_dir, run_id):
        latest = analysis_models_mod.DecisionTraceSet.from_dict(check_publication.load_decisions(runs_dir, run_id))
        for key, candidate in traces.items():
            current = latest.get(key)
            if not current or current.origin == analysis_models_mod.ORIGIN_SYNTHESIZED:
                latest.set(key, candidate)
        check_publication.store_decision_view(runs_dir, run_id, latest.to_dict())
    return authored, synthesized


def cmd_backfill_decisions(args, *, runs_dir, history_db, load_spec=None, workspace_dir=""):
    target_name = run_folder.meta(runs_dir, args.run_id).get("target") or ""
    authored, synthesized = backfill_decisions(
        args.run_id,
        runs_dir=runs_dir,
        history_db=history_db,
        from_reasoning=getattr(args, "from_reasoning", False),
        target_spec=load_spec(target_name) if (load_spec and target_name) else None,
        workspace_dir=workspace_dir,
    )
    print(
        f"backfill-decisions {args.run_id}: {authored} authored (reasoning) + {synthesized} synthesized "
        f"trace(s) (already-adequate authored traces preserved)"
    )
