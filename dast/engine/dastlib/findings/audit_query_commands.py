"""Bounded query commands over one run's recorded decisions and verdicts.

Verdicts are read from the run folder through `check_publication`, not from the `check_results` table:
nothing indexes into that table during a run — the first `reindex` is Phase 8 — so a mid-run read of it
answers "nothing recorded" for a run that has recorded plenty, and a resume built on that relaunches every
check.
"""

from __future__ import annotations

import json
import os
import sys

from dastlib import run_folder
from dastlib.domain import (
    analysis_models as analysis_models_mod,
    check_result_models as check_result_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.findings import check_publication
from dastlib.registry import targets as targets_mod
from dastlib.run import lifecycle as lifecycle_mod
from dastlib.workflow import result_identity as result_identity_mod


def cmd_verdict(args, *, runs_dir):
    """One recorded verdict in full, with the prod cross-validation row that belongs to it.

    A report is written from one finding's `hypothesis`, `reasoning` and `evidence_seqs`, and reading the
    whole artifact to reach them carries every other verdict's prose. `--target` narrows an `--item` that two
    assets recorded, which the recorder deliberately keeps as separate rows.
    """
    rows = check_publication.projected_recorded_results(runs_dir, args.run_id).rows
    identity = getattr(args, "verdict_id", "")
    matched = [row for row in rows if (row.identity == identity if identity else row.item == args.item)]
    wanted = [row for row in matched if not args.target or row.target == args.target]
    if not wanted:
        print(f"verdict: no row in {args.run_id} for item {args.item!r}", file=sys.stderr)
        return 3
    if len(wanted) > 1:
        print(
            f"verdict: {len(wanted)} rows match — select --verdict-id from recorded: "
            + ", ".join(row.target or "-" for row in wanted),
            file=sys.stderr,
        )
        return 3
    record = wanted[0].verdict().model_dump(by_alias=True, exclude_unset=True)
    record.update(verdict_id=wanted[0].identity, result_revision=wanted[0].revision)
    try:
        production = targets_mod.production_surface_for_run(runs_dir, args.run_id)
    except targets_mod.ArmedSpecUnreadable as error:
        # A query answers with what it has. The reader was sent here by its contract to read a cited
        # result before reusing it; withholding the record, its evidence and its trace over one DERIVED
        # field sends it to investigate a settled question. The field is omitted and the reason named,
        # so "this run states no production verdict" stays distinguishable from "none was derived".
        print(f"verdict: {error}; no production verdict is derived for this record", file=sys.stderr)
        ambiguous = False
    else:
        ambiguous = _add_production_answer(record, rows, wanted[0], production)
    print(json.dumps(record, indent=2, ensure_ascii=False))
    # The record is printed either way; the code still says the run states no production answer for it.
    return 3 if ambiguous else None


def _add_production_answer(record, rows, source, production):
    """Put this run's production answer for `source` on the record; True when its rows contradict.

    Several rows at one address answer nothing, and that is a fact about the run rather than about this
    query, so it leaves by the code the command refuses by while the record still reaches its reader.
    """
    speaking = check_result_models_mod.production_status_rows(rows, source, production)
    # The cross-validations among them. `production_status_rows` answers either those or the source row
    # as a fallback, and the two mean different things on the record: only a cross-validation is a
    # `prod_validation` entry.
    prod = [row for row in speaking if row is not source]
    if check_result_models_mod.production_rows_contradict(speaking):
        print(
            f"verdict: {len(prod)} prod cross-validation rows name this finding — "
            + ", ".join(f"{row.target or '-'}/{row.status}" for row in prod),
            file=sys.stderr,
        )
        return True
    # One mechanical business answer, from the rule the store publishes by: a cross-validation row when
    # the run recorded one, the source verdict when its own asset is production, prod-not-validated when
    # production does not carry its component.
    prod_status = check_result_models_mod.measured_prod_status(speaking, source, production)
    if prod_status:
        record["prod_status"] = prod_status
    if not prod and production and (reason := production.unvalidated_reason(source.target)):
        record["prod_status_reason"] = reason
    if prod:
        record["prod_validation"] = {
            "status": prod[0].status,
            "evidence_seqs": prod[0].evidence_seqs,
        }
    return False


def cmd_decision(args, *, runs_dir):
    """One verdict's decision trace, addressed the way it was recorded.

    A report writer needs this row's `flow` and `conclusion`, and `decisions.json` holds every trace the run
    produced — a deep run records hundreds. Reading the artifact for one trace carries all the others into
    the writer's context, where every later call of that writer re-reads them. `set-decision` keys a trace
    `<target>|<item>`, or `<item>` when it named no target, so this reads back by the same two fields the
    recorder was given.

    Exit 3 answers "this run recorded no such trace", and the contracts tell a writer that is an ordinary
    answer to carry on from — a run that confirmed no `vuln` records no trace at all and still owes its
    inconclusive reports, so "the artifact is missing" is one of the ordinary shapes of that answer, not a
    failure. What IS a failure is a run id naming no run: a writer spawned with the wrong one would
    otherwise read "carry on" and ship a report with an empty evidence trail. That gets exit 4, and it is
    the ONLY thing that does.
    """
    if not os.path.isdir(run_folder.run_dir(runs_dir, args.run_id)):
        print(f"decision: no run {args.run_id!r}", file=sys.stderr)
        return 4
    traces = analysis_models_mod.DecisionTraceSet.from_dict(check_publication.load_decisions(runs_dir, args.run_id))
    try:
        result = check_publication.projected_recorded_results(runs_dir, args.run_id).select(
            verdict_id=getattr(args, "verdict_id", ""), target=args.target, item=args.item,
        )
    except ValueError as error:
        print(f"decision: {error}; select --verdict-id from recorded", file=sys.stderr)
        return 3
    keys = [result.identity if result else (
        getattr(args, "verdict_id", "") or check_publication.decision_trace_key(args.target, args.item)
    )]
    if args.target and result is None and not getattr(args, "verdict_id", ""):
        # A trace recorded before its asset was known carries the bare item as its key, so the narrower
        # address is tried first and the broader one answers for a row the recorder could not place.
        keys.append(check_publication.decision_trace_key("", args.item))
    for key in keys:
        trace = traces.get(key)
        if trace is not None:
            print(
                json.dumps(
                    {"key": key, **trace.model_dump(by_alias=True, exclude_unset=True)}, indent=2, ensure_ascii=False
                )
            )
            return None
    # Named rather than counted: a writer that asked with the wrong spelling needs to see which spellings
    # exist for its asset, and the alternative — printing the whole set — is the cost this command removes.
    near = sorted(key for key, _trace in traces.items() if args.target and key.startswith(f"{args.target}|"))
    print(f"decision: no trace in {args.run_id} for {keys[0]!r}", file=sys.stderr)
    if near:
        print("decision: traces recorded on that asset: " + "; ".join(near[:10]), file=sys.stderr)
    return 3


def cmd_recorded(args, *, runs_dir):
    """What this run has recorded, one JSON object per verdict.

    The answer a resuming orchestrator needs — which checks already have a verdict, so it relaunches only the
    missing ones — without each verdict's hypothesis and reasoning, which are the artifact's bulk.

    Every row includes the exact item needed by `dast verdict`. `ref` describes the existing registered
    plan row or workflow job that authored the check; it is provenance, never a lookup selector.
    """
    artifact = run_folder.check_results_file(runs_dir, args.run_id)
    if not os.path.exists(artifact):
        # Distinguished from "this run has recorded nothing yet": the resume this answers relaunches
        # whatever is missing, so "could not read" answered as "none" relaunches a whole run.
        print(f"recorded: no verdicts artifact at {artifact}", file=sys.stderr)
        return 3
    with lifecycle_mod.transaction(runs_dir, args.run_id):
        rows = check_publication.recorded_results(runs_dir, args.run_id).rows
        sources = [
            result_identity_mod.registered_check_source(
                runs_dir, args.run_id, row.check_id, load_json=lifecycle_mod.load_json
            )
            for row in rows
        ]
    invalid = [row.check_id for row, source in zip(rows, sources, strict=True) if source is None]
    if invalid:
        print(
            "recorded: verdicts carry unregistered or blank check_id values: "
            + ", ".join(repr(value) for value in invalid),
            file=sys.stderr,
        )
        return 3
    wanted = (getattr(args, "status", "") or "").strip().lower()
    counts = {}
    for row, source in zip(rows, sources, strict=True):
        status = (row.status or "").strip().lower()
        counts[status or "(none)"] = counts.get(status or "(none)", 0) + 1
        if wanted and status != wanted:
            continue
        # Keys whose value is the default are omitted rather than printed empty: this answer is read once
        # per wave by a resume, and a key name repeated on every row costs more than the values do.
        answer = {
            "verdict_id": row.identity,
            "revision": row.revision,
            "status": status,
            "target": row.target,
            "item": row.item,
            "check_id": row.check_id,
            # ``source`` also carries internal ownership constraints used by check mutation/completion.
            # Public ref is only the provenance view of check_id and is never another lookup identity.
            "ref": {"kind": source.kind.value, "origin": source.origin, "id": source.id},
        }
        if source.origin == workflow_models_mod.JobOrigin.AGENT:
            answer["beyond_floor"] = True
        print(json.dumps(answer, ensure_ascii=False))
    print(f"— {len(rows)} recorded: " + ", ".join(f"{name} {count}" for name, count in sorted(counts.items())))
