"""CLI adapters for audit, activity, canary, and token observability."""

from __future__ import annotations

import json
from enum import StrEnum

from dastlib.findings import (
    audit_operational_commands as audit_operational_mod,
    audit_runtime as audit_runtime_mod,
)
from dastlib.run import activity as activity_mod


def configure_audit(parser):
    parser.add_argument("run_id")
    parser.add_argument("--target", default="")


class TokenFormat(StrEnum):
    """How `dast tokens` prints a run's spend."""

    TABLE = "table"
    JSON = "json"


def configure_tokens(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--format",
        choices=[value.value for value in TokenFormat],
        default=TokenFormat.TABLE.value,
        help="table for a person reading a finished run, json for whatever consumes the artifact",
    )


def store_token_usage(runtime, run_id):
    """Store the run's spend; report an unreadable transcript without failing audit."""
    from dastlib.observability import token_usage as token_usage_mod

    try:
        payload = token_usage_mod.write(runtime.layout.runs_dir, run_id)
    except Exception as exc:
        print(f"token usage not recorded: {type(exc).__name__}: {exc}")
        return
    total = token_usage_mod.TokenUsageReport.of(payload).total
    print(
        f"model spend: {total.calls} calls, output {total.output:,}, "
        f"cache-write {total.cache_creation:,}, cache-read {total.cache_read:,}"
        + (f" ({payload['stored']})" if payload.get("stored") else "")
    )


def run_tokens(args, runtime):
    from dastlib.observability import token_usage as token_usage_mod

    report = token_usage_mod.collect(runtime.layout.runs_dir, args.run_id).by_shown_phase()
    if args.format == TokenFormat.JSON:
        print(json.dumps(report.to_payload(), indent=1, sort_keys=True))
        return 0
    total = report.total
    if not total.calls:
        print(f"{args.run_id}: no model calls attributed — transcript missing or unreadable")
        return 0
    print(f"run {args.run_id}  ({total.calls} model calls)")
    print(
        f"  input {total.input:,}   output {total.output:,} "
        f"(thinking {total.thinking:,})   cache-write {total.cache_creation:,}   "
        f"cache-read {total.cache_read:,}"
    )
    by_phase = {report.phase_label(phase): usage for phase, usage in report.by_phase.items()}
    for title, buckets in (("by phase", by_phase), ("by agent type", report.by_agent_type)):
        rows = sorted(buckets.items(), key=lambda row: -row[1].cache_read)
        if not rows:
            continue
        print(f"  {title}:")
        for name, usage in rows:
            print(
                f"    {name:24} calls {usage.calls:5}  out {usage.output:9,}  "
                f"cache-write {usage.cache_creation:10,}  "
                f"cache-read {usage.cache_read:12,}"
            )
    return 0


def _known_families(runtime):
    from dastlib.reporting import run_data as run_data_mod

    layout = runtime.layout
    return lambda: run_data_mod.known_product_families(
        targets_dir=layout.target_specs_dir,
        reports_dir=layout.reports_dir,
        load_spec=runtime.load_spec,
    )


def run_audit(args, runtime):
    """Reconcile transcripts, persist observability, and run the findings audit."""
    from dastlib.findings import agent_ingest as agent_ingest_mod

    try:
        agent_ingest_mod.ingest_run_transcripts(runtime.layout, args.run_id)
    except Exception as exc:
        print(
            f"subagent ingest skipped: {type(exc).__name__}: {exc} — "
            "verdicts recorded by a subagent may downgrade to UNVERIFIED."
        )
    store_token_usage(runtime, args.run_id)
    return audit_runtime_mod.cmd_audit(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        known_families=_known_families(runtime),
    )


def configure_activity(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--seq",
        default="",
        help="only these activity sequence numbers, comma- or space-separated (e.g. the `evidence_seqs` "
        "of a verdict)",
    )
    parser.add_argument("--tool", default="", help="only rows this tool produced")
    parser.add_argument(
        "--failed",
        action="store_true",
        help="only rows whose command failed or whose output carries a tool-failure signature — the "
        "second finds a tool that never ran behind a pipeline or a later command that succeeded",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="the stored row whole, including the untruncated command (bulky: a command is routinely a "
        "multi-kilobyte heredoc)",
    )


def run_activity(args, runtime):
    return activity_mod.cmd_activity(args, runs_dir=runtime.layout.runs_dir)


def configure_list_inconclusive_candidates(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--all", action="store_true", help="list every qualifying item, not just ones missing a report"
    )


def run_list_inconclusive_candidates(args, runtime):
    return audit_runtime_mod.cmd_list_inconclusive_candidates(
        args,
        layout=runtime.layout,
        history_db=runtime.history_db(),
        load_spec=runtime.load_spec,
        known_families=_known_families(runtime),
    )


def run_reconcile(args, runtime):
    return audit_runtime_mod.cmd_reconcile(
        args, runs_dir=runtime.layout.runs_dir, history_db=runtime.history_db()
    )


def configure_canary(parser):
    parser.add_argument("run_id")
    parser.add_argument("--token", required=True)


def run_canary(args, runtime):
    return audit_runtime_mod.cmd_canary(args, runs_dir=runtime.layout.runs_dir)


def configure_canary_selfcheck(parser):
    parser.add_argument("run_id")
    parser.add_argument(
        "--half",
        choices=[half.value for half in audit_operational_mod.CanaryHalf],
        default="",
        help="which half this call is, instead of inferring it from the marker (a driven run needs this: "
        "a failed verify leaves nothing armed, and its retry would otherwise arm again)",
    )
    parser.add_argument(
        "--expect",
        default="",
        help="the command text the verifying call looks for in activity.jsonl (default: this command's "
        "own name; a dispatcher-driven run performs both halves, so what was logged is `workflow-next`)",
    )


def run_canary_selfcheck(args, runtime):
    return audit_runtime_mod.cmd_canary_selfcheck(args, runs_dir=runtime.layout.runs_dir)


def run_selftest(args, runtime):
    layout = runtime.layout
    return audit_runtime_mod.cmd_selftest(
        args,
        runs_dir=layout.runs_dir,
        history_dir=layout.history_dir,
        engine_dir=runtime.engine_dir,
        settings=runtime.settings,
    )
