"""Canonical paths for artifacts inside a run folder, and for the platform transcripts a run is
answerable for.

The second vocabulary addresses files under the harness's own tree rather than the run folder, and it
changes when the platform does. It lives here because composing a child agent's transcript path and
parsing the agent id back out of it are one rule read in two directions, and three modules spelling it
by hand is what this file exists to prevent.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from enum import StrEnum
from typing import NamedTuple

from dastlib import kernel as kernel_mod, shared_files

RunDirectoryUnshared = shared_files.DirectoryUnshared
create_run_directory = shared_files.create_directory

#: The white-box decision traces, also the destination a decision repair is authorised to publish.
DECISIONS_FILE = "decisions.json"

_SOURCE_HEADS = "source-heads.json"
_SNAPSHOT_PARTS = ("baseline.json", "endpoints.json", "headers.json", _SOURCE_HEADS)


def run_file(runs_dir, run_id, *parts):
    """The address of `parts` inside the run's own folder."""
    return os.path.join(runs_dir, run_id, *parts)


def run_dir(runs_dir, run_id):
    """Return the run artifact directory without imposing gateway run-id syntax."""
    return run_file(runs_dir, run_id)


def run_ids(runs_dir):
    """Every run the tree holds, by id, sorted.

    Directories only, since a run is a folder. A missing or unreadable tree answers with none, so a
    reader of the whole tree reports "no runs" instead of failing.
    """
    try:
        entries = sorted(os.listdir(runs_dir))
    except OSError:
        return ()
    return tuple(name for name in entries if os.path.isdir(os.path.join(runs_dir, name)))


def snapshot_dir(runs_dir, run_id):
    """The run's snapshot directory: what the target looked like when the run was armed."""
    return run_file(runs_dir, run_id, "snapshot")


def resolved_target_file(runs_dir, run_id):
    """The target as this run resolved it — tier, host and rules the whole run is bound by."""
    return run_file(runs_dir, run_id, "snapshot", "resolved-target.json")


def source_heads_file(runs_dir, run_id):
    """The commit each of the target's source repositories stood at when the run was armed."""
    return run_file(runs_dir, run_id, "snapshot", _SOURCE_HEADS)


def target_context_file(runs_dir, run_id):
    """The target's runtime context as the run was armed with it — environment, sources, dependencies."""
    return run_file(runs_dir, run_id, "snapshot", "target-context.json")


def check_plan_file(runs_dir, run_id):
    """The run's worklist, which `dast-discovery` and `dast-check-runner` read."""
    return run_file(runs_dir, run_id, "plan", "check-plan.json")


def plan_values_file(runs_dir, run_id):
    """The values plan-build bound a check's plan-time arguments to; only `run.plan_state` writes it."""
    return run_file(runs_dir, run_id, "plan", "plan-values.json")


def change_analysis_file(runs_dir, run_id):
    """What the change analyst judged for this run, and the input its plan rows are built from."""
    return run_file(runs_dir, run_id, "change-analysis.json")


def run_state_file(runs_dir, run_id):
    """The run's phase, wave, step flags, gate degradations and recorded coverage."""
    return run_file(runs_dir, run_id, "run-state.json")


def workflow_scope_relations_file(runs_dir, run_id):
    """The run's accepted related assets; only ``dastlib.workflow.store`` writes it."""
    return run_file(runs_dir, run_id, "work", "scope-relations.json")


def run_prep_file(runs_dir, run_id):
    """What this run was armed with: its tier, host, run type, floor and breadth, as resolved at arming.

    Stored so the operator's confirmation gate presents what the run IS rather than a re-derivation of it.
    """
    return run_file(runs_dir, run_id, "snapshot", "run-prep.json")


def gate_answers_file(runs_dir, run_id):
    """The answers this run's gates were settled WITH; only ``dastlib.workflow.gates`` writes it.

    Separate from `run-state.degradations`, which records a gate passed by giving something up: an answer
    that carries a value — which stand, which connection — is not a degradation, and the audit reads the
    two for different questions.
    """
    return run_file(runs_dir, run_id, "work", "gate-answers.json")


def teardown_file(runs_dir, run_id):
    """What the run's teardown released and what it left standing."""
    return artifact_file(runs_dir, run_id, "teardown.json")


def cleanup_file(runs_dir, run_id):
    """Structured Phase-9 cleanup result authored by the closing agent and verified by Python."""
    return artifact_file(runs_dir, run_id, "cleanup.json")


def skill_growth_file(runs_dir, run_id):
    """The Phase-9 closer's skill-growth proposals, which the audit rules on and the landing reads."""
    return artifact_file(runs_dir, run_id, "skill-growth.json")


def workflow_jobs_file(runs_dir, run_id):
    """The generic workflow job ledger; only ``dastlib.workflow.store`` writes it."""
    return run_file(runs_dir, run_id, "work", "jobs.json")


def workflow_results_dir(runs_dir, run_id):
    """Where each job's validated structured result lands."""
    return run_file(runs_dir, run_id, "work", "results")


def lifecycle_lock_file(runs_dir, run_id):
    """The one lock serialising lifecycle ledger and authoritative JSON mutations."""
    return run_file(runs_dir, run_id, "work", ".lifecycle.lock")


def workflow_result_file(runs_dir, run_id, job_id):
    """One job's validated structured result, written by the workflow store."""
    return os.path.join(workflow_results_dir(runs_dir, run_id), f"{job_id}.json")


def workflow_refusals_file(runs_dir, run_id, job_id):
    """Every refusal one job's attempts were given, appended in order.

    The result file holds one attempt and the next overwrites it, so an agent repairing attempt N could
    otherwise see only N-1 and repair one constraint by breaking another.
    """
    return os.path.join(workflow_results_dir(runs_dir, run_id), f"{job_id}.refusals.jsonl")


def agent_input_dir(runs_dir, run_id):
    """Where one run keeps the packet it supplied to each claimed agent attempt."""
    return run_file(runs_dir, run_id, "records", "agent-input")


def agent_input_file(runs_dir, run_id, job_id, attempt):
    """The redacted derived packet actually supplied to one claimed agent attempt."""
    return os.path.join(agent_input_dir(runs_dir, run_id), f"{job_id}.{attempt}.json")


def agent_input_identity(filename):
    """`(job_id, attempt)` for one packet filename, or `("", 0)` for anything else in that directory.

    Beside the composer, so a reader reporting which job produced the largest packet does not have to
    know that the name carries the attempt after a dot — a job id contains dots of its own.
    """
    stem = str(filename or "")
    if not stem.endswith(".json"):
        return "", 0
    job_id, _, attempt = stem.removesuffix(".json").rpartition(".")
    if not job_id or not attempt.isdigit():
        return "", 0
    return job_id, int(attempt)


def workflow_launch_file(runs_dir, run_id):
    """Return the durable pre-snapshot launch-facts path."""
    return run_file(runs_dir, run_id, "work", "launch.json")


def workflow_launch_spec_file(runs_dir, run_id):
    """Return the validated pre-armed target-spec path."""
    return run_file(runs_dir, run_id, "work", "target-spec.json")


class Checkpoint(StrEnum):
    """The idempotent bootstrap checkpoints the workflow application service records."""

    PHASE_1_RESTORED = "phase-1-restored"
    PHASE_1_PREPARED = "phase-1-prepared"


def workflow_checkpoint_file(runs_dir, run_id, checkpoint: Checkpoint):
    """One idempotent bootstrap/stage checkpoint owned by the workflow application service."""
    return run_file(runs_dir, run_id, "work", "checkpoints", f"{checkpoint}.json")


def artifact_file(runs_dir, run_id, *parts):
    """The address of an agent-written artifact inside the run's `artifacts/` tree."""
    return run_file(runs_dir, run_id, "artifacts", *parts)


#: Unredacted job workspace; also named in ``dast/config/backup-excludes.txt``.
CHECK_WORK_DIRNAME = "check-work"


def check_work_dir(runs_dir, run_id, job_id):
    """Where one job writes the files its own work produces."""
    return artifact_file(runs_dir, run_id, CHECK_WORK_DIRNAME, job_id)


def activity_log_file(runs_dir, run_id):
    """Return the command trail used to substantiate verdicts."""
    return run_file(runs_dir, run_id, "activity.jsonl")


def command_assets_file(runs_dir, run_id):
    """Which of the target's assets each logged command named, one `{seq, assets}` line per logged row.

    Beside the command trail rather than inside it: the trail is ground truth for what happened, and an answer
    derived from it afterwards must stay distinguishable from what was recorded live.

    Replaced whole on each derivation, never appended. `run/command_assets.py` derives it and owns that
    discipline, including why appending would double the seqs credited to an asset.
    """
    return artifact_file(runs_dir, run_id, "command-assets.jsonl")


def activity_lock_file(runs_dir, run_id):
    """The lock every appender to the activity trail holds, so two writers cannot interleave a line."""
    return run_file(runs_dir, run_id, ".activity.lock")


def memory_marks_file(runs_dir, run_id, session_id):
    """Up to which kill for memory each agent of one session has been told (`run/memory_kills.py`)."""
    return run_file(runs_dir, run_id, "work", "memory-marks", f"{session_id}.json")


def evidence_dir(runs_dir, run_id):
    """The run's whole evidence tree — what the report bundle copies so it stands alone."""
    return run_file(runs_dir, run_id, "evidence")


def auto_evidence_dir(runs_dir, run_id):
    """Where a captured command's full output is written, one file per activity sequence."""
    return run_file(runs_dir, run_id, "evidence", "auto")


def check_results_file(runs_dir, run_id):
    """Every verdict this run recorded — the artifact `check_results` is indexed from."""
    return run_file(runs_dir, run_id, "check_results.json")


#: What a report writer's input is named in the run folder, before publication gives the finding the
#: address derived from its own fields.
STAGED_FINDING_PREFIXES = ("_finding_", "_inconclusive_")


def staged_finding_candidates(runs_dir, run_id, *, prefixes=STAGED_FINDING_PREFIXES):
    """Every report-writer input the run folder holds, sorted; `OSError` when it cannot be listed.

    Symlinks and anything other than a regular file are left out: what this names, a repair reads and
    may be authorized to rewrite.
    """
    with os.scandir(run_dir(runs_dir, run_id)) as entries:
        return tuple(sorted(
            entry.path for entry in entries
            if entry.name.endswith(".json")
            and entry.name.startswith(tuple(prefixes))
            and not entry.is_symlink()
            and entry.is_file(follow_symlinks=False)
        ))


def decisions_file(runs_dir, run_id):
    """The white-box decision trace behind each verdict, keyed by the verdict's own identity.

    Runs recorded before identities were assigned key a trace `<target>|<item>`; `check_publication`
    is what resolves either, so a reader goes through it rather than opening this file.
    """
    return run_file(runs_dir, run_id, DECISIONS_FILE)


def operator_actions_file(runs_dir, run_id):
    """Typed operator work that could not be completed within the authority of this run."""
    return artifact_file(runs_dir, run_id, "operator-actions.json")


def session_registry_file(runs_dir, run_id):
    """Every model session that performed work for this run, including job/attempt provenance."""
    return run_file(runs_dir, run_id, "work", "sessions.json")


def session_registry_lock_file(runs_dir, run_id):
    return run_file(runs_dir, run_id, "work", ".sessions.lock")


#: How the platform names a child agent transcript inside a session's `subagents/` directory. The
#: affixes are split out because the name is both read and written here, and two spellings of one
#: layout drift apart silently — a path built one way is simply never found by a reader built the other.
_SUBAGENT_PREFIX = "agent-"
#: Public, so a caller that merely RECOGNISES a transcript shares the spelling the composers below use.
TRANSCRIPT_SUFFIX = ".jsonl"
SUBAGENT_TRANSCRIPT_GLOB = f"{_SUBAGENT_PREFIX}*{TRANSCRIPT_SUFFIX}"


def subagent_id(transcript_path):
    """The agent id a subagent transcript's filename carries, or "" when it carries none."""
    name = os.path.basename(transcript_path)
    if not name.startswith(_SUBAGENT_PREFIX) or not name.endswith(TRANSCRIPT_SUFFIX):
        return ""
    return name.removeprefix(_SUBAGENT_PREFIX).removesuffix(TRANSCRIPT_SUFFIX)


def subagents_dir(parent_transcript_path):
    """The directory the platform writes a session's child-agent transcripts into, or "" for a session
    with no transcript of its own.

    "" rather than a bare `subagents`: callers hand the answer to `isdir` and `glob`, which resolve a
    relative path against the working directory and would answer about some unrelated folder.
    """
    parent = str(parent_transcript_path or "")
    if not parent:
        return ""
    return os.path.join(parent.removesuffix(TRANSCRIPT_SUFFIX), "subagents")


def subagent_transcript(parent_transcript_path, agent_id):
    """Where one child agent's transcript sits under its parent session: the inverse of `subagent_id`.

    "" when the parent names no transcript, so an unanswerable address stays unanswerable.
    """
    directory = subagents_dir(parent_transcript_path)
    if not directory:
        return ""
    return os.path.join(directory, f"{_SUBAGENT_PREFIX}{agent_id}{TRANSCRIPT_SUFFIX}")


def phase_timeline_file(runs_dir, run_id):
    """When each phase became current — append-only, because `run-state.json` keeps only the latest."""
    return run_file(runs_dir, run_id, "phase-timeline.jsonl")


def token_usage_file(runs_dir, run_id):
    """What the run spent at the model, per phase and per agent type."""
    return run_file(runs_dir, run_id, "token-usage.json")


def integration_context_file(runs_dir, run_id):
    """Present only on a gateway-triggered run: the parameters the launcher supplied."""
    return run_file(runs_dir, run_id, "integration-context.json")


def run_parameters(runs_dir, run_id):
    """The launch parameters this run was admitted with, or `{}` for an interactive run with none.

    The gateway writes them to `integration-context.json`, which is the one per-run parameter store, so
    every reader of a per-run tunable resolves it from here rather than being threaded the value.
    """
    context = kernel_mod.json_file_or_default(integration_context_file(runs_dir, run_id), {})
    parameters = context.get("parameters") if isinstance(context, dict) else {}
    return parameters if isinstance(parameters, dict) else {}


#: The gateway writes it into the run's spool, and the runner mirrors it into the run folder.
STOP_SENTINEL_FILENAME = ".stop-requested"


def stop_sentinel_file(runs_dir, run_id):
    """The cooperative-stop marker a running session checks at its next wave boundary.

    Written by the gateway and by `dast request-stop`, and polled by the host runner.
    """
    return run_file(runs_dir, run_id, STOP_SENTINEL_FILENAME)


def armed_target_spec_file(runs_dir, run_id):
    """The target spec as the run was armed with it: what the run was configured by, since the other
    snapshot artifacts are projections of it.

    Not the baseline authority drift is measured against — arming re-reads the live registry, so a
    Phase-1 write is already in this copy. `workflow_launch_spec_file` is that baseline, and this file
    stands in for it only for a run armed by hand, which never had one.
    """
    return run_file(runs_dir, run_id, "snapshot", "target-spec.armed.json")


def armed_target_spec(runs_dir, run_id):
    """The armed spec as a mapping, `{}` when the run has none, or `None` when it has one that is not a
    mapping — a run interrupted mid-write leaves it torn, and a caller that cannot tell the two apart
    reports "this run was armed with nothing" for a file it simply failed to read.

    `launch_authority` needs a third answer and reads the file itself; every other caller shares this one.
    """
    path = armed_target_spec_file(runs_dir, run_id)
    if not os.path.exists(path):
        return {}
    payload = kernel_mod.json_file_or_default(path, None)
    return payload if isinstance(payload, dict) else None


def armed_target_spec_or_refuse(runs_dir, run_id):
    """The armed spec as a mapping, `{}` when the run has none, and a refusal when it cannot be read as
    one.

    The refusing half of `armed_target_spec`, for callers that publish the answer as a measured fact.
    The reason travels with the refusal, because a file no process could open and a write torn halfway
    have different remedies, and the sentinel the tolerant half returns tells neither.
    """
    path = armed_target_spec_file(runs_dir, run_id)
    payload = kernel_mod.json_if_present(path, {})
    if not isinstance(payload, dict):
        raise ValueError(f"{path} holds {type(payload).__name__}, not a target spec object")
    return payload


def _snapshot_part_of(part):
    """A resolver for one of `_SNAPSHOT_PARTS`, so the inventory and that tuple stay one enumeration."""
    return lambda runs_dir, run_id: run_file(runs_dir, run_id, "snapshot", part)


class ArtifactKind(StrEnum):
    """What shape one run artifact has, which decides how its size is measured."""

    JSON = "json"
    JSONL = "jsonl"
    DIR = "dir"
    FILE = "file"


class RunArtifact(NamedTuple):
    """A run artifact and whether a supported query returns its content."""

    name: str
    path: Callable[[str, str], str]
    kind: ArtifactKind
    content_query: bool = False


def analysis_file(runs_dir, run_id):
    """What `dast-change-analyst` judged, and what `set-analysis` reads before `plan-build` runs."""
    return artifact_file(runs_dir, run_id, "analysis.json")


def change_intelligence_file(runs_dir, run_id):
    """The change-set the analyst worked from, kept beside its judgement."""
    return artifact_file(runs_dir, run_id, "change-intelligence.json")


def discovery_file(runs_dir, run_id):
    """What `dast-discovery` recorded: established versions, the CVE sweep, candidates and skill growth."""
    return artifact_file(runs_dir, run_id, "discovery.json")


def recon_collection_file(runs_dir, run_id):
    """The Phase-0 passive collection an agent judges into `recon.json`."""
    return artifact_file(runs_dir, run_id, "recon-collection.json")


def recon_file(runs_dir, run_id):
    """The Phase-0 investigative surface map; distinct from Phase 6's CVE discovery sweep."""
    return artifact_file(runs_dir, run_id, "recon.json")


def runbook_file(runs_dir, run_id):
    """What `dast-runbook` achieved; downstream job packets read this owner directly."""
    return artifact_file(runs_dir, run_id, "runbook.json")


def oob_dir(runs_dir, run_id):
    """The run's out-of-band callback tree: one directory per check job that registered a channel."""
    return artifact_file(runs_dir, run_id, "oob")


def tool_growth_dir(runs_dir, run_id):
    """One file per job that met a missing binary, which Phase 9 proposes pinning into the estate.

    A directory rather than one file, for `verify/`'s reason: Phase 6 hands out concurrent job sessions, and
    a shared file they each read, append and write back loses a row to whichever writes last.
    """
    return artifact_file(runs_dir, run_id, "tool-growth")


def verify_dir(runs_dir, run_id):
    """One file per candidate `dast-verify` challenged."""
    return artifact_file(runs_dir, run_id, "verify")


def verification_file(runs_dir, run_id, job_id):
    """The ruling one `dast-verify` job recorded."""
    return os.path.join(verify_dir(runs_dir, run_id), f"{job_id}.json")


def skill_audit_dir(runs_dir, run_id):
    """One file per attempt of the review that answered a ruling on a proposed skill body."""
    return artifact_file(runs_dir, run_id, "skill-audit")


def skill_revision_dir(runs_dir, run_id):
    """One file per attempt of the author that answered a ruling's defects."""
    return artifact_file(runs_dir, run_id, "skill-revision")


def known_issues_file(runs_dir, run_id):
    """The mechanical Jira snapshot used by planning and de-duplication."""
    return artifact_file(runs_dir, run_id, "jira-known-issues.json")


def tracker_created_file(runs_dir, run_id):
    """The external issues this run created, and the intent recorded before each create."""
    return artifact_file(runs_dir, run_id, "tracker-created.json")


def scoped_assets_file(runs_dir, run_id):
    """The one selected-surface snapshot consumed by planning and external-input collection."""
    return run_file(runs_dir, run_id, "snapshot", "assets-scoped.json")


def logs_dir(runs_dir, run_id):
    """Where a long-running tool's output is sent, so a wait can read the file instead of a buffer."""
    return run_file(runs_dir, run_id, "logs")


#: The integrator envelope's filename. Here rather than in `aist_export`, which imports this module:
#: `run-files` reports whether the envelope landed, and two spellings would have it report `present: false`
#: for one that exists.
AIST_REPORT_FILENAME = "generic-aist-report.json"


def aist_report_file(runs_dir, run_id):
    """The integrator envelope `export-findings` assembles, which the gateway serves back."""
    return run_file(runs_dir, run_id, AIST_REPORT_FILENAME)


#: What a run folder holds, in the order a run produces it. One list, so "what has this run produced" and
#: "which artifacts is a hand-read a defect for" cannot come apart. `kind` is how a row is measured:
#: `jsonl` carries a line count, `json` a count only where the payload is a list, `dir` a file count of its
#: top level, `tree` a file count through its subdirectories, `file` only its size.
RUN_ARTIFACTS = (
    RunArtifact("snapshot/resolved-target.json", resolved_target_file, ArtifactKind.JSON),
    RunArtifact("snapshot/target-context.json", target_context_file, ArtifactKind.JSON),
    RunArtifact("snapshot/target-spec.armed.json", armed_target_spec_file, ArtifactKind.JSON),
    RunArtifact("snapshot/assets-scoped.json", scoped_assets_file, ArtifactKind.JSON),
    *(RunArtifact(f"snapshot/{part}", _snapshot_part_of(part), ArtifactKind.JSON) for part in _SNAPSHOT_PARTS),
    RunArtifact("plan/check-plan.json", check_plan_file, ArtifactKind.JSON, content_query=True),
    RunArtifact("plan/plan-values.json", plan_values_file, ArtifactKind.JSON),
    RunArtifact("run-state.json", run_state_file, ArtifactKind.JSON),
    RunArtifact("work/jobs.json", workflow_jobs_file, ArtifactKind.JSON),
    RunArtifact("work/scope-relations.json", workflow_scope_relations_file, ArtifactKind.JSON),
    RunArtifact("work/results/", workflow_results_dir, ArtifactKind.DIR),
    RunArtifact("change-analysis.json", change_analysis_file, ArtifactKind.JSON),
    RunArtifact("check_results.json", check_results_file, ArtifactKind.JSON, content_query=True),
    RunArtifact(DECISIONS_FILE, decisions_file, ArtifactKind.JSON, content_query=True),
    RunArtifact("activity.jsonl", activity_log_file, ArtifactKind.JSONL, content_query=True),
    RunArtifact("artifacts/command-assets.jsonl", command_assets_file, ArtifactKind.JSONL),
    RunArtifact("phase-timeline.jsonl", phase_timeline_file, ArtifactKind.JSONL),
    RunArtifact("token-usage.json", token_usage_file, ArtifactKind.JSON),
    RunArtifact("integration-context.json", integration_context_file, ArtifactKind.JSON),
    RunArtifact("artifacts/analysis.json", analysis_file, ArtifactKind.JSON),
    RunArtifact("artifacts/change-intelligence.json", change_intelligence_file, ArtifactKind.JSON),
    RunArtifact("artifacts/recon-collection.json", recon_collection_file, ArtifactKind.JSON),
    RunArtifact("artifacts/recon.json", recon_file, ArtifactKind.JSON),
    RunArtifact("artifacts/discovery.json", discovery_file, ArtifactKind.JSON),
    RunArtifact("artifacts/runbook.json", runbook_file, ArtifactKind.JSON),
    RunArtifact("artifacts/tool-growth/", tool_growth_dir, ArtifactKind.DIR),
    # A directory per check job, holding that job's callback channel and the interactions it saw —
    # `dastlib.oob` states why the channel cannot be shared across concurrent job sessions.
    RunArtifact("artifacts/oob/", oob_dir, ArtifactKind.DIR),
    RunArtifact("artifacts/cleanup.json", cleanup_file, ArtifactKind.JSON),
    RunArtifact("artifacts/operator-actions.json", operator_actions_file, ArtifactKind.JSON),
    RunArtifact("artifacts/skill-growth.json", skill_growth_file, ArtifactKind.JSON),
    RunArtifact(
        "artifacts/skill-growth-apply.json",
        lambda runs_dir, run_id: artifact_file(runs_dir, run_id, "skill-growth-apply.json"),
        ArtifactKind.JSON,
    ),
    RunArtifact("artifacts/teardown.json", teardown_file, ArtifactKind.JSON),
    RunArtifact("artifacts/jira-known-issues.json", known_issues_file, ArtifactKind.JSON, content_query=True),
    RunArtifact("artifacts/tracker-created.json", tracker_created_file, ArtifactKind.JSON),
    RunArtifact("artifacts/verify/", verify_dir, ArtifactKind.DIR),
    RunArtifact("artifacts/skill-audit/", skill_audit_dir, ArtifactKind.DIR),
    RunArtifact("artifacts/skill-revision/", skill_revision_dir, ArtifactKind.DIR),
    RunArtifact("evidence/auto/", auto_evidence_dir, ArtifactKind.DIR),
    RunArtifact("logs/", logs_dir, ArtifactKind.DIR),
    RunArtifact(AIST_REPORT_FILENAME, aist_report_file, ArtifactKind.JSON),
    RunArtifact(STOP_SENTINEL_FILENAME, stop_sentinel_file, ArtifactKind.FILE),
)


def artifact_name(path) -> str:
    """The run-relative name `RUN_ARTIFACTS` gives the artifact `path` locates, as a job declares it."""
    return next(entry.name for entry in RUN_ARTIFACTS if entry.path is path)


def content_query_basenames():
    """The basenames of the artifacts a query returns the content of — the economy counter's population."""
    return {os.path.basename(entry.name.rstrip("/")) for entry in RUN_ARTIFACTS if entry.content_query}


def snapshot(runs_dir, run_id):
    """The four snapshot artifacts as one payload, each defaulting to `{}` when the run has none."""
    return {
        filename.split(".")[0]: kernel_mod.json_file_or_default(
            run_file(runs_dir, run_id, "snapshot", filename), {}
        )
        for filename in _SNAPSHOT_PARTS
    }


def snapshot_endpoints(snapshot_payload):
    """The run's endpoint inventory as one comparable set of `"<api> <method> <path>"` strings.

    Two layers diff two runs' inventories — the report, to say what appeared and disappeared, and the
    indexer, to record the drift — and a snapshot carries the inventory in whichever shape the schema
    source produced: a mapping of api name to entries, a mapping to a bare value, or a flat list. The
    flattening belongs with the artifact rather than with either reader, since two readers of one file
    that flatten it differently disagree about what changed.
    """
    endpoints = snapshot_payload.get("endpoints")
    endpoint_values = set()
    if isinstance(endpoints, dict):
        for api_name, api_entries in endpoints.items():
            if isinstance(api_entries, list):
                for endpoint_entry in api_entries:
                    if isinstance(endpoint_entry, dict):
                        endpoint_values.add(
                            f"{api_name} {endpoint_entry.get('method', '')} {endpoint_entry.get('path', '')}"
                        )
                    else:
                        endpoint_values.add(f"{api_name} {endpoint_entry}")
            else:
                endpoint_values.add(str(api_name))
    elif isinstance(endpoints, list):
        endpoint_values = {str(endpoint) for endpoint in endpoints}
    return endpoint_values


def meta(runs_dir, run_id):
    """The run's baseline: its date, stand, type and target.

    A run whose baseline is missing or unreadable answers with its id alone, because every caller here
    reads single fields off the result and a `None` would turn a run that predates a field into a
    traceback in the middle of a report.
    """
    return kernel_mod.json_file_or_default(
        run_file(runs_dir, run_id, "snapshot", "baseline.json"), {"run_id": run_id}
    )
