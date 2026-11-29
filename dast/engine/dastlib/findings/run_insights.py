"""Run-level insight helpers used by audit, reporting, and triage.

Each function derives one run-level answer from artifacts that already exist — the plan, the activity
trail, the recorded verdicts, the report tree — and writes nothing. Where those artifacts live and what
this module may not resolve for itself are the package docstring's.
"""

from __future__ import annotations

import collections
import os
import re
import shlex
from typing import Literal, NamedTuple

from pydantic import BaseModel, ConfigDict, Field

from dastlib import finding_sidecar as finding_sidecar_mod, kernel as kernel_mod, report_tree, run_folder
from dastlib.domain import (
    artifact_models as artifact_models_mod,
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.domain.analysis_models import PROD_STATUSES, ProdStatusValue
from dastlib.domain.check_result_models import (
    IS_PRODUCTION_VALIDATION_SQL,
    NOT_DERIVED_VERDICT_SQL,
    VerdictStatus,
    is_derived_check_id,
    prod_status_of_rows,
    production_answer_address,
)
from dastlib.reporting.command_display import is_engine_executable
from dastlib.scenarios import base as scenarios_base, registry as scenarios_registry
from dastlib.triage import board as triage_mod
from dastlib.workflow import result_identity as result_identity_mod


def _discovery_artifact_payload(runs_dir, run_id):
    """Raw discovery.json payload for this run, or {} if absent/unreadable."""
    return kernel_mod.jload(run_folder.discovery_file(runs_dir, run_id), {})


def floor_check_ids(runs_dir, run_id, target_name, *, load_spec):
    """The floor THIS run is accountable for — the materialized plan, not just the spec.

    `plan-build` writes the run's floor into `plan/check-plan.json`. For a target whose floor is
    static those rows equal the spec's `required_checks[]`, so the two agree. For a network-scenario
    target they do not: its spec declares no static `required_checks[]` because the rows are
    generated per (selected asset x skill) at plan time. Deriving the floor from the spec alone
    would hold such a run to an EMPTY floor and pass it however much went untested.

    Falls back to the spec ids when the run has no plan yet (it never reached plan-build).

    A floor row the per-run budget deferred (`deferred-rotation`), or the scenario put out of scope, is
    NOT part of what this run is accountable for: the limit outranks the floor, so the deferred rows are
    carried to the next run rather than owed here. Only the planner sets those settled statuses — an
    agent cannot — so excluding them relaxes the gate for exactly the rows the engine itself deferred.
    """
    plan_payload = kernel_mod.jload(run_folder.check_plan_file(runs_dir, run_id), {}) if run_id else {}
    floor_section = plan_payload.get("floor")
    if isinstance(floor_section, list) and floor_section:
        # The plan was built, so this is the authoritative floor — the accountable rows being the ones
        # the budget did not defer. An empty result here means the run genuinely owes no floor verdict
        # (everything was deferred), which is not the same as never having planned.
        return [
            str(row.get("id"))
            for row in floor_section
            if isinstance(row, dict)
            and row.get("id")
            and str(row.get("status") or "") not in plan_models_mod.SETTLED_PLAN_ROW_STATUSES
        ]
    target_spec = load_spec(target_name) if target_name else None
    return target_spec.required_check_ids() if target_spec else []


def cve_research_evidence(discovery_payload):
    """Evaluate the CVE-sweep hard gate's evidence bar (monthly-dast Phase 8 / audit CVE-RESEARCH
    gate): a sweep that never ran, or one that established no version, is not evidence. A documented
    n/a escape (a `cves_checked` entry with status 'n/a' and a non-empty reason) passes without a
    version, for a genuinely component-less target.

    Read through the artifact model, so this gate and the run index count the same rows.
    """
    discovery = artifact_models_mod.DiscoveryArtifact.model_validate(discovery_payload or {})
    documented_na_escape = any(row.status == "n/a" and row.reason.strip() for row in discovery.cves_checked)
    evidenced = bool(discovery.cves_checked) and (bool(discovery.version_fingerprints) or documented_na_escape)
    return {"evidenced": evidenced, "cves_checked": discovery.cves_checked}


def recorded_check_ids(db_connection, run_id):
    """The check ids this run recorded any verdict against.

    One owner, because it is the predicate the audit holds the run's floor to AND the one the
    exploration metrics count against: two copies would let a filter added to one disagree with
    the other about what "covered" means.
    """
    return {
        row[0]
        for row in db_connection.execute(
            "SELECT DISTINCT check_id FROM check_results WHERE run_id=? AND check_id IS NOT NULL AND check_id!=''",
            (run_id,),
        )
    }


def agent_raised_verdict_count(runs_dir, run_id):
    """How many of this run's verdicts name work an agent raised rather than the plan.

    One owner for two operator-facing numbers — the audit's beyond-floor line and the report's
    `novel` — which can only ever disagree by one of two copies being changed alone.
    """
    # Lifecycle owns the consistent snapshot used for verdicts and provenance.
    from dastlib.run import lifecycle as lifecycle_mod

    with lifecycle_mod.transaction(runs_dir, run_id):
        verdicts = check_result_models_mod.RecordedCheckResults.from_list(
            lifecycle_mod.load_json(run_folder.check_results_file(runs_dir, run_id), [])
        )
        return sum(
            1
            for row in verdicts.rows
            if (
                (
                    source := result_identity_mod.registered_check_source(
                        runs_dir, run_id, row.check_id, load_json=lifecycle_mod.load_json
                    )
                )
                and source.origin == workflow_models_mod.AGENT_ORIGIN
            )
        )


def exploration_metrics(db_connection, run_id, target_name, *, runs_dir, load_spec):
    """Summarize floor, exploration, and novel-check coverage for a run."""
    target_spec = load_spec(target_name) if target_name else None
    required_check_ids = floor_check_ids(runs_dir, run_id, target_name, load_spec=load_spec)
    exploration_skills = target_spec.explore_skills() if target_spec else []
    covered_check_ids = recorded_check_ids(db_connection, run_id)

    def exploration_check_id(skill_name):
        return "XPL-" + skill_name

    completed_floor_checks = [check_id for check_id in required_check_ids if check_id in covered_check_ids]
    untouched_exploration_skills = [
        skill_name for skill_name in exploration_skills if exploration_check_id(skill_name) not in covered_check_ids
    ]
    novel_check_count = agent_raised_verdict_count(runs_dir, run_id)

    discovery_payload = _discovery_artifact_payload(runs_dir, run_id)
    discovery_cve_research = cve_research_evidence(discovery_payload)
    # Informational "did a sweep happen" signal (lenient): a recorded discovery sweep counts, and
    # so does the older manual-explore-menu path (an XPL-searchsploit/XPL-cve-quick-reference
    # verdict) as an OR-fallback so pre-existing runs and manual sweeps still count.
    cve_swept = bool(discovery_cve_research["cves_checked"]) or any(
        exploration_check_id(skill_name) in covered_check_ids for skill_name in ("searchsploit", "cve-quick-reference")
    )
    return {
        "floor": {"done": len(completed_floor_checks), "total": len(required_check_ids)},
        "explore": {
            "done": len(exploration_skills) - len(untouched_exploration_skills),
            "total": len(exploration_skills),
            "untouched": untouched_exploration_skills,
        },
        # Discovery's own leads are counted here: they travel as pending `new_checks`, become
        # agent-origin registered checks, and their verdicts are exactly what this sums.
        "novel": novel_check_count,
        "cve_swept": cve_swept,
        # Stricter evidence bar for the audit hard gate (B4): a sweep must have pinned something,
        # or documented a genuinely component-less n/a escape with a reason.
        "cve_research_evidenced": discovery_cve_research["evidenced"],
    }


def qualifies_for_report(status, check_id, hypothesis, reasoning, item=""):
    """Whether one recorded row owes a finding report: doctrine's answer for a confirmed finding, and the
    audit's own INCONCLUSIVE-REPORT gate's answer for an inconclusive one. The row-level half of the filter
    below, exported so a caller reading `check_results.json` rather than the database asks the same
    question — the workflow dispatcher mints the report queue from the run folder, and a second predicate
    there is how the queue comes to hold rows no gate asks for.

    A prod cross-validation and a fix-commit check are excluded: neither is a finding.
    """
    identifier = str(check_id or "")
    if is_derived_check_id(identifier):
        return False
    if status == VerdictStatus.VULN:
        return True
    return status == VerdictStatus.INCONCLUSIVE and bool(str(hypothesis or "").strip() or str(reasoning or "").strip())


#: What this panel says about a finding this run settled no production verdict for — no row speaks for
#: it, or several disagree. The one answer that is not a production verdict, which is why it is spelled
#: here and not in the finding's vocabulary.
PENDING = "pending"

#: Every answer this panel counts, in the order it presents them: the production vocabulary, then the
#: one answer that is not a production verdict.
PROD_ANSWERS = (*PROD_STATUSES, PENDING)


class ProdValidationItem(BaseModel):
    """One confirmed finding's production standing, and whether the gate still counts it as a gap."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding: str
    prod: ProdStatusValue | Literal[PENDING]
    gap: bool


class ProdValidationAssessment(BaseModel):
    """The PROD-VALIDATION panel, declared where it is produced.

    Declared as a model because the audit's gate and its summary line read its members by name; the run
    report's page receives it dumped, which is the one place it becomes a mapping again. Read back out
    of a mapping by all three, a member renamed here reached them as a defaulted `0` rather than as an
    error.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    findings: int = 0
    #: One entry per `PROD_ANSWERS` member, keyed by the vocabulary rather than one field per member,
    #: so adding or renaming a production status costs nothing in the three readers.
    counts: dict[str, int] = Field(default_factory=dict)
    gaps: list[str] = Field(default_factory=list)
    items: list[ProdValidationItem] = Field(default_factory=list)


class _ProductionAnswer(NamedTuple):
    """One recorded row that speaks for production, shaped so the vocabulary's own rule reads it."""

    status: str
    reasoning: str


def prod_validation(db_connection, run_id, *, production_asset=""):
    """Each confirmed finding's production standing, and which of them the audit's hard gate still counts.

    A finding established on the production asset already IS a production verdict and is excluded.
    Every other one answers the gate with a `PRODVAL-<check-id>` verdict on the run's exact
    controlled-write production asset — any status, or `not-tested` carrying a reason. A bare
    `not-tested`, a row on another asset, and several rows at one address each answer nothing, and a
    finding whose production standing the engine will not state is a gap.
    """
    vulnerable_findings = db_connection.execute(
        "SELECT check_id,item,target FROM check_results WHERE run_id=? AND status='vuln' "
        f"AND {NOT_DERIVED_VERDICT_SQL}",
        (run_id,),
    ).fetchall()
    answers_by_address = collections.defaultdict(list)
    if production_asset:
        for check_id, item, target, status, reasoning in db_connection.execute(
            "SELECT check_id,item,target,status,reasoning FROM check_results "
            f"WHERE run_id=? AND {IS_PRODUCTION_VALIDATION_SQL}",
            (run_id,),
        ):
            answers_by_address[(str(check_id or ""), str(item or ""), str(target or ""))].append(
                _ProductionAnswer(status, reasoning or "")
            )
    items = []
    for check_id, item, source_asset in vulnerable_findings:
        if production_asset and source_asset == production_asset:
            # This finding was established on production already; validating it again on the same asset is
            # neither a second environment nor additional evidence, and would collide with source identity.
            continue
        speaking = answers_by_address.get(production_answer_address(check_id, item, production_asset), ())
        # What the rows settle comes from the rule's owner; whether they ANSWER the gate is a further
        # question, since a bare `not-tested` is a stub rather than a documented escape.
        answer = speaking[0] if len(speaking) == 1 else None
        answered = answer is not None and (
            answer.status != VerdictStatus.NOT_TESTED or answer.reasoning.strip()
        )
        items.append(ProdValidationItem(
            finding=item, prod=prod_status_of_rows(speaking) or PENDING, gap=not answered,
        ))
    counted = collections.Counter(entry.prod for entry in items)
    return ProdValidationAssessment(
        findings=len(items),
        counts={answer: counted[answer] for answer in PROD_ANSWERS},
        gaps=[entry.finding for entry in items if entry.gap],
        items=items,
    )


def _command_arguments(command):
    # Newline is a separator here, so a `\`-continuation must be joined before lexing: posix shlex eats the
    # backslash and the bare newline left behind would cut a wrapped `dast check` before its `--item`.
    # The join is unquoted and approximate: it rewrites a backslash-newline inside a single-quoted value, which
    # the shell keeps, and joins with a space where the shell joins with nothing. Both mangle an argument rather
    # than invent one, so such a row goes unattributed by this path instead of matching the wrong verdict.
    try:
        lexer = shlex.shlex(command.replace("\\\n", " "), posix=True, punctuation_chars=";&|\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return []


def _command_segments(arguments):
    segments = []
    current = []
    for argument in arguments:
        if argument and all(character in ";&|\n" for character in argument):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(argument)
    if current:
        segments.append(current)
    return segments


def _engine_in_segment(arguments):
    index = 0
    while index < len(arguments):
        name, separator, _value = arguments[index].partition("=")
        if not separator or not name.isidentifier():
            break
        index += 1
    if index >= len(arguments):
        return "", []
    executable = os.path.basename(arguments[index]).removesuffix(".py")
    if executable in {"python", "python3"}:
        index += 1
        if index >= len(arguments):
            return "", []
        executable = os.path.basename(arguments[index]).removesuffix(".py")
    if not is_engine_executable(executable) or index + 1 >= len(arguments):
        return "", []
    return arguments[index + 1], arguments[index + 2 :]


def _engine_invocations(command):
    invocations = []
    for segment in _command_segments(_command_arguments(command)):
        subcommand, arguments = _engine_in_segment(segment)
        if subcommand:
            invocations.append((subcommand, arguments))
    return invocations


def _engine_check_argument_lists(command):
    """The arguments of every `dast check` in one logged command, in the order they appear.

    Several, routinely: an agent records a whole asset's verdicts in one Bash call, and reading only the
    first leaves every later verdict in that call unattributable to the agent that took it.
    """
    return [arguments for subcommand, arguments in _engine_invocations(command) if subcommand == "check"]


def _option(arguments, name, *, multiword=False):
    assigned = next((argument.partition("=")[2] for argument in arguments if argument.startswith(name + "=")), "")
    if assigned:
        return assigned
    try:
        start = arguments.index(name) + 1
    except ValueError:
        return ""
    if start >= len(arguments):
        return ""
    if not multiword:
        return arguments[start]
    end = next((index for index in range(start, len(arguments)) if arguments[index].startswith("--")), len(arguments))
    return " ".join(arguments[start:end])


def agent_index(runs_dir, run_id):
    """Map activity sequences to agents, probe sequences, per-asset probe sequences, and check commands."""
    activity_log_path = run_folder.activity_log_file(runs_dir, run_id)
    sequence_to_agent = {}
    agent_probe_sequences = {}
    probe_sequences = set()
    agent_check_commands = []
    has_agent_ids = False
    if os.path.exists(activity_log_path):
        for activity_row, _line in kernel_mod.jsonl_rows(activity_log_path):
            if activity_row is None:
                continue
            if "agent" in activity_row:
                has_agent_ids = True
            agent_id = activity_row.get("agent") or ""
            sequence_number = activity_row.get("seq")
            command = activity_row.get("command", "")
            if sequence_number is not None:
                sequence_to_agent[sequence_number] = agent_id
            invocations = _engine_invocations(command)
            if any(subcommand == "check" for subcommand, _arguments in invocations):
                agent_check_commands.append((agent_id, command))
            elif not invocations and sequence_number is not None:
                agent_probe_sequences.setdefault(agent_id, []).append(sequence_number)
                probe_sequences.add(sequence_number)
    return {
        "seq_agent": sequence_to_agent,
        "agent_probes": agent_probe_sequences,
        "asset_probes": _asset_probe_sequences(runs_dir, run_id, probe_sequences),
        "checkcalls": agent_check_commands,
        "has_agent": has_agent_ids,
    }


def verdict_assets(rows, *, target_spec, workspace_dir):
    """Which asset each `(recorded_target, check_id)` row names, keyed by that pair.

    The target's own scenario answers, reached through the registry — this module decides nothing. A scenario
    that answers `""` for every row is stating that its verdicts name a component rather than a host, which is
    what keeps the asset path inert for it: deciding here instead would hand such a run the host out of its own
    recorded URL and credit every verdict with any probe of the single host it tests.

    `{}` for a run with no resolvable spec, so every row falls to the agent path rather than to a guess.
    """
    if target_spec is None:
        return {}
    pairs = [((recorded_target or ""), (check_id or "")) for recorded_target, check_id in rows]
    scenario = scenarios_registry.resolve(scenarios_registry.scenario_type_for(target_spec.to_dict()))
    assets = scenario.finding_assets(
        target_spec,
        workspace_dir=workspace_dir,
        findings=[
            scenarios_base.RecordedFinding(recorded_target=recorded_target, check_id=check_id)
            for recorded_target, check_id in pairs
        ],
    )
    return {pair: asset for pair, asset in zip(pairs, assets, strict=True) if asset}


def _asset_probe_sequences(runs_dir, run_id, probe_sequences):
    """`asset -> probe seqs`, from the annotation written beside the run's command trail.

    Only probe rows count, the same rows `agent_probes` holds: a `dast check` names its own asset in its
    arguments, and crediting a verdict with the command that recorded it is not evidence of anything.

    A run with no annotation file yields `{}` — the annotation is derived by `dast audit`, so a run read before
    its audit resolves through the recording agent instead, and `dast backfill-assets` writes one for a run
    audited before this existed. Nothing here reads command text: which assets a command named is the scenario's
    answer, settled once per derivation and never re-derived per verdict from the text.
    """
    sequences_by_asset = {}
    path = run_folder.command_assets_file(runs_dir, run_id)
    if not os.path.exists(path):
        return sequences_by_asset
    for row, _line in kernel_mod.jsonl_rows(path):
        if row is None:
            continue
        sequence_number = row.get("seq")
        if sequence_number not in probe_sequences:
            continue
        for asset in row.get("assets") or []:
            sequences_by_asset.setdefault(str(asset).lower(), []).append(sequence_number)
    return sequences_by_asset


def verdict_asset_seqs(asset, agent_index_payload):
    """Probe sequences that visited this asset, as the annotation beside the command trail records it."""
    if not asset:
        return []
    return agent_index_payload.get("asset_probes", {}).get(asset.lower(), [])


def verdict_evidence_seqs(asset, item, check_id, agent_index_payload):
    """The probe sequences backing one verdict: those naming its asset, else its recording agent's.

    Asset first because the asset comes from a recorded column, so this path cannot be broken by how the
    recording command happened to be written — the agent path reads that command's text, and a wrapped,
    batched or `$var`-built `dast check` is a verdict it cannot attribute. The agent path is not a residue:
    it carries every scenario whose verdicts name a component rather than a host, where `verdict_asset`
    answers `""` for all of them.
    """
    return verdict_asset_seqs(asset, agent_index_payload) or verdict_agent_seqs(item, check_id, agent_index_payload)


def verdict_recording_agent(item, check_id, agent_index_payload):
    """The agent whose logged `dast check` recorded this verdict, or `""`.

    Read separately from the verdict's evidence because the two answer different questions: a verdict is the
    recorder's claim, while the probes backing it may be anyone's — the asset path credits whoever visited the
    asset. Naming the prober as the author of a verdict it did not record is a misattribution a reader has no
    way to see.
    """
    if not agent_index_payload.get("has_agent"):
        return ""
    return next(
        (
            agent_id
            for agent_id, command in agent_index_payload["checkcalls"]
            for arguments in _engine_check_argument_lists(command)
            if item and _option(arguments, "--item", multiword=True) == item
        ),
        "",
    )


def verdict_agent_seqs(item, check_id, agent_index_payload):
    """Return probe sequences for the agent that recorded the verdict."""
    if not agent_index_payload.get("has_agent"):
        return []
    matched_agent = next(
        (
            agent_id
            for agent_id, command in agent_index_payload["checkcalls"]
            for arguments in _engine_check_argument_lists(command)
            if item and _option(arguments, "--item", multiword=True) == item
        ),
        None,
    )
    return agent_index_payload["agent_probes"].get(matched_agent, []) if matched_agent else []


def agent_labels(agent_index_payload):
    """Derive stable, human-readable labels from each agent's recorded check IDs."""
    check_ids_by_agent = {}
    for agent_id, command in agent_index_payload["checkcalls"]:
        for arguments in _engine_check_argument_lists(command):
            check_id = _option(arguments, "--check-id")
            if check_id:
                check_ids_by_agent.setdefault(agent_id, []).append(check_id)
    labels = {}
    for agent_id, check_ids in check_ids_by_agent.items():
        real_check_ids = sorted(set(check_ids))
        if len(real_check_ids) == 1:
            labels[agent_id] = real_check_ids[0]
        elif real_check_ids:
            labels[agent_id] = real_check_ids[0] + f" +{len(real_check_ids) - 1}"
        elif len(agent_index_payload["agent_probes"].get(agent_id, [])) > 12:
            labels[agent_id] = "discovery"
        else:
            labels[agent_id] = "extras"
    for agent_id in agent_index_payload["agent_probes"]:
        labels.setdefault(agent_id, "orchestrator")
    return labels


def agent_summary(activities):
    counts = collections.Counter((activity.get("agent_label") or "(unattributed)") for activity in activities)
    return sorted(({"label": label, "count": count} for label, count in counts.items()), key=lambda row: -row["count"])


def distinct_vulnerability_count(verdicts):
    """How many distinct vulnerabilities a run confirmed, clustering verdicts by title.

    A run records one verdict per (target x checklist item), so one vulnerability reached through two
    items counts twice in the raw total. Two titles join a cluster when they share two normalized
    tokens — the same normalisation the board keys a finding by, so the report and the board do not
    disagree about how many things a run found.
    """
    token_clusters = []
    for verdict in verdicts:
        if verdict.status != VerdictStatus.VULN:
            continue
        title_tokens = set(triage_mod.norm_title(verdict.item).split())
        if not title_tokens:
            token_clusters.append(title_tokens)
            continue
        matching_cluster = next((cluster for cluster in token_clusters if len(title_tokens & cluster) >= 2), None)
        if matching_cluster is not None:
            matching_cluster |= title_tokens
        else:
            token_clusters.append(title_tokens)
    return len(token_clusters)


def finding_report_href(reports_dir, program, run_id, item, target="", *, verdict_id="", verdict_rows=()):
    """Return the exact item's report, using target only when the item spans assets."""
    report_dir = report_tree.program_dir(reports_dir, program)
    if not os.path.isdir(report_dir):
        return ""
    if verdict_id or target:
        matches = [
            row
            for row in finding_sidecar_mod.for_result_identity(
                finding_sidecar_mod.for_run(reports_dir, run_id), item=item, target=target,
                verdict_id=verdict_id, verdict_rows=verdict_rows,
            )
            if os.path.isfile(os.path.join(report_dir, f"{row.base}.html"))
        ]
        if len(matches) == 1:
            return f"../../{program}/{matches[0].base}.html"
        if verdict_id:
            return ""
    slug = re.sub(r"[^a-z0-9]+", "-", (item or "").lower()).strip("-")[:60]
    for base_name in (
        f"{run_id}_{slug}",
        f"{run_id}_{slug}{report_tree.INCONCLUSIVE_SUFFIX}",
        f"_auto_{run_id}_{slug}",
    ):
        if os.path.exists(report_tree.finding_report(reports_dir, program, base_name)):
            return f"../../{program}/{base_name}.html"
    # The board owns the legacy filename classification shared by report readers.
    candidates = [
        filename
        for filename in sorted(os.listdir(report_dir))
        if filename.endswith(".html") and not triage_mod.ignored_report(filename)
    ]
    wanted_item = (item or "").strip()
    wanted_tokens = set(triage_mod.norm_title(item).split())
    best_overlap = 0
    best_filename = ""
    for filename in candidates:
        report_path = os.path.join(report_dir, filename)
        sidecar_title, _sidecar_severity, source_item = triage_mod.read_finding_sidecar(
            triage_mod.sidecar_path_for(report_path)
        )
        if wanted_item and source_item.strip() == wanted_item:
            return f"../../{program}/{filename}"
        title = sidecar_title or triage_mod.report_meta(report_path, filename)[0]
        overlap = len(wanted_tokens & set(triage_mod.norm_title(title).split()))
        if overlap > best_overlap:
            best_overlap = overlap
            best_filename = filename
    return f"../../{program}/{best_filename}" if best_overlap >= 3 else ""
