"""What a run spent at the model, per phase and per agent type.

Read per-call usage from registered transcripts and fall back to the one-shot terminal usage stored in the
same session registry when no readable transcript exists. Attribution uses `work/sessions.json`,
`activity.jsonl` and `phase-timeline.jsonl`.
"""

import collections
import dataclasses
import datetime
import json
import os
import shlex

from dastlib import kernel as kernel_mod, message_blocks, run_folder
from dastlib.domain import plan_models as plan_models_mod, spend_models as spend_models_mod
from dastlib.run import lifecycle as lifecycle_mod, session_registry as session_registry_mod

#: The four figures the platform reports per call; priced separately, so kept separate.
TOKEN_KINDS = ("input", "output", "cache_read", "cache_creation")


def _epoch(stamp):
    """`stamp` as a unix timestamp, or None when it is missing or unparseable."""
    try:
        return datetime.datetime.fromisoformat(str(stamp).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _records(path):
    """Every JSON row in `path`, skipping any line the writer left truncated.

    An absent or unreadable artifact yields nothing: these are observability reads, and a missing
    transcript means no spend to attribute rather than a run that cannot be measured.
    """
    try:
        for row, _line in kernel_mod.jsonl_rows(path):
            if row is not None:
                yield row
    except OSError:
        return


@dataclasses.dataclass
class Call:
    """One model call identity and time around the canonical usage value."""

    message_id: str
    at: float
    usage: session_registry_mod.SessionUsage


def _calls(path):
    """The model calls in one transcript and the agent type it ran as, one call per message id.

    A streamed response occupies several records under one message id, each with the usage known so
    far; the largest `output_tokens` among them is the final count.
    """
    by_id = {}
    agent_type = ""
    for record in _records(path):
        if record.get("type") != message_blocks.EventType.ASSISTANT:
            continue
        agent_type = agent_type or str(record.get("attributionAgent") or "")
        message = record.get("message") or {}
        usage = message.get("usage") or {}
        if not usage:
            continue
        message_id = message.get("id") or ""
        output = usage.get("output_tokens", 0)
        seen = by_id.get(message_id)
        if seen is not None and output <= seen.usage.output:
            continue
        by_id[message_id] = Call(
            message_id=message_id,
            at=_epoch(record.get("timestamp")) or (seen.at if seen else 0.0),
            usage=session_registry_mod.SessionUsage.from_platform_response(usage, num_turns=1),
        )
    return list(by_id.values()), agent_type


def _agent_types(runs_dir, run_id):
    """`agent id -> agent type` for this run, and the run's time window inside the session."""
    types, first, last = {}, None, None
    for record in _records(run_folder.activity_log_file(runs_dir, run_id)):
        agent = record.get("agent") or ""
        if agent:
            # First type seen wins: a later record for the same agent may carry none.
            types[agent] = types.get(agent) or record.get("agent_type") or ""
        at = _epoch(record.get("ts"))
        if at is None:
            continue
        first = at if first is None else min(first, at)
        last = at if last is None else max(last, at)
    return types, first, last


def _phase_at(timeline, at):
    """The phase current at `at`, or "" when the run recorded no timeline covering it."""
    phase = ""
    for stamp, name in timeline:
        if stamp <= at:
            phase = name
        else:
            break
    return phase


def has_timeline(runs_dir, run_id):
    """Whether this run has recorded any phase transition yet."""
    return bool(_timeline(runs_dir, run_id))


def _timeline(runs_dir, run_id):
    """The run's phase transitions as `(epoch, phase)`, oldest first."""
    rows = []
    for record in _records(run_folder.phase_timeline_file(runs_dir, run_id)):
        at = _epoch(record.get("at"))
        if at is not None and record.get("phase"):
            rows.append((at, str(record["phase"])))
    return sorted(rows)


def _empty():
    return session_registry_mod.SessionUsage().model_dump(mode="json")


def _add(bucket, call):
    combined = session_registry_mod.SessionUsage.model_validate(bucket).plus(call.usage)
    bucket.update(combined.model_dump(mode="json"))


def total_tokens(bucket):
    """Every kind added together — the one figure that compares two steps at a glance."""
    return sum(int(bucket.get(kind, 0)) for kind in TOKEN_KINDS)


#: A shell loop that re-checks something until it appears: one of these words, and the whole of
#: `_WAIT_LOOP_BODY` with it. Every word is required, because each alone is ordinary — a `sleep` between two
#: probes is a courtesy to the target, and `while` appears in any python heredoc an agent writes.
_WAIT_KEYWORDS = frozenset({"until", "while", "for"})

#: What makes it a shell loop that pauses, in the order a shell requires: the body opens, it sleeps, the
#: body closes. Order matters — the same words in any arrangement occur in prose an agent writes.
_WAIT_LOOP_BODY = ("do", "sleep", "done")


def _waits(words):
    """Whether these words are a loop that sleeps: a loop keyword, then `do … sleep … done` in that order."""
    after = next((index for index, word in enumerate(words) if word in _WAIT_KEYWORDS), None)
    for word in _WAIT_LOOP_BODY:
        if after is None:
            return False
        after = next((index for index, found in enumerate(words) if found == word and index > after), None)
    return after is not None


#: Reading a file by hand. Paired with an artifact path below; either alone says nothing.
_READERS = frozenset(
    {
        "cat",
        "grep",
        "head",
        "tail",
        "sed",
        "awk",
        "wc",
        "ls",
        "find",
        "jq",
        "sqlite3",
        "python",
        "python3",
    }
)


#: Characters no path holds, which sit against one in the code that reads it: a one-liner reads an artifact
#: as `open('check_results.json')`, where the shell sees a single word.
_PATH_BREAKS = str.maketrans({character: " " for character in "'\"()[]{},;:|&=<>`"})


def _words(command):
    """`command` as the names it mentions — shell words, each split again where a path cannot continue.

    Falls back to whitespace when the line will not lex: an agent's command is arbitrary text and a
    half-quoted heredoc is ordinary, so a lexer error costs this line's precision, never the whole scan.
    """
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        lexed = list(lexer)
    except ValueError:
        lexed = command.split()
    return [piece for word in lexed for piece in word.translate(_PATH_BREAKS).split()]


def _own_artifacts():
    """The artifacts it is a defect to parse by hand — the ones a query already answers for.

    `run_folder` owns that list. An artifact a contract tells an agent to open — the resolved target, the
    run state — is not counted, because reading it is what the contract asks for; and a scenario's own files
    are the scenario's to name.
    """
    return run_folder.content_query_basenames()


#: The two populations under `.claude/` that ARE the reader's own system prompt: an agent's contract, and the
#: orchestrator's. Opening one puts a second copy of what the reader already holds into its context, so this
#: is the read a spawn line could have replaced — and the only one, which is why the test is an allowlist.
#:
#: Everything else under `.claude/` is work the doctrine mandates and a spawn cannot carry: a scenario
#: contract and a phase file are handed out BY path precisely because the agent needs them whole, and the
#: report format is what a writer applies. A counter that charged those would go up when an agent obeys
#: its contract and down when it skips it, which is the one thing a cost figure must never do.
#:
#: A check skill is the borderline one and stays uncharged: the spawn line does carry it now, expanded,
#: so opening the file is a second copy — but a job performed in an attended session invokes the same
#: skill itself, and charging that would count obeying the contract as waste.
_OWN_CONTRACT_MARKERS = (".claude/agents/", ".claude/commands/monthly-dast.md")


def _contract_read(word):
    """Whether this shell word names a file that is already the reader's own system prompt."""
    return word.endswith(".md") and any(marker in word for marker in _OWN_CONTRACT_MARKERS)


def economy(runs_dir, run_id, spent):
    """This run's `RunEconomy`: what one check cost, and the overheads that inflate it.

    Joined here rather than in each reader: four surfaces publish this record, and a figure each of them
    derives separately is four chances to disagree.

    Both read counters see shell commands only, because `activity.jsonl` is written by the `Bash` hook: a
    contract opened with the `Read` tool is real overhead this undercounts. Stated rather than corrected,
    so a reader compares runs on it and does not mistake it for the whole.

    `tokens` is carried beside `tokens_per_check` because the two inputs come from different artifacts —
    the checks from `check_results.json`, the spend from the transcript. A run whose transcript could not be
    read has checks and no spend, and without `tokens` a reader cannot tell that from a run that cost
    nothing; both would publish `0 tokens/check`.
    """
    rows = kernel_mod.jload(run_folder.check_results_file(runs_dir, run_id), []) or []
    checks = len(rows) if isinstance(rows, list) else 0
    waits = 0
    commands = 0
    artifact_reads = collections.Counter()
    contract_reads = collections.Counter()
    artifacts = _own_artifacts()
    for record in _records(run_folder.activity_log_file(runs_dir, run_id)):
        command = record.get("command") or ""
        if not command:
            continue
        commands += 1
        words = _words(command)
        if _waits(words):
            waits += 1
            continue
        words = set(words)
        if not words & _READERS:
            continue
        # Matched as a whole word: a path that merely contains the name — a copy, a backup, a longer
        # filename — is not a read of the artifact itself.
        for word in words:
            basename = os.path.basename(word)
            if basename in artifacts:
                artifact_reads[basename] += 1
            elif _contract_read(word):
                contract_reads[basename] += 1
    return spend_models_mod.RunEconomy(
        checks=checks,
        tokens=spent,
        tokens_per_check=round(spent / checks) if checks and spent else 0,
        commands=commands,
        waits=waits,
        artifact_reads=sum(artifact_reads.values()),
        by_artifact=[
            spend_models_mod.ArtifactRead(artifact=name, reads=count) for name, count in artifact_reads.most_common()
        ],
        contract_reads=sum(contract_reads.values()),
        by_contract=[
            spend_models_mod.ArtifactRead(artifact=name, reads=count) for name, count in contract_reads.most_common()
        ],
    )


def collect(runs_dir, run_id):
    """This run's spend as `total`, `by_phase`, `by_agent_type`, a per-agent list, and `economy`.

    A run with neither a readable transcript nor stored one-shot usage yields the same shape with zeros.
    """
    payload = {
        "run_id": run_id,
        "total": _empty(),
        "by_phase": {},
        "by_agent_type": {},
        "agents": [],
    }
    sources = tuple(
        row
        for row in session_registry_mod.records(runs_dir, run_id)
        if (os.path.isfile(str(row.transcript or "")) or bool(row.usage and row.usage.observed()))
    )
    if not sources:
        payload["economy"] = economy(runs_dir, run_id, 0).model_dump(by_alias=True, exclude_unset=True)
        return payload

    types, first, last = _agent_types(runs_dir, run_id)
    timeline = _timeline(runs_dir, run_id)
    window = (first - 900, last + 900) if first is not None and last is not None else None

    seen_transcripts = set()
    for source in sources:
        path = str(source.transcript or "")
        session_id = str(source.session_id or "")
        recorded_agent = str(source.agent_id or "")
        agent_id = recorded_agent or f"session:{session_id}"
        exclusive = bool(source.job_id or recorded_agent)
        if path and os.path.isfile(path) and path not in seen_transcripts:
            calls, stamped = _calls(path)
            seen_transcripts.add(path)
        else:
            calls, stamped = [], ""
        stored_usage = source.usage or session_registry_mod.SessionUsage()
        if not calls and stored_usage.observed():
            calls = [
                Call(
                    message_id=f"session:{session_id}",
                    at=_epoch(source.updated_at) or 0.0,
                    usage=stored_usage,
                )
            ]
        agent_type = (
            stamped
            or str(source.agent_type or "")
            or types.get(recorded_agent)
            or ("unattributed-job" if source.job_id else "orchestrator")
        )
        bucket = _empty()
        for call in calls:
            # A job/child transcript belongs wholly to one run. An attended orchestrator session may drive
            # more than one run, so only its activity-backed window is admitted.
            if not exclusive and not (window and window[0] <= call.at <= window[1]):
                continue
            _add(bucket, call)
            _add(payload["total"], call)
            phase = str(source.phase or "") or _phase_at(timeline, call.at)
            _add(payload["by_phase"].setdefault(phase or "unattributed", _empty()), call)
            _add(payload["by_agent_type"].setdefault(agent_type or "unknown", _empty()), call)
        if bucket["calls"]:
            payload["agents"].append(
                {
                    "agent": agent_id,
                    "agent_type": agent_type,
                    "session_id": session_id,
                    "job_id": str(source.job_id or ""),
                    "attempt": int(source.attempt or 0),
                    **bucket,
                }
            )
    payload["agents"].sort(key=lambda row: -row["cache_read"])
    payload["economy"] = economy(runs_dir, run_id, total_tokens(payload["total"])).model_dump(
        by_alias=True, exclude_unset=True
    )
    for phase, bucket in payload["by_phase"].items():
        bucket["name"] = plan_models_mod.phase_name(phase) if phase != "unattributed" else "unattributed"
    for agent_type, bucket in payload["by_agent_type"].items():
        bucket["agents"] = sum(1 for row in payload["agents"] if row["agent_type"] == agent_type)
    return payload


def closed_phase_summary(payload, phase, *, at=""):
    """What `phase` cost, or `{}` when it spent nothing. `share_percent` is of the run so far.

    `at` identifies the transition that closed the phase. A reader publishes a record once and
    suppresses the same `at` afterwards: the record outlives its transition in the stored artifact,
    and every later read would otherwise re-announce a step that closed long ago.
    """
    bucket = (payload.get("by_phase") or {}).get(str(phase))
    if not isinstance(bucket, dict) or not bucket.get("calls"):
        return {}
    spent = total_tokens(bucket)
    so_far = total_tokens(payload.get("total") or {})
    return {
        "phase": str(phase),
        "name": plan_models_mod.phase_name(phase),
        "at": str(at),
        "calls": int(bucket["calls"]),
        "tokens": spent,
        "share_percent": round(100 * spent / so_far) if so_far else 0,
    }


def write(runs_dir, run_id, *, closed_phase=None, closed_at=""):
    """Store this run's spend as `token-usage.json` and return the payload.

    `closed_phase` is the phase just left and `closed_at` the stamp of the transition that left it;
    together they become `last_closed_phase`, which a reader publishes once per `closed_at`.
    """
    collected = collect(runs_dir, run_id)
    path = run_folder.token_usage_file(runs_dir, run_id)
    try:

        def update(stored):
            payload = dict(collected)
            if closed_phase is not None:
                payload["last_closed_phase"] = closed_phase_summary(payload, closed_phase, at=closed_at)
            elif isinstance(stored, dict) and stored.get("last_closed_phase"):
                # A refresh must not discard a transition the gateway has yet to publish.
                payload["last_closed_phase"] = stored["last_closed_phase"]
            return payload

        payload = lifecycle_mod.mutate_json(runs_dir, run_id, path, {}, update)
    except OSError as exc:
        # A run another account owns still reports its figures; only the stored copy is lost.
        payload = dict(collected)
        payload["stored"] = f"not written: {exc.strerror or exc}"
    return payload


def record_phase(runs_dir, run_id, phase):
    """Append a phase transition and return its stamp, or "" when it could not be written.

    Append-only: `run-state.json` keeps only the current phase. Offset-aware because transcript
    stamps are UTC, and sub-second because this stamp bounds an interval — two transitions in one
    second would put every call between them on the second phase.
    """
    if not phase:
        return ""
    path = run_folder.phase_timeline_file(runs_dir, run_id)
    stamp = datetime.datetime.now().astimezone().isoformat(timespec="milliseconds")
    row = {"at": stamp, "phase": str(phase)}
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a") as handle:
            handle.write(json.dumps(row) + "\n")
    except OSError as exc:
        # A missing row does not cost one label: `_phase_at` attributes every call up to the NEXT
        # row, so the whole phase folds into its predecessor. Reported rather than raised, because
        # failing here would cost the state change the caller came for.
        print(f"phase transition not recorded: {exc.strerror or exc}")
        return ""
    return stamp
