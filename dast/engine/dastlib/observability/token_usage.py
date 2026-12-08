"""What a run spent at the model, per phase, per agent type and per job.

Read per-call usage from registered transcripts, completed by the client's own account in the same transcript
for calls that leave no message there, and fall back to the one-shot terminal usage stored in the session
registry when no readable transcript exists. Attribution uses `work/sessions.json`, `work/jobs.json`,
`activity.jsonl` and `phase-timeline.jsonl`.
"""

import collections
import dataclasses
import datetime
import functools
import glob
import json
import os
import shlex

from pydantic import BaseModel, ConfigDict, Field, model_validator

from dastlib import kernel as kernel_mod, message_blocks, run_folder
from dastlib.domain import (
    plan_models as plan_models_mod,
    spend_models as spend_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.run import lifecycle as lifecycle_mod, session_registry as session_registry_mod

#: The four figures the platform reports per call; priced separately, so kept separate.
TOKEN_KINDS = ("input", "output", "cache_read", "cache_creation")
#: The `by_phase` bucket, and its name, for a call no phase timeline entry covers.
UNATTRIBUTED_PHASE = "unattributed"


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


@dataclasses.dataclass(frozen=True)
class TranscriptSpend:
    """What one transcript says a session spent."""

    calls: tuple[Call, ...]
    agent_type: str
    #: The session's spend up to its last client account, as that account states it, less its child agents' own
    #: calls; None when the client wrote no account.
    accounted: Call | None = None
    #: Calls written after that account, which it does not yet include.
    after_account: tuple[Call, ...] = ()

    def spend(self, *, exclusive: bool) -> list[Call]:
        """The calls a session is charged for. The account is authoritative where it can be used: per-call figures
        in a transcript can be partial — a compatible server's streamed usage may record no output there — while
        the account carries what the client was finally told, small-model and stopped requests included. It has no
        time of its own, so a session that drove several runs keeps its timed per-call figures."""
        if exclusive and self.accounted is not None:
            return [self.accounted, *self.after_account]
        return list(self.calls)


def _calls(path):
    """Reuse unchanged transcript reads; an append, replacement or rewrite of the transcript or of a child
    agent's transcript invalidates the sample."""
    files = (path, *child_transcripts(path))
    try:
        stats = tuple(os.stat(name) for name in files)
    except OSError:
        return TranscriptSpend((), "")
    return _read_calls(path, tuple(
        (stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size) for stat in stats))


def _message_calls(path):
    """One transcript's model calls in first-seen order, its agent type, and its last client account.

    A streamed response occupies several records under one message id, each with the usage known so
    far; the largest `output_tokens` among them is the final count. The account comes with how many calls
    had been written when it was.
    """
    by_id = {}
    agent_type = ""
    account, accounted = None, 0
    for record in _records(path):
        if record.get("type") == message_blocks.EventType.CLIENT_ACCOUNT:
            account, accounted = record.get("modelUsage"), len(by_id)
            continue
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
    return list(by_id.values()), agent_type, account, accounted


def child_transcripts(path):
    """The transcripts the platform wrote for this session's child agents, in sorted order."""
    return sorted(glob.glob(os.path.join(run_folder.subagents_dir(path), run_folder.SUBAGENT_TRANSCRIPT_GLOB)))


def _total(calls):
    return functools.reduce(lambda total, call: total.plus(call.usage), calls, session_registry_mod.SessionUsage())


@functools.lru_cache(maxsize=128)
def _read_calls(path, signature):
    """The model calls in one transcript, the agent type it ran as, and the client's account of the session.

    The account counts its child agents' calls too, and those are read from their own transcripts as sessions of
    their own; so their recorded calls are taken out of it. A child's call written after the account is taken out
    too, which can only undercount.
    """
    del signature
    calls, agent_type, account, accounted = _message_calls(path)
    if account is None:
        return TranscriptSpend(tuple(calls), agent_type)
    children = functools.reduce(lambda total, child: total.plus(_total(_message_calls(child)[0])),
                                child_transcripts(path), session_registry_mod.SessionUsage())
    own = session_registry_mod.SessionUsage.from_model_usage(account).beyond(children)
    before = calls[:accounted]
    return TranscriptSpend(tuple(calls), agent_type, accounted=Call(
        message_id="client-account", at=before[-1].at if before else 0.0,
        usage=own.model_copy(update={"calls": len(before)}),
    ), after_account=tuple(calls[accounted:]))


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


class AgentSpend(BaseModel):
    """One session's row of `agents`: who spent, stored flat beside the usage counts it spent."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    agent: str = ""
    agent_type: str = ""
    session_id: str = ""
    job_id: str = ""
    attempt: int = 0
    usage: session_registry_mod.SessionUsage = session_registry_mod.SessionUsage()

    @model_validator(mode="before")
    @classmethod
    def _counts_beside_labels(cls, value):
        value = value if isinstance(value, dict) else {}
        return {**value, "usage": session_registry_mod.SessionUsage.model_validate(value)}

    def to_payload(self):
        """The stored row: the labels, then the usage counts beside them."""
        return {
            "agent": self.agent,
            "agent_type": self.agent_type,
            "session_id": self.session_id,
            "job_id": self.job_id,
            "attempt": self.attempt,
            **self.usage.model_dump(mode="json"),
        }


class JobSpend(BaseModel):
    """One job's spend: the work it was, how many attempts it took, and what its settled and discarded ones cost.

    An attempt is one session the job ran; a session continued after a delegated experiment or for a
    correction is still that one attempt. `accepted` is the session the settled attempt ran in; `discarded`
    is every other one. A job that has not completed has no accepted attempt.
    """

    model_config = ConfigDict(frozen=True, extra="ignore")

    purpose: str = ""
    contract: str = ""
    phase: str = ""
    status: str = ""
    #: The check types its plan rows name, each once.
    checks: list[str] = Field(default_factory=list)
    attempts: int = 0
    #: The ledger's number for the attempt the job settled on; 0 when it has not completed.
    accepted_attempt: int = 0
    discarded_attempts: int = 0
    accepted: session_registry_mod.SessionUsage = session_registry_mod.SessionUsage()
    discarded: session_registry_mod.SessionUsage = session_registry_mod.SessionUsage()


def _job_spend(runs_dir, run_id, agents):
    """`job id -> JobSpend` for every job a session spent on, joined with the job ledger and the plan."""
    ledger = workflow_models_mod.JobLedger.model_validate(
        kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {}))
    jobs = {job.job_id: job for job in ledger.jobs}
    plan = plan_models_mod.CheckPlan.model_validate(
        kernel_mod.json_file_or_default(run_folder.check_plan_file(runs_dir, run_id), {}))
    skills = {row.id: row.skill for row in plan.all_rows() if row.skill}
    # One attempt is one session: a child agent's row and every claim that continued the session belong to
    # it, and the session served the latest attempt any of its rows records.
    sessions = {}
    for row in agents:
        if row.job_id:
            attempt, usage = sessions.get((row.job_id, row.session_id), (0, session_registry_mod.SessionUsage()))
            sessions[(row.job_id, row.session_id)] = (max(attempt, row.attempt), usage.plus(row.usage))
    spend = {}
    for (job_id, _session), (attempt, usage) in sessions.items():
        held = spend.get(job_id) or _unspent_job(jobs.get(job_id), skills)
        settled = bool(held.accepted_attempt) and attempt == held.accepted_attempt
        spend[job_id] = held.model_copy(update={"attempts": held.attempts + 1, **(
            {"accepted": held.accepted.plus(usage)} if settled else
            {"discarded": held.discarded.plus(usage), "discarded_attempts": held.discarded_attempts + 1}
        )})
    return spend


def _unspent_job(job, skills):
    """What the ledger says of one job, before any spend is added; a job the ledger lacks is described by none."""
    if job is None:
        return JobSpend()
    completed = job.status == workflow_models_mod.JobStatus.COMPLETED
    return JobSpend(
        purpose=str(job.purpose), contract=job.agent_contract, phase=job.phase, status=str(job.status),
        checks=list(dict.fromkeys(skills[plan_row] for plan_row in job.plan_rows if plan_row in skills)),
        accepted_attempt=job.attempt if completed else 0,
    )


class TokenUsageReport(BaseModel):
    """`token-usage.json` as a reader asks it: what `collect` measured and `write` stored."""

    model_config = ConfigDict(frozen=True, extra="ignore")

    run_id: str = ""
    sampled_at: str = ""
    total: session_registry_mod.SessionUsage = session_registry_mod.SessionUsage()
    #: Spend per phase the run was in, in the order the phases first spent.
    by_phase: dict[str, session_registry_mod.SessionUsage] = Field(default_factory=dict)
    #: Spend per kind of agent, in the order the kinds first spent.
    by_agent_type: dict[str, session_registry_mod.SessionUsage] = Field(default_factory=dict)
    agents: list[AgentSpend] = Field(default_factory=list)
    #: Spend per job the run's sessions worked, in the order the jobs first spent.
    by_job: dict[str, JobSpend] = Field(default_factory=dict)
    economy: spend_models_mod.RunEconomy = Field(default_factory=spend_models_mod.RunEconomy)

    @classmethod
    def of(cls, payload):
        """The report a stored payload states; anything but a mapping states no spend."""
        return cls.model_validate(payload if isinstance(payload, dict) else {})

    @staticmethod
    def phase_label(phase):
        """The name a `by_phase` key is published under."""
        return plan_models_mod.phase_name(phase) if phase != UNATTRIBUTED_PHASE else UNATTRIBUTED_PHASE

    def agents_of_type(self, agent_type):
        """How many sessions of one agent type spent."""
        return sum(1 for row in self.agents if row.agent_type == agent_type)

    def to_payload(self):
        """`token-usage.json`'s body: each bucket's counts with its phase name or its session count."""
        return {
            "run_id": self.run_id,
            "sampled_at": self.sampled_at,
            "total": self.total.model_dump(mode="json"),
            "by_phase": {
                phase: {**usage.model_dump(mode="json"), "name": self.phase_label(phase)}
                for phase, usage in self.by_phase.items()
            },
            "by_agent_type": {
                agent_type: {**usage.model_dump(mode="json"), "agents": self.agents_of_type(agent_type)}
                for agent_type, usage in self.by_agent_type.items()
            },
            "agents": [row.to_payload() for row in self.agents],
            "by_job": {job_id: spend.model_dump(mode="json") for job_id, spend in self.by_job.items()},
            "economy": self.economy.model_dump(by_alias=True, exclude_unset=True),
        }


def total_tokens(usage):
    """Every kind added together — the one figure that compares two steps at a glance."""
    return sum(getattr(usage, kind) for kind in TOKEN_KINDS)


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
    # Imported here: `check_publication` reaches `plan_mutations`, which imports this module.
    from dastlib.findings import check_publication

    checks = len(check_publication.projected_recorded_results(runs_dir, run_id).rows)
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


def collect(runs_dir, run_id, *, include_economy=True):
    """This run's spend as `total`, `by_phase`, `by_agent_type`, a per-agent list, and `economy`.

    A run with neither a readable transcript nor stored one-shot usage yields the same shape with zeros.
    `include_economy=False` skips tool-activity analysis for consumers asking only about model usage.
    """
    sampled_at = datetime.datetime.now(datetime.UTC).isoformat()
    nothing = session_registry_mod.SessionUsage()
    total, by_phase, by_agent_type, agents = nothing, {}, {}, []
    sources = tuple(
        row
        for row in session_registry_mod.records(runs_dir, run_id)
        if (os.path.isfile(str(row.transcript or "")) or bool(row.usage and row.usage.observed()))
    )
    if not sources:
        return TokenUsageReport(
            run_id=run_id,
            sampled_at=sampled_at,
            economy=economy(runs_dir, run_id, 0) if include_economy else spend_models_mod.RunEconomy(),
        )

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
            read = _calls(path)
            calls, stamped = read.spend(exclusive=exclusive), read.agent_type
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
        spent = nothing
        for call in calls:
            # A job/child transcript belongs wholly to one run. An attended orchestrator session may drive
            # more than one run, so only its activity-backed window is admitted.
            if not exclusive and not (window and window[0] <= call.at <= window[1]):
                continue
            spent = spent.plus(call.usage)
            total = total.plus(call.usage)
            phase = str(source.phase or "") or _phase_at(timeline, call.at) or UNATTRIBUTED_PHASE
            by_phase[phase] = by_phase.get(phase, nothing).plus(call.usage)
            kind = agent_type or "unknown"
            by_agent_type[kind] = by_agent_type.get(kind, nothing).plus(call.usage)
        if spent.calls:
            agents.append(AgentSpend.model_validate({
                "agent": agent_id,
                "agent_type": agent_type,
                "session_id": session_id,
                "job_id": str(source.job_id or ""),
                "attempt": int(source.attempt or 0),
                **spent.model_dump(),
            }))
    by_job = _job_spend(runs_dir, run_id, agents)
    agents.sort(key=lambda row: -row.usage.cache_read)
    return TokenUsageReport(
        run_id=run_id,
        sampled_at=sampled_at,
        total=total,
        by_phase=by_phase,
        by_agent_type=by_agent_type,
        agents=agents,
        by_job=by_job,
        economy=economy(runs_dir, run_id, total_tokens(total)) if include_economy else spend_models_mod.RunEconomy(),
    )


def closed_phase_summary(report, phase, *, at=""):
    """What `phase` cost, or `{}` when it spent nothing. `share_percent` is of the run so far.

    `at` identifies the transition that closed the phase. A reader publishes a record once and
    suppresses the same `at` afterwards: the record outlives its transition in the stored artifact,
    and every later read would otherwise re-announce a step that closed long ago.
    """
    usage = report.by_phase.get(str(phase))
    if usage is None or not usage.calls:
        return {}
    spent = total_tokens(usage)
    so_far = total_tokens(report.total)
    return {
        "phase": str(phase),
        "name": plan_models_mod.phase_name(phase),
        "at": str(at),
        "calls": usage.calls,
        "tokens": spent,
        "share_percent": round(100 * spent / so_far) if so_far else 0,
    }


def read(runs_dir, run_id):
    """Read the host-published usage artifact without opening host-only transcript paths."""
    payload = kernel_mod.json_file_or_default(run_folder.token_usage_file(runs_dir, run_id), {})
    report = TokenUsageReport.of(payload)
    return report if report.run_id == run_id else TokenUsageReport(run_id=run_id)


def write(runs_dir, run_id, *, closed_phase=None, closed_at="", include_economy=True):
    """Store this run's spend as `token-usage.json` and return the payload.

    `closed_phase` is the phase just left and `closed_at` the stamp of the transition that left it;
    together they become `last_closed_phase`, which a reader publishes once per `closed_at`.
    """
    collected = collect(runs_dir, run_id, include_economy=include_economy)
    path = run_folder.token_usage_file(runs_dir, run_id)
    try:

        def update(stored):
            previous = TokenUsageReport.of(stored)
            current = previous if previous.sampled_at > collected.sampled_at else collected
            payload = current.to_payload()
            if not include_economy:
                payload["economy"] = previous.economy.model_dump(by_alias=True, exclude_unset=True)
            if closed_phase is not None:
                payload["last_closed_phase"] = closed_phase_summary(current, closed_phase, at=closed_at)
            elif isinstance(stored, dict) and stored.get("last_closed_phase"):
                # A refresh must not discard a transition the gateway has yet to publish.
                payload["last_closed_phase"] = stored["last_closed_phase"]
            return payload

        payload = lifecycle_mod.mutate_json(runs_dir, run_id, path, {}, update)
    except OSError as exc:
        # A run another account owns still reports its figures; only the stored copy is lost.
        payload = collected.to_payload()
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
