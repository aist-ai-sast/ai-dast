"""What one check cost a run, and the shell habits that inflate it, read from the recorded commands."""

import collections
import os
import shlex

from dastlib import kernel, run_folder
from dastlib.domain import spend_models as spend_models_mod
from dastlib.findings import check_publication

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
    checks = len(check_publication.projected_recorded_results(runs_dir, run_id).rows)
    waits = 0
    commands = 0
    artifact_reads = collections.Counter()
    contract_reads = collections.Counter()
    artifacts = _own_artifacts()
    for record in kernel.readable_jsonl_rows(run_folder.activity_log_file(runs_dir, run_id)):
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
