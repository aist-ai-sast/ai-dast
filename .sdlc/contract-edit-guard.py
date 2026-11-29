#!/usr/bin/env python3
"""Refuse a Bash command that WRITES into `.claude/` — a contract is edited with Edit/Write, never a script.

`.sdlc/authoring-rules.md` and `.claude/commands/audit-check.md` both require a contract file to be read
by a person and changed through the file tools, so the operator sees each change as it lands. That is a
norm, and a norm loses to whatever is cheaper in the moment: a heredoc rewrites twelve lines in one call
and the justification is available every time, while the damage — a stale comment left behind, a loop
bypassing the helper the same edit introduced, a corrupted fence the verifying script called clean — is
found only by a later reader.

**This is a nudge at the cheap path, not a control.** It matches text in the command line, so anything
that hides the destination defeats it: a `cd` into the directory first, a path built in a variable, a
`patch`/`git apply`, a path assembled inside the interpreter. Do not describe it as enforcement and do
not rely on it to protect the contracts from a determined caller — its value is that the easy wrong way
now costs a refusal, so the right way is also the cheapest one.

Reads are untouched: `cat`, `sed -n`, `grep`, `head` and `wc` over `.claude/` all pass, because locating
a line you are about to read is the supported way to work. Only a write whose DESTINATION is under
`.claude/` is refused, and `.claude/dictionaries/` is exempt — a wordlist is data, not a contract.

Exit 0 allows. Exit 2 denies and the stderr text is what the model is told.
"""

from __future__ import annotations

import json
import re
import sys

#: Where the contracts live. A write landing under this prefix is what this guard exists to stop.
GUARDED = ".claude/"

#: Each pattern names one way a shell command writes to a destination, with the destination captured.
#: Written as (description, regex) so a refusal can say which shape it matched rather than only that
#: something matched — the next author then knows what to do instead.
WRITE_SHAPES: list[tuple[str, re.Pattern[str]]] = [
    ("a redirection into the file", re.compile(r">>?\s*(?P<dst>[\"']?[^\s\"'|;&)]+)")),
    ("tee writing the file", re.compile(r"\btee\s+(?:-a\s+)?(?P<dst>[\"']?[^\s\"'|;&)]+)")),
    ("an in-place sed", re.compile(r"\bsed\s+[^|;&]*-i\b[^|;&]*?(?P<dst>[^\s\"'|;&)]+)\s*$")),
    ("an in-place perl", re.compile(r"\bperl\s+[^|;&]*-i\b[^|;&]*?(?P<dst>[^\s\"'|;&)]+)\s*$")),
    ("cp/mv/install into the file", re.compile(
        r"\b(?:cp|mv|install|rsync)\s+[^|;&]*?\s(?P<dst>[^\s\"'|;&)]+)\s*(?:$|[;&|])")),
    ("truncate on the file", re.compile(r"\btruncate\s+[^|;&]*?(?P<dst>[^\s\"'|;&)]+)\s*$")),
]

#: A heredoc/interpreter opening a guarded path FOR WRITING. The guarded path and the write must be the
#: SAME expression: three uncorrelated tests (an interpreter anywhere, `.claude/` anywhere, a write
#: anywhere) refuse a block that merely READS a guarded path and writes elsewhere. That is not
#: hypothetical — `$dictionaries_dir` binds to an absolute path ending `.claude/dictionaries`, so a
#: check reading a wordlist and writing its own work_dir would be denied mid-run, and a denied step is
#: indistinguishable from one that found nothing.
INTERPRETER = re.compile(r"\b(?:python3?|ruby|perl|node)\b")
#: `open(<guarded path>, "w"|"a")` and the pathlib/shutil spellings whose DESTINATION is guarded.
#: Deliberately not an ever-growing alternation of every write verb: the durable answer to a missed
#: spelling is the Edit/Write rule itself, not another pattern here.
PY_WRITE = re.compile(
    r"open\s*\(\s*[^)]*?['\"][^'\"]*\.claude/[^'\"]*['\"]\s*,\s*['\"][wa]"
    r"|['\"][^'\"]*\.claude/[^'\"]*['\"]\s*\)?\s*\.\s*write_(?:text|bytes)\s*\("
    r"|\b(?:shutil\.)?(?:copyfile|copy2?|move)\s*\([^)]*['\"][^'\"]*\.claude/[^'\"]*['\"]\s*\)"
    r"|\bos\.replace\s*\([^)]*['\"][^'\"]*\.claude/[^'\"]*['\"]\s*\)")


#: Data, not contracts. CLAUDE.md directs the operator to keep customised wordlists here, and refusing
#: that write would tell the author "a file under .claude/ is an agent contract", which is false for it.
EXEMPT = (".claude/dictionaries/",)


def guarded(path: str) -> bool:
    """Whether this destination lands under the guarded prefix."""
    cleaned = path.strip("\"'")
    if any(part in cleaned for part in EXEMPT):
        return False
    return GUARDED in cleaned


def refusal(command: str) -> str:
    """The reason this command is refused, or "" when it may run."""
    for description, pattern in WRITE_SHAPES:
        for match in pattern.finditer(command):
            destination = match.group("dst")
            if guarded(destination):
                return (f"This Bash command writes to {destination.strip(chr(34) + chr(39))} through "
                        f"{description}.")
    if INTERPRETER.search(command) and PY_WRITE.search(command):
        return ("This Bash command runs an interpreter that opens a path under .claude/ for writing.")
    return ""


def main() -> int:
    # Fail OPEN, and say so. This guard enforces a norm; failing closed would refuse every Bash call in
    # every session the moment the payload shape changed. But a silent allow is indistinguishable from
    # "inspected and clean", so the one line on stderr is what tells a reader the command ran unexamined.
    try:
        payload = json.load(sys.stdin)
    except ValueError:                # JSONDecodeError is a ValueError; one clause covers both
        print("contract-edit-guard: unreadable payload, command allowed unexamined", file=sys.stderr)
        return 0
    if not isinstance(payload, dict):
        print("contract-edit-guard: payload is not an object, command allowed unexamined", file=sys.stderr)
        return 0
    command = str((payload.get("tool_input") or {}).get("command") or "")
    reason = refusal(command)
    if not reason:
        return 0
    print(
        f"REFUSED. {reason}\n"
        "A file under .claude/ is an agent contract: change it with the Edit or Write tool, one change "
        "per call, so the operator sees each edit as it lands. Reading it with the Read tool is the "
        "other half of the same rule — a script that produces a VERDICT about a contract (counting "
        "fences, pairing blocks, grepping for a rule) cannot establish the contract's semantic correctness.\n"
        "Reads still work: cat, sed -n, grep, head and wc over .claude/ are untouched, so locating the "
        "line you are about to read is unaffected.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
