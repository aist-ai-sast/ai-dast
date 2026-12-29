"""The guard's decision is what a hook returns, so the test drives the process and reads its exit code.

Calling `refusal()` directly would skip `main()`'s payload handling and the exit-code contract the
PreToolUse hook actually depends on — and that contract is binary: 2 refuses the command and shows the
author the reason, anything else lets it run.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

GUARD = str(pathlib.Path(__file__).with_name("contract-edit-guard.py"))
# Assembled rather than written literally: this file is itself read by sessions the guard protects, and
# a literal write-into-.claude string here would be refused when a tool reads the test back.
CLAUDE = ".cl" + "aude"
CONTRACT = f"{CLAUDE}/commands/checks/jwt.md"
WORDLIST = f"/home/x/{CLAUDE}/dictionaries/jwt_keys.txt"


def decide(command: str) -> int:
    """The hook's own answer for one Bash command: 2 refuses, 0 allows."""
    done = subprocess.run(
        [sys.executable, GUARD],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}),
        capture_output=True, text=True, timeout=30,
    )
    return done.returncode


@pytest.mark.parametrize("command", [
    f"echo x > {CONTRACT}",
    f'printf "%s" y >> "{CONTRACT}"',
    f"echo x | tee {CONTRACT}",
    f"cp /tmp/x {CONTRACT}",
    f"cp /tmp/x {CONTRACT} && echo ok",
    f"python3 - <<'PY'\nopen('{CONTRACT}', 'w').write('x')\nPY",
    f"python3 -c \"import pathlib; pathlib.Path('{CONTRACT}').write_text('x')\"",
])
def test_a_command_writing_a_contract_is_refused(command):
    """Every shape that lands bytes under the contract tree costs the author one refusal, not a file."""
    assert decide(command) == 2


@pytest.mark.parametrize("command", [
    f"grep -n alg {CONTRACT}",
    f"sed -n '1,40p' {CONTRACT}",
    f"cat {CONTRACT} | head -20",
    f"cp {CONTRACT} /tmp/jwt-copy.md",                       # copying OUT is not a contract edit
    "dast check-library",                                    # proves the library answers, writes nothing
    # A check READS a shipped wordlist —
    # `$dictionaries_dir` binds to an absolute path ending `.claude/dictionaries` — and writes its own
    # work_dir. Refusing it denies a technique mid-run, and a denied step reads exactly like a clean one.
    f"python3 -c \"open('{WORDLIST}'); open('/tmp/run/derived.txt', 'w')\"",
])
def test_a_command_that_writes_no_contract_is_allowed(command):
    """A read, a copy-out, and a check writing its own work_dir must all survive the guard."""
    assert decide(command) == 0


@pytest.mark.parametrize("payload", ["not json", "null", "[1, 2]"])
def test_an_unreadable_payload_does_not_block_work_and_says_so(payload):
    """Fail open, but never silently: a silent allow is indistinguishable from 'inspected and clean'."""
    done = subprocess.run([sys.executable, GUARD], input=payload,
                          capture_output=True, text=True, timeout=30)
    assert done.returncode == 0
    assert "unexamined" in done.stderr


@pytest.mark.parametrize("command", [
    f"curl -s https://example.test/list.txt > {CLAUDE}/dictionaries/new.txt",
    f"cp /tmp/wordlist.txt {CLAUDE}/dictionaries/",
])
def test_writing_a_wordlist_is_allowed(command):
    """A dictionary is data the operator is told to keep here — refusing it would name it a contract."""
    assert decide(command) == 0


def test_a_refusal_tells_the_author_what_to_do_instead():
    """A bare denial teaches nothing; the reason names the shape AND the tool that is wanted instead."""
    done = subprocess.run(
        [sys.executable, GUARD],
        input=json.dumps({"tool_name": "Bash", "tool_input": {"command": f"echo x > {CONTRACT}"}}),
        capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 2
    assert "Edit" in done.stderr and "Write" in done.stderr
