#!/usr/bin/env python3
"""The routing invariants `scope.yaml`'s head declares, checked against the routing it holds.

0. Every tracked file routes to a part: a file matching no rule enters the system unreviewed.
1. A part tagged `sensitive` routes to `security`, `build-and-deploy` to `deploy`, `run-critical` to
   `regression`. A part may route to more than its tags require, never to less.
2. Every tag a part carries is in the declared `criticality_vocabulary`.
3. A part routed to `security` whose paths are markdown is one `.sdlc/reviewers/security.md`'s `D1` names:
   the base rubric excludes markdown and `D1` overrides it per path, so an unnamed path gets a security review
   that reports nothing. A path counts as named when a code span in `D1` is the path itself or a `<dir>/**`
   glob above it.
4. `units.md`'s definition list under its `criticality-enum` marker is the declared vocabulary.

Prints each violation and exits 1; exits 0 when there are none. Routing is read through the gate's own
loader, so this check and the gate cannot disagree about what `scope.yaml` says.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).absolute().parent.parent
RUBRIC = ROOT / ".sdlc" / "reviewers" / "security.md"
UNITS = ROOT / ".sdlc" / "architecture" / "units.md"
REQUIRED_REVIEWER = {"sensitive": "security", "build-and-deploy": "deploy", "run-critical": "regression"}
OVERRIDE_SECTION = "D1"
ENUM_MARKER = "criticality-enum"


def _gate():
    spec = importlib.util.spec_from_file_location("sdlc_gate", ROOT / ".sdlc" / "gate.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


#: A backticked token, and a list item that opens with one. These patterns are debt under `CR1`, to be replaced.
_CODE_SPAN = re.compile(r"`([^`\n]+)`")
_LEADING_SPAN = re.compile(r"^[-*+] +`([^`\n]+)`")


def override_paths(rubric: str) -> frozenset[str]:
    """Every inline code span under the rubric's `D1` heading, up to the next heading of the same level."""
    heading = re.search(rf"^(#+) +{re.escape(OVERRIDE_SECTION)}\b", rubric, re.MULTILINE)
    if heading is None:
        raise ValueError(f"{RUBRIC.relative_to(ROOT)} has no `{OVERRIDE_SECTION}` section")
    rest = rubric[heading.end():]
    # The section ends at the next heading no deeper than this one.
    end = re.search(rf"^#{{1,{len(heading.group(1))}}} ", rest, re.MULTILINE)
    return frozenset(_CODE_SPAN.findall(rest if end is None else rest[: end.start()]))


def units_vocabulary(units: str) -> frozenset[str]:
    """The leading code span of each item in the list directly after `units.md`'s `criticality-enum` marker."""
    marker = re.search(rf"^.*{re.escape(ENUM_MARKER)}.*$", units, re.MULTILINE)
    if marker is None:
        raise ValueError(f"{UNITS.relative_to(ROOT)} has no list under its `{ENUM_MARKER}` marker")
    values = set()
    for line in units[marker.end():].splitlines():
        item = _LEADING_SPAN.match(line)
        if item is not None:
            values.add(item.group(1))
        elif values and line.strip():
            break  # the list ended, and what follows is another section's
    if not values:
        raise ValueError(f"{UNITS.relative_to(ROOT)} has no list under its `{ENUM_MARKER}` marker")
    return frozenset(values)


def _named(path: str, named: frozenset[str]) -> bool:
    parts = path.split("/")
    return path in named or any("/".join(parts[:depth]) + "/**" in named for depth in range(1, len(parts)))


def tracked_files() -> list[str]:
    return subprocess.run(
        ["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True
    ).stdout.splitlines()


def violations(route, rules, vocabulary, named, defined, tracked) -> list[str]:
    found = [f"{path}: matches no rule in scope.yaml" for path in tracked if route(path, rules) is None]
    for rule in rules:
        for tag in rule.criticality:
            if tag not in vocabulary:
                found.append(f"{rule.part}: tag `{tag}` is not in scope.yaml's criticality_vocabulary")
            reviewer = REQUIRED_REVIEWER.get(tag)
            if reviewer and reviewer not in rule.reviewers:
                found.append(f"{rule.part}: tagged `{tag}` but does not route to `{reviewer}`")
        if "security" in rule.reviewers:
            for path in rule.paths:
                if path.endswith((".md", ".md**")) and not _named(path, named):
                    found.append(
                        f"{rule.part}: routes markdown `{path}` to security, and security.md's "
                        f"`{OVERRIDE_SECTION}` does not name it"
                    )
    if defined != frozenset(vocabulary):
        found.append(f"units.md defines criticality {sorted(defined)}, scope.yaml declares {sorted(vocabulary)}")
    return found


def main() -> int:
    gate = _gate()
    found = violations(
        gate.route,
        gate.load_rules(),
        gate.load_criticality_vocabulary(),
        override_paths(RUBRIC.read_text(encoding="utf-8")),
        units_vocabulary(UNITS.read_text(encoding="utf-8")),
        tracked_files(),
    )
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
