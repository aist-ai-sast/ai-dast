#!/usr/bin/env python3
"""What an agent contract names, the engine must have — and what the entry-point inventory claims, the CLI.

A repository check rather than a test, by `CR6`: each of these reads the tree's own text — the contract
markdown under `.claude/`, the inventory page under `.sdlc/architecture/` — and asserts a property of it.
A pytest case of that shape pins wording rather than behaviour, so it belongs in `lint:repository` beside
`routing_invariants.py`.

What each catches, and what it costs when it stops being checked:

1. A contract points an agent at `artifacts/<name>.json` that the run inventory does not hold — the agent
   writes to, or waits on, an address no run produces.
2. A contract names `<scenario>:<gate>` that the scenario does not declare — a route that no longer exists.
3. A registered agent contract names a profile whose `.claude/agents/<profile>.md` is not shipped. The
   launch passes `--agent <profile>` and refuses only a blank one, so every job of that kind fails at
   launch while the suite stays green.
4. A scenario dispatches to a contract file this repository does not ship. Every agent a run spawns to
   probe an asset is handed that path and reads the scenario's own rules from it, so a renamed contract
   leaves the pairing right and every runner without the gates it adds.
5. `.sdlc/architecture/entry-points.md` lists a subcommand set, twice over, that the parser does not
   accept. The invocation reviewer works from that page: a contract naming a real subcommand the page
   omits reads as naming one that does not exist.

The markdown is matched, never parsed (`CR1`); `_ARTIFACT` carries the cost that rule names, matching an
address wherever in the path a contract starts spelling it.

Each check asserts it found something to judge, so a rename or a reformat that leaves a pattern matching
nothing reports clean having measured nothing.

Prints each violation and exits 1; exits 0 when there are none.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "dast" / "engine"))

#: The contract files an agent executes. `dast/runbooks/` and the target-owned runbooks are product
#: procedure rather than engine invocation, so they are not read here.
CONTRACT_DIRS = (ROOT / ".claude" / "agents", ROOT / ".claude" / "commands")
AGENTS_DIR = CONTRACT_DIRS[0]
INVENTORY = ROOT / ".sdlc" / "architecture" / "entry-points.md"

#: A backticked run-artifact address anywhere inside the span, including a project-relative prefix.
#: Both JSON and JSONL artifacts participate in contract address validation.
_ARTIFACT = re.compile(r"`[^`]*?(artifacts/[a-z0-9][a-z0-9./_-]*\.jsonl?)`")
_GATE = re.compile(r"`([a-z-]+):([a-z-]+)`")


def _corpus_contract(path: Path) -> bool:
    """Include compatibility links with the dependency that owns their content."""
    return path.resolve().is_relative_to(ROOT / ".claude" / "commands" / "checks")


def _contract_files(*, engine_only: bool = False):
    return sorted(path for directory in CONTRACT_DIRS for path in directory.rglob("*.md")
                  if not engine_only or not _corpus_contract(path))


def artifact_violations(contracts, inventory) -> list[str]:
    """Every run-artifact address a contract names that no run of this engine produces."""
    # A `dir` artifact is held under its trailing slash and the files inside it are not held at all, so
    # an address under one resolves by prefix rather than by membership.
    directories = tuple(name for name in inventory if name.endswith("/"))
    found: list[str] = []
    judged = 0
    for path in contracts:
        for named in _ARTIFACT.findall(path.read_text(encoding="utf-8")):
            judged += 1
            if named not in inventory and not named.startswith(directories):
                found.append(f"{path.relative_to(ROOT)}: names run artifact `{named}`, which the run "
                             "inventory does not hold")
    if not judged:
        found.append("no contract names an artifacts/*.json address; this check measured nothing")
    return found


def gate_violations(contracts, declared, scenario_types) -> list[str]:
    """Every `<scenario>:<gate>` a contract names that the scenario does not declare."""
    found: list[str] = []
    judged = 0
    for path in contracts:
        for scenario_type, gate in _GATE.findall(path.read_text(encoding="utf-8")):
            if scenario_type not in scenario_types:
                continue
            judged += 1
            if f"{scenario_type}:{gate}" not in declared:
                found.append(f"{path.relative_to(ROOT)}: names gate `{scenario_type}:{gate}`, which that "
                             "scenario does not declare")
    if not judged:
        found.append("no contract names a scenario gate; this check measured nothing")
    return found


def profile_violations(contracts_by_name, agents_dir: Path) -> list[str]:
    found = [
        f"agent contract {name} launches profile {contract.profile!r}, and "
        f"{(agents_dir / f'{contract.profile}.md').relative_to(ROOT)} is not in this repository"
        for name, contract in contracts_by_name.items()
        if not (agents_dir / f"{contract.profile}.md").is_file()
    ]
    if not contracts_by_name:
        found.append("no agent contract is registered; this check measured nothing")
    return found


def scenario_contract_violations(contract_by_scenario) -> list[str]:
    """Every scenario whose dispatch record names a contract file this repository does not ship.

    Each agent a run spawns to probe an asset is handed that path and reads the scenario's own rules
    from it, so a renamed contract leaves the pairing right and every runner without the gates it adds.
    """
    found = [
        f"scenario {scenario} dispatches to {path}, which is not in this repository"
        for scenario, path in contract_by_scenario.items()
        if not (ROOT / path).is_file()
    ]
    if not contract_by_scenario:
        found.append("no scenario declares a contract; this check measured nothing")
    return found


def inventory_violations(text: str, accepted: set[str]) -> list[str]:
    """The subcommand set and both counts the inventory publishes, against the parser's own.

    The count appears twice — once in the entry-point table, once above the list — and a reader trusting
    either has to be able to trust both.
    """
    page = INVENTORY.relative_to(ROOT)
    listed = re.search(r"\*\*(\d+) top-level:\*\* `([^`]*)`", text)
    tabled = re.search(r"\|\s*(\d+) top-level subcommands\s*\|", text)
    if not listed:
        return [f"{page} no longer states a top-level subcommand list"]
    if not tabled:
        return [f"{page}'s entry-point table no longer states a subcommand count"]
    declared = set(listed.group(2).split())
    found = []
    if declared != accepted:
        found.append(
            f"{page}: missing {sorted(accepted - declared)}, "
            f"absent from the parser {sorted(declared - accepted)}"
        )
    if not (int(listed.group(1)) == int(tabled.group(1)) == len(accepted)):
        found.append(
            f"{page}: states {listed.group(1)} and {tabled.group(1)} "
            f"subcommands; the parser accepts {len(accepted)}"
        )
    return found


def parser_subcommands() -> set[str]:
    """Every top-level name the CLI accepts, from the rows its parser is built out of."""
    from dastlib.cli import registry

    return {row.name for row in registry.subcommands()}


def main() -> int:
    from dastlib import dispatch, run_folder
    from dastlib.scenarios import registry as scenarios_registry
    from dastlib.workflow import agent_contracts

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-only", action="store_true",
                        help="Validate engine-owned contracts without the optional enterprise corpus")
    options = parser.parse_args()
    contracts = _contract_files(engine_only=options.engine_only)
    contract_by_scenario = {
        scenario: dispatch.for_scenario(scenario).scenario_contract
        for scenario in scenarios_registry.SCENARIOS
        if not options.engine_only or not _corpus_contract(ROOT / dispatch.for_scenario(scenario).scenario_contract)
    }
    found = (
        artifact_violations(contracts, {entry.name for entry in run_folder.RUN_ARTIFACTS})
        + gate_violations(
            contracts,
            set(scenarios_registry.canonical_gate_names()),
            set(scenarios_registry.SCENARIOS),
        )
        + profile_violations(agent_contracts.AGENT_CONTRACTS, AGENTS_DIR)
        + scenario_contract_violations(contract_by_scenario)
        + inventory_violations(INVENTORY.read_text(encoding="utf-8"), parser_subcommands())
    )
    for line in found:
        print(line)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
