"""Compare declared and observed run contracts."""

from __future__ import annotations

from dataclasses import dataclass, field

_VALID_KINDS = {"gate", "command", "path", "flag", "policy", "artifact", "behavior"}
_VALID_STATUS = {"preserved", "weakened", "dropped"}
_FAILING_STATUS = {"weakened", "dropped"}


@dataclass
class ContractDiffResult:
    passed: bool
    regressions: list = field(default_factory=list)   # checks with a failing status
    unaccounted_ids: list = field(default_factory=list)  # OLD rule ids with no check
    unknown_check_ids: list = field(default_factory=list)  # checks referencing no OLD rule
    rule_count: int = 0

    def summary(self) -> str:
        if self.passed:
            return f"PASS — {self.rule_count} rules, all preserved"
        parts = []
        if self.regressions:
            parts.append(
                f"{len(self.regressions)} regression(s): "
                + ", ".join(f"{c['id']}={c['status']}" for c in self.regressions)
            )
        if self.unaccounted_ids:
            parts.append(f"{len(self.unaccounted_ids)} unaccounted rule(s): " + ", ".join(self.unaccounted_ids))
        if self.unknown_check_ids:
            parts.append(f"{len(self.unknown_check_ids)} unknown check id(s): " + ", ".join(self.unknown_check_ids))
        return "FAIL — " + "; ".join(parts)


class ContractDiffSchemaError(ValueError):
    """The verdict JSON is malformed — cannot be evaluated, so cannot pass."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractDiffSchemaError(message)


def validate_verdict(verdict) -> None:
    """Raise ContractDiffSchemaError if the agent's verdict is not well-formed."""
    _require(isinstance(verdict, dict), "verdict must be an object")
    inv = verdict.get("rule_inventory_old")
    checks = verdict.get("checks")
    _require(isinstance(inv, list), "rule_inventory_old must be a list")
    _require(isinstance(checks, list), "checks must be a list")
    _require(len(inv) > 0, "rule_inventory_old must not be empty")

    seen_ids = set()
    for rule in inv:
        _require(isinstance(rule, dict), "each inventory rule must be an object")
        rid = rule.get("id")
        _require(isinstance(rid, str) and rid != "", "each inventory rule needs a non-empty string id")
        _require(rid not in seen_ids, f"duplicate inventory rule id: {rid}")
        seen_ids.add(rid)
        _require(isinstance(rule.get("rule"), str) and rule["rule"] != "", f"rule {rid} needs rule text")
        _require(rule.get("kind") in _VALID_KINDS, f"rule {rid} has invalid kind {rule.get('kind')!r}")

    for check in checks:
        _require(isinstance(check, dict), "each check must be an object")
        cid = check.get("id")
        _require(isinstance(cid, str) and cid != "", "each check needs a non-empty string id")
        _require(check.get("status") in _VALID_STATUS, f"check {cid!r} has invalid status {check.get('status')!r}")


def evaluate(verdict) -> ContractDiffResult:
    """Validate and score a contract-diff verdict into a pass/fail result.

    Raises ContractDiffSchemaError on malformed input — a diff that cannot be read
    must never be treated as a pass.
    """
    validate_verdict(verdict)

    inventory_ids = [rule["id"] for rule in verdict["rule_inventory_old"]]
    inventory_set = set(inventory_ids)
    checks = verdict["checks"]

    checked_ids = set()
    regressions = []
    unknown_check_ids = []
    for check in checks:
        cid = check["id"]
        if cid not in inventory_set:
            unknown_check_ids.append(cid)
            continue
        checked_ids.add(cid)
        if check["status"] in _FAILING_STATUS:
            regressions.append(check)

    unaccounted_ids = [rid for rid in inventory_ids if rid not in checked_ids]

    passed = not regressions and not unaccounted_ids and not unknown_check_ids
    return ContractDiffResult(
        passed=passed,
        regressions=regressions,
        unaccounted_ids=unaccounted_ids,
        unknown_check_ids=unknown_check_ids,
        rule_count=len(inventory_ids),
    )
