#!/usr/bin/env python3
"""Execute canonical business evidence and report product state separately from toolchain health."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / ".sdlc" / "component-evidence.yaml"
PRODUCT_COMPONENTS = {
    "host-session",
    "gateway-stack",
    "triage-stack",
    "activity-logging",
    "findings-and-audit",
    "reporting",
    "persistence",
    "targets-and-config",
    "engine",
    "deployment",
    "agent-contracts",
    "check-library",
    "target-runbooks",
    "product-data",
}
DECLARED_STATES = {"working", "degraded", "failing", "unverified"}


def _load(path: Path) -> dict:
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("version") != 1:
        raise ValueError("component evidence must be a version 1 mapping")
    components = payload.get("components")
    if not isinstance(components, dict) or set(components) != PRODUCT_COMPONENTS:
        missing = sorted(PRODUCT_COMPONENTS - set(components or {}))
        extra = sorted(set(components or {}) - PRODUCT_COMPONENTS)
        raise ValueError(f"component inventory mismatch: missing={missing}, extra={extra}")
    for name, row in components.items():
        if not isinstance(row, dict) or row.get("state") not in DECLARED_STATES:
            raise ValueError(f"{name}: invalid declared state")
        if not str(row.get("outcome") or "").strip():
            raise ValueError(f"{name}: outcome is required")
        evidence = row.get("evidence") or []
        if row["state"] == "working" and not evidence:
            raise ValueError(f"{name}: working requires executable evidence")
        if row["state"] != "working" and not str(row.get("gap") or "").strip():
            raise ValueError(f"{name}: {row['state']} requires a visible gap")
        if not isinstance(evidence, list) or not all(isinstance(item, str) for item in evidence):
            raise ValueError(f"{name}: evidence must be a list of pytest node ids")
    return payload


def _execute(components: dict) -> list[dict]:
    results = []
    for name, declared in components.items():
        evidence = declared.get("evidence") or []
        result = {
            "component": name,
            "outcome": declared["outcome"],
            "declared_state": declared["state"],
            "evidence": evidence,
        }
        if declared["state"] != "working":
            result.update(state=declared["state"], gap=declared["gap"], exit_code=None)
        else:
            print(f"\n=== business component: {name} ===", flush=True)
            completed = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", *evidence],
                cwd=ROOT,
                check=False,
            )
            state = "working" if completed.returncode == 0 else "failing"
            result.update(state=state, exit_code=completed.returncode)
        results.append(result)
    return results


def _write_report(path: Path, results: list[dict]) -> dict:
    states = {row["component"]: row["state"] for row in results}
    product_state = "working" if all(state == "working" for state in states.values()) else (
        "failing" if "failing" in states.values() else "unverified"
    )
    report = {"version": 1, "product_state": product_state, "components": results}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--report", type=Path, default=ROOT / ".sdlc" / "work" / "component-verdict.json")
    args = parser.parse_args()
    try:
        payload = _load(args.manifest)
        report = _write_report(args.report, _execute(payload["components"]))
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"component verdict configuration error: {exc}", file=sys.stderr)
        return 1

    print("\nBusiness component verdict:")
    for row in report["components"]:
        suffix = f" — {row['gap']}" if row.get("gap") else ""
        print(f"  {row['component']}: {row['state']}{suffix}")
    print(f"Product: {report['product_state']}")
    if report["product_state"] == "working":
        return 0
    if report["product_state"] == "failing":
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
