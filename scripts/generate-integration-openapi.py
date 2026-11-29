#!/usr/bin/env python3
"""Generate the deterministic provider-owned integration OpenAPI artifact."""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import tempfile
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = REPOSITORY / "contracts" / "dast-integration.openapi.json"


def engine_pins(runtime: Path) -> dict[str, str]:
    """Every engine location this generator pins, as data so a test can assert on the resolution.

    Separate from `generate` because the property that matters — each location resolves where this
    generator intends rather than wherever the box points — is checkable without running the generator,
    which is what lets a test assert on every pin rather than only on the one whose absence happens to
    produce an observable write.
    """
    return {
        "DAST_PROJ": str(REPOSITORY),
        "DAST_INSTANCE_ROOT": str(runtime),
        "DAST_HIST": str(runtime),
        "DAST_DB": str(runtime / "history.db"),
        "DAST_REPORTS": str(runtime / "reports"),
        "DAST_OPERATOR_WORKSPACE": str(runtime / "operator-workspace"),
        "DAST_TARGETS_ROOT": str(runtime / "targets"),
        "DAST_ORG_CONFIG": str(REPOSITORY / "dast" / "config" / "org.yaml"),
    }


def generate(output: Path) -> Path:
    """Render the gateway's OpenAPI spec to `output`.

    A process entry point, not a reusable function: it mutates `os.environ` and `sys.path` for the rest
    of the process and the tree those variables point at is deleted when it returns. Call it from a
    subprocess, never in-process from a test that expects its own isolation to survive.

    Every engine location is pinned at a throwaway tree before `integration_gateway` is imported, and
    that is load-bearing rather than tidiness: the import calls `gateway.supervisor.reconcile_on_startup`,
    which for any run still marked `running` writes its resolved status back to the database. An
    unpinned location therefore means this generator writes into whatever runtime tree the box resolves
    to, which may be an active installation's state.

    `ORG_CONFIG` is pinned at the repository's own file so the artifact is a function of the checkout
    rather than of the machine, and `OPERATOR_WORKSPACE` at the throwaway tree for the same reason as
    the rest.
    """
    sys.path.insert(0, str(REPOSITORY / "dast" / "engine"))
    with tempfile.TemporaryDirectory(prefix="dast-openapi-") as temp_dir:
        runtime = Path(temp_dir)
        (runtime / "runs").mkdir()
        os.environ.update(engine_pins(runtime))
        integration_gateway = importlib.import_module("integration_gateway")

        artifact = json.dumps(integration_gateway.app.spec, indent=2, sort_keys=True) + "\n"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(artifact, encoding="utf-8")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="where to write the artifact (default: the committed contract)",
    )
    print(generate(parser.parse_args().output))


if __name__ == "__main__":
    main()
