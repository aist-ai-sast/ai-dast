#!/usr/bin/env python3
"""Typed, side-effect-free validation for the DAST gateway deployment config."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml
from gateway_config import (
    _OPTIONAL_FIELDS,
    _REQUIRED_FIELDS,
    DEFAULT_AUTONOMOUS_POLICY,
    DeploymentConfigError,
    GatewayDeploymentConfig,
    TLSMode,
)

__all__ = [
    "DEFAULT_AUTONOMOUS_POLICY",
    "DeploymentConfigError",
    "GatewayDeploymentConfig",
    "TLSMode",
    "_OPTIONAL_FIELDS",
    "_REQUIRED_FIELDS",
    "main",
]

# Preserve the public module identity used by existing imports and serialized references.
DeploymentConfigError.__module__ = __name__
GatewayDeploymentConfig.__module__ = __name__
TLSMode.__module__ = __name__


def _validate_command(args: argparse.Namespace) -> int:
    try:
        payload = yaml.safe_load(args.config.read_text(encoding="utf-8"))
        addresses = set(json.loads(args.available_addresses_json)) if args.available_addresses_json else None
        interfaces = set(json.loads(args.available_interfaces_json)) if args.available_interfaces_json else None
        GatewayDeploymentConfig.from_mapping(
            payload,
            available_addresses=addresses,
            available_interfaces=interfaces,
        )
    except (DeploymentConfigError, OSError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"ERROR: invalid DAST deployment config: {error}")
        return 2
    return 0


def _init_command(args: argparse.Namespace) -> int:
    # Imported here so `validate` -- the path the deployment wrapper runs on every deploy --
    # keeps working even if the interactive helper is unavailable in a stripped image.
    import deployment_prompts  # noqa: PLC0415

    try:
        previous = yaml.safe_load(args.previous.read_text(encoding="utf-8")) if args.previous else None
        answers = deployment_prompts.run_interactive_session(
            ask=input,
            emit=lambda message: print(message),
            facts=deployment_prompts.load_facts(args.facts),
            repository_root=args.repository_root,
            previous=previous,
        )
        deployment_prompts.write_config(answers, args.output)
    except deployment_prompts.DeploymentPromptAborted as error:
        print(f"ERROR: {error}")
        return 3
    except (DeploymentConfigError, OSError, json.JSONDecodeError, yaml.YAMLError) as error:
        print(f"ERROR: could not compose a DAST deployment config: {error}")
        return 2
    except (EOFError, KeyboardInterrupt):
        print("\nERROR: interactive session ended before the config was complete")
        return 3
    print(f"Wrote a validated deployment config to {args.output}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command")

    validate = subcommands.add_parser("validate", help="check an existing deployment config")
    validate.add_argument("--config", required=True, type=Path)
    validate.add_argument("--available-addresses-json")
    validate.add_argument("--available-interfaces-json")
    validate.set_defaults(handler=_validate_command)

    init = subcommands.add_parser("init", help="compose a deployment config interactively")
    init.add_argument("--output", required=True, type=Path)
    init.add_argument("--previous", type=Path, help="reuse an existing config as the defaults")
    init.add_argument("--facts", type=Path, help="JSON facts collected from the target host")
    init.add_argument("--repository-root", type=Path, default=Path.cwd())
    init.set_defaults(handler=_init_command)

    # Without a subcommand this stays the validator it has always been, so the deployment
    # wrapper and the role keep calling it unchanged.
    if argv is None:
        argv = sys.argv[1:]
    if not argv or argv[0].startswith("-"):
        argv = ["validate", *argv]
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
