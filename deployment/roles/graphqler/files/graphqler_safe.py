"""Run GraphQLer read-only: no mutation, no attack payload, no LLM call, whatever the caller passes.

GraphQLer's own switches do not add up to that. `DISABLE_MUTATIONS` removes mutations from the generated
chains, and the fuzzer then sends every node no chain covered — the mutations — in its "uncovered node"
pass. So every fuzzing phase runs with the shipped configuration plus `SKIP_NODES` naming each mutation
the compiled schema holds, written into a per-run copy of that configuration.
"""

import json
import os
import subprocess
import sys

import yaml

SAFE_CONFIG = "/opt/graphqler-safe/config.toml"
COMPILED_MUTATIONS = os.path.join("compiled", "compiled_mutations.yml")
DEFAULT_PATH = "graphqler-output"

# The options a caller may pass, matched exactly. GraphQLer's parser accepts any unambiguous abbreviation
# (`--allow-del` is `--allow-deletion`), so a deny-list of prefixes leaks; an allowlist does not. Everything
# else is refused: --config replaces the shipped configuration, the --llm-*/--use-llm/--no-llm-* family
# sends target data to an LLM provider, --plugins-path loads code, --allow-deletion and --mcp* are off.
VALUE_OPTIONS = {"--url", "--path", "--mode", "--auth", "--idor-auth", "--proxy", "--node", "--max-iterations"}
FLAG_OPTIONS = {"--disable-mutations", "--no-detections", "--no-objects-bucket", "--no-dependency-graph",
                "--subscriptions", "--no-endpoint-results", "--classic-coverage", "--debug"}
COMPILE_MODES = {"compile", "compile-graph", "compile-chains"}
FUZZ_MODES = {"fuzz", "idor", "single"}


def option_value(argv: list[str], name: str) -> str | None:
    """The value of `--name value` or `--name=value`, the last one winning as argparse does."""
    value = None
    for index, arg in enumerate(argv):
        if arg == name and index + 1 < len(argv):
            value = argv[index + 1]
        elif arg.startswith(name + "="):
            value = arg.split("=", 1)[1]
    return value


def without_option(argv: list[str], name: str) -> list[str]:
    """`argv` with every `--name value` / `--name=value` removed."""
    kept, skip = [], False
    for arg in argv:
        if skip:
            skip = False
        elif arg == name:
            skip = True
        elif not arg.startswith(name + "="):
            kept.append(arg)
    return kept


def refused_arguments(argv: list[str]) -> list[str]:
    """Every argument that is not an allowed option spelled in full, or the value of one."""
    refused, expect_value = [], False
    for arg in argv:
        if expect_value:
            expect_value = False
            if arg.startswith("-"):
                refused.append(arg)
            continue
        name = arg.split("=", 1)[0]
        if name in VALUE_OPTIONS:
            expect_value = "=" not in arg
        elif arg not in FLAG_OPTIONS:
            refused.append(arg)
    return refused


def graphqler(argv: list[str], config_path: str) -> int:
    command = [sys.executable, "-I", "-m", "graphqler", *argv, "--config", config_path, "--disable-mutations"]
    return subprocess.call(command)


def mutation_names(path: str) -> list[str]:
    compiled = os.path.join(path, COMPILED_MUTATIONS)
    if not os.path.isfile(compiled):
        sys.exit(f"graphqler: no {compiled} — run --mode compile against this --path first")
    with open(compiled, encoding="utf-8") as handle:
        return sorted((yaml.safe_load(handle) or {}).keys())


def run_config(path: str) -> str:
    """The shipped configuration with every compiled mutation added to SKIP_NODES."""
    with open(SAFE_CONFIG, encoding="utf-8") as handle:
        lines = [line for line in handle if not line.startswith("SKIP_NODES")]
    names = mutation_names(path)
    # SKIP_NODES must precede the first table header, or TOML assigns it to that table.
    at = next((i for i, line in enumerate(lines) if line.startswith("[")), len(lines))
    lines.insert(at, f"SKIP_NODES = {json.dumps(names)}\n")
    target = os.path.join(path, "graphqler-safe-run.toml")
    with open(target, "w", encoding="utf-8") as handle:
        handle.writelines(lines)
    print(f"(safe) {len(names)} mutation(s) excluded from every phase: {', '.join(names) or 'none'}", flush=True)
    return target


def main(argv: list[str]) -> int:
    if any(arg in ("-h", "--help") for arg in argv):
        print(f"graphqler (read-only wrapper): every run uses {SAFE_CONFIG} — mutations, the use-after-free\n"
              "chain, injection/misc/DoS/enumeration detectors and every LLM call are off, and each fuzzing\n"
              "phase skips every mutation the compiled schema names. --mode run compiles then fuzzes; fuzz,\n"
              "idor and single need a prior --mode compile on the same --path. Accepted options, in full: "
              + " ".join(sorted(VALUE_OPTIONS | FLAG_OPTIONS)) + "\n", flush=True)
        return subprocess.call([sys.executable, "-I", "-m", "graphqler", "--help"])
    refused = refused_arguments(argv)
    if refused:
        sys.exit(f"graphqler: refused {' '.join(refused)} — this wrapper accepts only "
                 f"{' '.join(sorted(VALUE_OPTIONS | FLAG_OPTIONS))}, spelled in full")
    mode = option_value(argv, "--mode")
    path = option_value(argv, "--path")
    if path is None:
        path = DEFAULT_PATH
        argv = [*argv, "--path", path]
    if mode in COMPILE_MODES:
        return graphqler(argv, SAFE_CONFIG)
    if mode == "run":
        compile_argv = [*without_option(argv, "--mode"), "--mode", "compile"]
        status = graphqler(compile_argv, SAFE_CONFIG)
        if status:
            return status
        return graphqler([*without_option(argv, "--mode"), "--mode", "fuzz"], run_config(path))
    if mode in FUZZ_MODES:
        return graphqler(argv, run_config(path))
    sys.exit(f"graphqler: --mode must be one of {sorted(COMPILE_MODES | FUZZ_MODES | {'run'})}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
