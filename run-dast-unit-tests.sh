#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
image="${DAST_TEST_IMAGE:-python@sha256:f758b6ca6fd1a733d6d50584acca528421c0d86d260107ede3f14ba1928b1343}"
pip_version="26.2.1"

if [[ "${1:-}" == "--inside-container" ]]; then
    shift
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install \
        --quiet \
        --no-install-recommends \
        --yes \
        logrotate \
        systemd-standalone-tmpfiles
    python -m pip install --quiet --disable-pip-version-check "pip==${pip_version}"
    python -m pip install --quiet --disable-pip-version-check --requirement requirements-dev.txt
    ansible-galaxy collection install \
        --force \
        --requirements-file deployment/requirements.yml \
        --collections-path /tmp/collections
    export ANSIBLE_COLLECTIONS_PATH=/tmp/collections
    corpus_tests=""
    if [[ "$#" -eq 0 ]]; then
        # Both suites: `tests/integration` holds the only machine proof of some engine contracts, so
        # a default of `tests/unit` alone reports green while they are broken.
        set -- tests/unit tests/integration
        # A recursive checkout also runs the selected corpus's deterministic tests against this engine:
        # they hold the corpus to engine rules (e.g. the exclusion rule), and engine CI has no corpus.
        if [[ -d .claude/commands/checks/tests ]]; then
            corpus_tests=.claude/commands/checks/tests
        else
            echo "corpus tests not run: .claude/commands/checks/tests is absent" >&2
        fi
    fi
    # Distributed over the box's cores. `DAST_TEST_JOBS` names a worker count for a box where `auto` is
    # wrong; the distribution MODE is `pytest.ini`'s, so no invocation can drop it.
    if [[ -z "${corpus_tests}" ]]; then
        exec pytest -q -o cache_dir=/tmp/pytest-cache -n "${DAST_TEST_JOBS:-auto}" "$@"
    fi
    status=0
    interrupted=""
    trap 'interrupted=1' INT
    pytest -q -o cache_dir=/tmp/pytest-cache -n "${DAST_TEST_JOBS:-auto}" "$@" || status=$?
    # An interrupt (SIGINT reached this shell) stops here rather than starting the next suite. Not pytest's
    # exit code 2, which a collection error returns too and would silently drop the corpus suite.
    if [[ -n "${interrupted}" ]]; then
        echo "corpus tests not run: the engine suite was interrupted" >&2
        exit 130
    fi
    trap - INT
    # The corpus CI's command, plus the cache relocation the read-only mount needs: the engine's fixtures as
    # a plugin, model-driven evaluations left to their documented live environment.
    python -m pytest -q -o cache_dir=/tmp/pytest-cache -p tests.conftest -m 'not live_model' \
        "${corpus_tests}" || status=$?
    exit "${status}"
fi

# Keep the checkout read-only: the CI lane needs source and fixtures, while pytest's cache and every
# test-owned mutation belong in the container or pytest's temporary directory. The named pip cache
# avoids downloading unchanged wheels again without turning the developer's local Python into part of
# the verdict.
#
# `PYTHONPYCACHEPREFIX` rather than `PYTHONDONTWRITEBYTECODE`, which is what stood here: most of what
# this suite covers is reached by spawning `dast_engine.py`, and the image's interpreter is not the
# developer's, so the `__pycache__` beside the source carries the wrong magic tag. With writing
# disabled on a read-only tree, every spawn recompiled the whole engine and cached nothing. The prefix
# keeps the bytecode out of the checkout just as effectively and lets the second spawn reuse the
# first's compiled modules.
# `TINI_KILL_PROCESS_GROUP`: when the corpus suite follows the engine's, pytest is a child of the script's
# shell rather than the init's direct child, so the init signals the whole group or Ctrl-C reaches no pytest.
docker run --rm --init \
    --env TINI_KILL_PROCESS_GROUP=1 \
    --mount "type=bind,src=${project_root},dst=/workspace,readonly" \
    --mount "type=volume,src=dast-unit-pip-cache,dst=/root/.cache/pip" \
    --workdir /workspace \
    --env PYTHONPYCACHEPREFIX=/tmp/dast-pycache \
    --env PYTHONUNBUFFERED=1 \
    --env "DAST_TEST_JOBS=${DAST_TEST_JOBS:-auto}" \
    --env DEBIAN_FRONTEND=noninteractive \
    "${image}" \
    /workspace/run-dast-unit-tests.sh --inside-container "$@"
