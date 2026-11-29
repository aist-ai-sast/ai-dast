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
    if [[ "$#" -eq 0 ]]; then
        # Both suites: `tests/integration` holds the only machine proof of some engine contracts, so
        # a default of `tests/unit` alone reports green while they are broken.
        set -- tests/unit tests/integration
    fi
    # Distributed over the box's cores. `DAST_TEST_JOBS` names a worker count for a box where `auto` is
    # wrong; the distribution MODE is `pytest.ini`'s, so no invocation can drop it.
    exec pytest -q -o cache_dir=/tmp/pytest-cache -n "${DAST_TEST_JOBS:-auto}" "$@"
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
docker run --rm --init \
    --mount "type=bind,src=${project_root},dst=/workspace,readonly" \
    --mount "type=volume,src=dast-unit-pip-cache,dst=/root/.cache/pip" \
    --workdir /workspace \
    --env PYTHONPYCACHEPREFIX=/tmp/dast-pycache \
    --env PYTHONUNBUFFERED=1 \
    --env "DAST_TEST_JOBS=${DAST_TEST_JOBS:-auto}" \
    --env DEBIAN_FRONTEND=noninteractive \
    "${image}" \
    /workspace/run-dast-unit-tests.sh --inside-container "$@"
