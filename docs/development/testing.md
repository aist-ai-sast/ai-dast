# Container tests

Run the ordinary unit and integration suites with `./run-dast-unit-tests.sh`.
Tests that need an external model or Docker executor report a skip when their
explicit configuration is absent. Those skips do not establish release readiness
for onboarding, builds or authenticated coverage.

## GitHub Actions

`.github/workflows/ci.yml` runs the ordinary engine unit and integration suites on
push to `main` and on pull requests, together with Ruff, dependency analysis,
Python compilation, Ansible lint, repository/contract checks, review-tooling tests,
business-component evidence and CLI smoke tests. It never checks out the private
corpus or receives credentials for it. Engine tests use public inputs from
`tests/fixtures/skills` with the production catalog, planner and execution owners;
these inputs contain no assessment methodology.

The private corpus repository owns its compatibility workflow and tests that
execute real check methodologies. Its token, source and logs stay in that private
repository. Its workflow validates compatibility against the public engine and
records both revisions. Live methodology evaluation uses the Ollama environment
below; it is a separate acceptance run, not part of the ordinary hosted CI jobs.

The business-component command's exit code 2 remains a visible warning with its
JSON report, while test failures remain blocking. Optional Docker/model tests
require the environments below; their skips do not certify those capabilities.

## Deployment in an isolated Kali host

Use a native x64 Linux Docker host for the systemd deployment lane. Build and start
the disposable host from the reviewed checkout:

```sh
docker build --platform linux/amd64 --target deployment-host \
  -f tests/containers/Dockerfile -t dast-tests:deployment-host .
docker compose -f tests/containers/compose.deployment.yaml up -d
docker compose -f tests/containers/compose.deployment.yaml exec host systemctl is-system-running
docker compose -f tests/containers/compose.deployment.yaml exec host docker info
```

This fixture has its own systemd, Docker daemon, network and volumes. Do not mount
the outer Docker socket or a production checkout into it. Its extra capabilities
allow nested containers and systemd mounts; `SYS_PTRACE` lets the nested daemon
open network namespace handles for containers running as another UID. These are
fixture permissions, not changes to the product's research or recipe boundaries.
The CPU and RAM bounds apply to this disposable host, not model context capacity.

An Ubuntu outer host can additionally restrict unprivileged user namespaces even
for an unconfined container. Its documented [per-profile userns permission](https://documentation.ubuntu.com/release-notes/24.04/#unprivileged-user-namespace-restrictions)
can be scoped to this fixture. Load `tests/containers/deployment.apparmor` with
`sudo apparmor_parser --add`, then set
`DAST_DEPLOYMENT_APPARMOR=dast-deployment-acceptance` for its Compose commands.
This profile has no executable-path attachment and is selected only for the fixture;
do not change the host-wide namespace restriction or another application's profile.
After stopping the fixture, unload it with `sudo apparmor_parser --remove` using the
same file. A Kali host without this Ubuntu restriction needs no additional profile.

Copy the reviewed engine into `/home/dast-test-runner/engine` inside the fixture,
and create the instance and external credential directory beside it. Supply the
runner's normal model configuration and authentication through the existing backend
mechanism. Keep them outside the engine checkout. For release/rollback acceptance,
use local fixture commits: the ordinary deploy entry point requires a clean revision.

Follow [deployment prerequisites and commands](../../deployment/README.md) inside
the container, as `dast-test-runner`. Its passwordless sudo exists only in this
fixture. Use the inner daemon's bridge address for SSH-to-self and gateway binding,
and `deployment/deploy setup-ssh` for the ephemeral SSH identity. Perform provision,
release and rollback through `deployment/deploy`, including its refusal checks.
Verify both systemd workers, authenticated gateway access and retained instance,
target, conversation and run state; a started container alone is not a pass.

`docker compose -f tests/containers/compose.deployment.yaml down` stops only this
fixture. Its named volumes retain the runner's authentication and acceptance state;
remove those fixture volumes with `down --volumes` after collecting private evidence.
Do not publish a fixture image or volume containing authentication or instance data.

## Container preparation and application access

The OCI lane uses the same Kali test image with the pinned official Docker CLI
and Buildx plugin. A controller container has daemon access; its recipe containers
have only their selected inputs, output directory and task-scoped credential transfer.
Use an isolated directory at the same absolute path on the controller and Docker
host so the real bind mounts resolve identically:

```sh
mkdir -p .sdlc/work
export DAST_PREPARATION_WORKDIR="$(mktemp -d "$PWD/.sdlc/work/preparation.XXXXXX")"
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml build tests
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml pull application-image
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml run --rm --no-deps tests
```

This override does not start Ollama or download model weights. It exercises real
Dockerfile builds, credential capture and recovery, separate gateway/worker UIDs,
and target publication visible to a running gateway. The application case starts
the pinned [OWASP Juice Shop](https://github.com/juice-shop/juice-shop/releases/tag/v20.4.0)
on its own internal Docker network without publishing ports. It registers an account,
checks the customer identity and populated basket, and logs in again from a fresh
recipe using the external credential file. Anonymous `whoami` and a wrong password
are negative controls. The test recipe is explicit: this case verifies execution
and credential handoff, not model research or temporary-mail delivery.

Keep the shared directory outside `/tmp` when also running live-model cases. The
ordinary session namespace replaces `/tmp`; placing the test instance there hides
its project, prompts and source inputs from the real CLI. The controller user must
be able to write the shared directory.

The run lifecycle case publishes a target bundle, bootstraps an ordinary run and
uses its existing delegated-operation/result acceptance path for account provisioning,
fixture preparation, consumption and cleanup. It loses the driver after a fixture
write and verifies that recovery adopts the completed operation without repeating
the write. Closing removes only the run-owned item, including after a stop request.
The recipe comes from an existing target's retained dependency setup tree. Its
original helper is changed after publication; the real container still registers,
prepares, consumes and cleans up using the approved helper from the target bundle.
These are bounded lifecycle checks; they do not execute a security scan.

The source-build case uses the ordinary snapshot and delegated-operation path. It
changes the application's working copy, a second independent library repository
and the application's submodule after the snapshot,
then builds and executes a package in a real container. The result must come from
the recorded commits; untracked credential files and Git metadata must not enter
the build. Export uses GitPython's commit/submodule objects and the same archive
extraction owner as uploaded onboarding sources.

The archive case builds and executes a package through the same run operation
without a Git checkout. Its onboarding handoff test publishes an attached ZIP,
removes the intake copy, and starts a fresh source-driven run: snapshot identities
and source-reading jobs must still use the approved bytes, including after another
job modifies its own tree. The live-model dialogue case also has an archive variant:
the model reads application metadata from the ZIP and proposes a durable source
binding without inventing a Git repository or commit.

The onboarding worker's existing-source handoff case covers one and two independent
real checkouts, investigates their existing locations without per-task grants,
and publishes the approved target. It then bootstraps a fresh ordinary
run and checks that its source snapshot resolves the same checkouts after research
scratch has been removed. Dirty files remain visible to host research, stay untouched, and never enter the
target bundle. This case uses a deterministic research response to
test the engine handoff; the live-model lane below tests model behavior separately.

The lane removes its application, network and operation containers on completion.
It also checks retirement of successful and failed BuildKit records and recovery
after completion was saved but temporary data had not yet been removed.
JUnit and operation evidence remain in `DAST_PREPARATION_WORKDIR`; the directory
also contains synthetic test credentials, so keep it private. BuildKit cache and
the pinned test images remain available for subsequent runs.

## Session boundary and prepared services on real processes

The cases that start real namespaces skip where `bwrap` or `tmux` is missing, and the default unit lane has
neither. Run them before a release that changes the session boundary, the services a run keeps, or teardown:

```sh
docker build --target tests -t dast-tests:base -f tests/containers/Dockerfile .
docker run --rm --init --user 65534:65534 --env HOME=/tmp --env PYTHONDONTWRITEBYTECODE=1 \
  --cap-drop ALL \
  --security-opt seccomp=unconfined \
  --security-opt systempaths=unconfined \
  --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
  dast-tests:base \
  pytest -q -rs -p no:cacheprovider \
  tests/unit/test_prepared_services.py tests/unit/test_session_sandbox.py \
  tests/unit/test_onboarding_worker.py
```

A skipped case in this lane is a failed check: its tools are missing from the image.

## Temporary inbox and verified account acceptance

The optional email lane runs pinned Keycloak and Mailpit images on an isolated
internal network. Keycloak requires email verification and sends the actual SMTP
message to the temporary inbox. The real researcher receives the application/client
and mailbox addresses, investigates registration, and asks the ordinary preparation
executor to perform its procedures. It receives no administrator access or predefined
registration recipe. After publication, an independent operation logs in again using
only the saved credential reference and checks the application's `email_verified`
identity claim. A missing credential or an unconfirmed account fails this check.

This uses [Keycloak's realm import](https://www.keycloak.org/server/importExport)
and [Mailpit's temporary inbox API](https://mailpit.axllent.org/docs/api-v1/).
They are test applications, not DAST runtime dependencies or a new mail adapter.
The fixture removes its containers and network on completion; its evidence stays
in the private test directory. Public temporary-mail provider availability is not
part of this isolated acceptance result.

Use the shared preparation directory setup above and the configured model stack
below, then add the email override:

```sh
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml \
  -f tests/containers/compose.email.yaml build tests
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml \
  -f tests/containers/compose.email.yaml pull email-application-image mailbox-image
docker compose --env-file tests/containers/model.env \
  -f tests/containers/compose.yaml -f tests/containers/compose.preparation.yaml \
  -f tests/containers/compose.email.yaml run --rm tests
```

## Real model integration

The `live_model` tests use the real Claude CLI, namespace isolation, onboarding
worker, durable conversation store, approval and target publication. They use the
same [Claude backend configuration](../deployment/configuration.md#claude-backend)
as scan jobs. No response replay or substitute researcher is installed.

Build the Kali test image from the repository root. It installs Claude through
the deployment's existing role and version pin:

```sh
docker build --target live-model -f tests/containers/Dockerfile -t dast-tests:live-model .
```

The complete local stack uses Docker Compose and the candidate model recorded in
`tests/containers/model.env`. The Ollama image is pinned by digest. Preparation
downloads missing weights with the official client and refuses a changed model
digest. It does not set context, sampling or output limits; the server chooses its
effective capacity and DAST discovers it. The preparation step records that
capacity and the weights digest in `/artifacts/backend.json`.

Compose explicitly selects the `ollama` provider for both preparation and tests.
Claude CLI is the agent client; inference goes to the local Ollama service and the
selected model. This stack supplies no native Claude credentials and does not fall
back to a native backend when Ollama is unavailable.

```sh
docker compose --env-file tests/containers/model.env -f tests/containers/compose.yaml build
docker compose --env-file tests/containers/model.env -f tests/containers/compose.yaml up -d ollama
docker compose --env-file tests/containers/model.env -f tests/containers/compose.yaml run --rm model-init
docker compose --env-file tests/containers/model.env -f tests/containers/compose.yaml run --rm --no-deps tests
```

For an NVIDIA Linux host with Container Toolkit already installed, add
`-f tests/containers/compose.nvidia.yaml` to each Compose command. Without it,
inference uses the capabilities available in the Ollama container. Allocate enough
RAM/VRAM for the model and its context; the 30B candidate's weights alone are about
18 GB. Docker Desktop does not expose the Mac's Metal acceleration. Native Ollama
can use Metal while the tested DAST/Claude processes still run in Kali containers;
increasing VM memory makes CPU inference possible but does not add GPU acceleration.

The named `models` volume retains weights. The `results` volume retains JUnit
results, research streams, test workspaces and backend metadata after a failure.
Copy it out with `docker compose ... cp tests:/artifacts ./test-artifacts` while
the test container exists, or mount the named volume in a temporary container.
`docker compose ... down` stops the stack; omit `--volumes` to preserve evidence
and avoid downloading the weights again.

To use native Ollama on a Mac, install the Ollama version recorded in `model.env`,
pull the named model and verify its full digest with `ollama list` or the API.
Use the same model name in the following command (the shortened example names
the current candidate):

```sh
docker run --rm --init \
  --cap-drop ALL \
  --security-opt seccomp=unconfined \
  --security-opt systempaths=unconfined \
  --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
  --mount type=volume,src=dast-live-tests_results,dst=/artifacts \
  --env TMPDIR=/artifacts \
  --env ANTHROPIC_BASE_URL=http://host.docker.internal:11434 \
  --env DAST_LIVE_MODEL=qwen3-coder:30b \
  dast-tests:live-model \
  pytest -q -n 0 -o cache_dir=/artifacts/pytest-cache \
  --junitxml=/artifacts/results.xml -m live_model tests/integration
```

A compatible backend serves no session until it has passed acceptance
(`docs/deployment/configuration.md`, "Accepting a new model backend"), so run
`dast model-check --acceptance` for the live backend first, in the same container and
against the same endpoint, with `DAST_HIST` pointing at a writable directory. Pass that
directory to the suite as `DAST_LIVE_ACCEPTANCE_DIR`; each live case copies the record
into its own isolated history and skips with that instruction when it is missing.

The security options let the non-root CLI enter its nested bubblewrap namespace;
the source checkout remains read-only. On a Linux container host, supply a model
endpoint reachable from that container. Do not disable the DAST namespace to make
the test pass. For an authenticated backend, set `DAST_LIVE_AUTH_TOKEN_ENV` to the
name of a protected variable and pass that variable into the container.
The test selects the Ollama provider by default and discovers the model's running
context window through its API. No context size is duplicated in the test command
or DAST configuration. For llama.cpp, select `DAST_LIVE_MODEL_PROVIDER=llamacpp`;
the adapter reads its allocated context from `/props`. For another compatible
server, explicitly select `DAST_LIVE_MODEL_PROVIDER=anthropic-compatible`; its
window comes from the server's model listing, as
[configuration](../deployment/configuration.md) describes.

A pinned candidate is not a certified model. Hardware, effective context and
sampling affect outcomes even with identical weights. Retain failed results and
the backend metadata when comparing models; the current candidate still requires
a successful complete acceptance run.

The onboarding case reads a freshly generated API document, asks for a missing
deployment address, continues with the operator reply after worker recreation,
and publishes an engine-validated target only after exact-revision approval.
Assertions check the resulting target and integration catalog, rather than the
wording of the model's answer. The documented application is deliberately pending
runtime verification; this case does not prove login, fixture creation or a scan
against a running application. Those need their own application-level acceptance.

The dialogue cases also delete a task awaiting an operator reply and delete a
published conversation while preserving its target. A separate live case observes
the real agent's progress in one chat entry and its active process in the existing
session registry, then deletes the running task and verifies process exit and input
cleanup. Detached tool descendants are covered by the namespace lifecycle tests.
Native CLI history remains under its existing retention policy.

The same case can exercise the native Claude backend: omit `ANTHROPIC_BASE_URL`,
set `DAST_LIVE_MODEL_PROVIDER=anthropic-compatible` and `DAST_LIVE_MODEL` to the
chosen Claude model, and pass the existing `CLAUDE_CODE_OAUTH_TOKEN` or
`ANTHROPIC_API_KEY` environment variable into the container by name. The normal
backend configuration and redaction apply; the test does not implement another
model client. A native-backend pass does not qualify the Ollama candidate.

The live application case additionally requires the application image and Docker
socket from the OCI lane. Mount its working directory at the same absolute daemon
path and set `TMPDIR` there. Run the controller as a non-root user with access to
that directory and the socket; on the Docker Desktop test daemon this is `65534:0`.
Dropping root capabilities while retaining UID 0 prevents nested bubblewrap from
mapping its user namespace. The recipe containers still receive no daemon socket.
Select the case with:

```sh
pytest -q -n 0 -o cache_dir="$TMPDIR/pytest-cache" \
  tests/integration/test_onboarding_live_model.py::test_live_agent_registers_and_publishes_fixture_contract_without_populating_target
```

This case uses the model to investigate the disposable application, create and
verify an account, ask for the operator's fixture choice, and publish the reviewed
description. An independent login verifies that onboarding left the basket empty.
It then drives the normal environment-preparation, research-consumer and close
contracts with the real model and shared executor. Independent application reads
check fixture creation and cleanup. The test does not prescribe the model's
application recipe or replace its output with a replay.

Keep model failures visible. Do not retry the entire test until it passes, replace
the researcher with a replay, or turn validation failures into skips. A model with
working API transport can still fail the onboarding task; both facts matter.

## Bounded check execution

Methodology-specific evaluations live in the private corpus under
`.claude/commands/checks/tests/`. They reuse `tests/helpers/live_model.py`, the
production CLI/backend and the same Compose stack. The engine's own suites and
onboarding evaluations do not collect them; `./run-dast-unit-tests.sh` runs the corpus
directory with `-m 'not live_model'`, which deselects them. See the corpus README for its
Compose override and invocation. No enterprise content is needed by public CI.

The same directory holds the corpus's deterministic tests, which hold corpus content
to engine rules (the scope-helpers block answers as `host_scope`'s exclusion rule).
In a recursive checkout `./run-dast-unit-tests.sh` with no arguments runs them after
the engine suites, with the corpus CI's own command
(`python -m pytest -q -p tests.conftest -m 'not live_model' .claude/commands/checks/tests`)
plus the cache relocation the read-only mount needs. Engine CI has no corpus, so an engine
change to such a rule is proved by that local run, or by dispatching the corpus workflow
with `engine_ref` set to the candidate's ref in the public engine repository; the corpus
workflow also runs daily against engine `main`.

To add model scenarios, reuse the shared `live_worker` and `run_live_job` helpers
and the existing application fixtures. The helpers drive the production
onboarding, job, result and operation owners; they neither replay model responses
nor implement a second backend. Engine behavior belongs in `tests/integration/`;
quality of a specific check belongs in the corpus tests.
