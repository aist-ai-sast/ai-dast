#!/usr/bin/env python3
"""DAST integration gateway — a minimal, dedicated APIFlask app, separate from
`triage_server.py`, that lets an authorized external service (e.g. AIST) trigger a DAST run and
poll it back.

The endpoint contract (request/response shapes, status codes) is the Schema classes below, not
this docstring — it's generated as OpenAPI 3 and served at GET /openapi.json (behind the same
auth as every other route: fetch it with `curl -H "Authorization: Bearer <token>"`, then open it
in any external Swagger/Redoc viewer or feed it to a client codegen tool). The interactive
Swagger UI apiflask can also serve at /docs is deliberately disabled (`docs_path=None`): it loads
its JS/CSS from a CDN, which this gateway's Caddy front end's `Content-Security-Policy:
default-src 'none'` (deployment/roles/dast_gateway/templates/Caddyfile.j2) would have to be loosened to allow — not
worth it for a single-integrator internal API when the raw spec already does the job.

Endpoints, gated by the layered `before_request` chain below. Every functional endpoint runs the
full chain; `/ping` is a readiness/health probe that runs the chain EXCEPT the source-IP allowlist
(it still requires a valid bearer token) — infra/bootstrap must be able to health-check it from a
non-client vantage, and it launches nothing. The client source-IP allowlist is proven by the
caller's own onboarding from its real address, not by this local probe:
  GET  /integrations/v2/ping                 readiness/health + credential check; NOT IP-gated; launches nothing
  GET  /integrations/v2/targets              allowlisted target capabilities
  POST /integrations/v2/runs                 idempotently admit one autonomous run
  GET  /integrations/v2/runs/<id>            typed run status
  GET  /integrations/v2/runs/<id>/logs       bounded cursor-based activity events
  GET  /integrations/v2/runs/<id>/results    typed terminal result
  POST /integrations/v2/runs/<id>/stop       cooperative idempotent stop
  GET  /openapi.json                         this contract, machine-readable (see above)

Auth chain (fail-closed, in this order, logged on every rejection):
  1. source-IP allowlist (spoof-safe: trust exactly one proxy hop, same pattern as
     `triage_server.py`'s `ProxyFix(x_for=1)`) — resolved together with #2 below since the
     bearer token is what selects *which* integrator's `allowed_cidrs` applies. Skipped for the
     `/ping` readiness probe only; every functional endpoint enforces it.
  2. bearer token (`Authorization: Bearer <public_id>.<secret>`) — constant-time secret compare.
  3. strict payload schema (unknown fields rejected) — enforced by `V2RunRequestSchema` below.
  4. target allowlist (only the integrator's registered `allowed_targets`).
  5. rate limiting.

Validation-error responses stay HTTP 400 (`app.config["VALIDATION_ERROR_STATUS_CODE"]` below),
not apiflask's default 422 — AIST's existing error handling was written against this gateway's
original hand-rolled 400, and there's no reason to drift that just because the validation layer
changed underneath it.

Run:   pip install -r deployment/requirements.txt \
         && python3 dast/engine/integration_gateway.py
Env:   DAST_GATEWAY_HOST, DAST_GATEWAY_PORT
Run gunicorn single-worker (like triage_server.py) — the rate limiter is only authoritative under
one worker (gateway.supervisor's own run registry survives a worker restart — see its docstring).
"""

import os
import sys
from functools import wraps

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from apiflask import APIFlask

# The composition root, the admission service, the run registry and the integrator table, each imported
# directly. What this process needs resolved — the layout, the database handle, the spec loaders, the clock
# and the concurrency cap — it resolves for itself through `resolve_runtime()`, the same call the CLI and
# the board make, so no second mapping of those names exists.
from dastlib import observability, org_config as org_config_mod
from dastlib.cli import composition as composition_mod
from dastlib.domain import workflow_models as workflow_models_mod
from dastlib.domain.onboarding_models import (
    ApproveOnboardingCommand,
    ConfigureOnboardingCommand,
    MessageOnboardingCommand,
    OnboardingDocument,
    OnboardingMutation,
    OnboardingTaskView,
)
from dastlib.domain.onboarding_resources import (
    CreateOnboardingCommand,
    RemoveResourceCommand,
    ResourceIntakeSettings,
    ResourceUploadQuery,
)
from dastlib.domain.plan_models import CHECK_STATUSES, RUN_STEPS
from dastlib.domain.queue_control_models import (
    QueueAction,
    QueueMutation,
    QueuePage,
    QueueQuery,
    QueueReceiptView,
)
from dastlib.domain.queue_descriptor_models import QueueDescriptor
from dastlib.domain.run_phases import PHASES
from dastlib.gateway import (
    admission as admission_mod,
    contract_spec,
    finalization_service as finalization_service_mod,
    integrators as integrators_mod,
    onboarding_service,
    query_service as query_service_mod,
    responses,
    supervisor as supervisor_mod,
)
from dastlib.gateway.wire_schemas import (
    V2ErrorSchema,
    V2LogEventSchema as V2LogEventSchema,
    V2LogsQuerySchema,
    V2LogsResponseSchema,
    V2PingResponseSchema,
    V2RetestPreviewRequestSchema,
    V2RetestPreviewSchema,
    V2RunAcceptedSchema,
    V2RunRequestSchema,
    V2RunStatusSchema,
    V2StopResponseSchema,
    V2TargetSchema as V2TargetSchema,
    V2TargetsResponseSchema,
    V2TerminalResultSchema,
)
from dastlib.integration_contract import (
    CONTRACT_VERSION,
    ONBOARDING_ADDRESSES,
    QUEUE_ADDRESSES,
    DastRetestRequest,
    DastRunState,
    DastStartCommand,
)
from dastlib.observability import flask_metrics, listener as listener_mod, metrics as metrics_mod
from dastlib.registry import targets as targets_mod
from dastlib.scenarios import registry as scenarios_registry_mod
from flask import g, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix

GATEWAY_VERSION = "2.0"
#: The wire contract this gateway speaks, read from the module that defines it rather than
#: spelled again here.
V2_CONTRACT_VERSION = CONTRACT_VERSION

#: This process's resolved locations, store handle, clock, spec loaders and run cap — read once at
#: import, because a server resolves its environment when it boots and not per request.
RUNTIME = composition_mod.resolve_runtime(service="dast-gateway")
LOGGER = observability.get_logger()

#: The compatibility rule this contract keeps, published with it because a consumer sizes its own
#: upgrade policy on it.
app = APIFlask(__name__, title="DAST integration gateway", version=GATEWAY_VERSION, docs_path=None)
app.description = contract_spec.CONTRACT_COMPATIBILITY
# Before any other before_request hook, so a request the authorization chain rejects is still timed.
flask_metrics.instrument(app)
app.config["VALIDATION_ERROR_STATUS_CODE"] = 400
# Exactly one trusted proxy (Caddy) sets X-Forwarded-For — same spoof-safe pattern as
# triage_server.py, so request.remote_addr is the real client for the IP-allowlist check.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
app.config.update(MAX_CONTENT_LENGTH=None)
COMMAND_MAX_BYTES = 64 * 1024
#: A request that carries findings with their text.
FINDINGS_MAX_BYTES = 10 * 1024 * 1024
#: The commands a caller may send findings with, which are bounded as the findings a report delivers are.
_CARRIES_FINDINGS = frozenset({"start_run_v2", "preview_retest_v2"})
app.security_schemes = {
    "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "integrator-token"},
}

def _rate_limit_key():
    """
    Rate-limit per integrator, falling back to the source address.

    Keying on the address alone would pool every organization behind one AIST installation --
    and behind a shared VPN egress -- into a single budget, so one busy tenant could starve the
    rest.

    Reading the public id back out of the bearer header is safe **only because the limiter runs
    after ``_authorize``**: a request that reaches this function has already had that exact
    token verified, so the id is authenticated, and the set of possible keys is bounded by the
    registered integrators. That ordering is load-bearing -- if the limiter were ever checked
    first, an unauthenticated caller could mint a fresh budget per request by varying the id and
    grow the in-memory store without bound. It is pinned by
    ``test_the_rate_limit_key_is_only_ever_computed_for_an_authenticated_request``.
    """
    public_id, _secret = responses.parse_bearer()
    return f"integrator:{public_id}" if public_id else f"addr:{get_remote_address()}"


limiter = Limiter(key_func=_rate_limit_key, app=app, storage_uri="memory://")


@app.before_request
def _authorize():
    """Every functional endpoint runs the full chain; `gateway.responses` owns what it is."""
    request.max_content_length = (
        ResourceIntakeSettings.model_validate(RUNTIME.settings.org.get("onboarding_resources") or {}).maximum_bytes
        if request.endpoint == "attach_onboarding_resource_v2" or (
            request.endpoint == "create_onboarding_v2" and request.mimetype == "multipart/form-data"
        ) else FINDINGS_MAX_BYTES if request.endpoint in _CARRIES_FINDINGS
        else COMMAND_MAX_BYTES
    )
    return responses.authorize(RUNTIME)


@app.error_processor
def _gateway_error_processor(error):
    return responses.error_processor(error, limiter)


@app.spec_processor
def _declare_response_contract(spec):
    return contract_spec.declare_response_contract(spec, app=app, limiter=limiter)

def _refuse_to_serve_invalid_targets():
    """The gateway does not start while any target spec it serves is invalid.

    Refusing per REQUEST is not enough: an invalid spec is a deployment fault, and a gateway that
    starts anyway advertises the broken target in its catalog and answers as if it were operable —
    the failure then surfaces later, to an integrator, as a denied run rather than here, at the
    deployment, as a broken release. Raising during import fails the worker, so `docker compose up
    --wait` and the release script's health gate both refuse the release.
    """
    try:
        org_config_mod.require_org_config(RUNTIME.layout.project_root)
    except org_config_mod.OrgConfigUnreadable as error:
        raise RuntimeError(f"refusing to start: {error}") from error
    # The organisation's own declarations first: a mistyped key under `integration:` would
    # otherwise surface as an internal error on every queue read of every run.
    try:
        org_config_mod.integration_policy(RUNTIME.settings.org)
    except ValueError as error:
        raise RuntimeError(f"refusing to start: org.yaml `integration:` is not valid — {error}") from error
    # The same reader and `validate_spec_payload` judgement as `dast targets validate`; the run loader applies
    # that judgement to the spec it loads.
    try:
        judged = RUNTIME.target_file_problems(targets_mod.list_target_names(RUNTIME.layout.target_specs_dir))
    except org_config_mod.AwsProfilesInvalid as error:
        # The same refusal shape as a broken spec: this worker does not start, and the message names the
        # configuration line rather than arriving as a traceback out of an import.
        raise RuntimeError(f"refusing to start: {error}") from error
    broken = {name: problems for name, problems in judged.items() if problems}
    if broken:
        detail = "; ".join(f"{name}: {', '.join(problems)}" for name, problems in sorted(broken.items()))
        raise RuntimeError(
            "refusing to start: " + str(len(broken)) + " target spec(s) are not valid — " + detail
            + " — fix them and redeploy (`dast targets validate`)",
        )


_refuse_to_serve_invalid_targets()

# Rebuild the in-memory run registry from durable state (see gateway.supervisor's module docstring)
# — a worker restart must not strand /status, /results, /stop on a run that's still alive (or
# already finished) on disk.
def _rebuild_run_registry():
    """Rebuild the in-memory run registry from durable state at worker start.

    The record is a local: it is built per call from the composition root, so a substituted opener is
    what this process opens, where a module-scope binding would hold one built at import for the life of
    the worker.
    """
    finalization_service_mod.reconcile_on_startup(RUNTIME.admission_runtime())



_rebuild_run_registry()


def _is_ready():
    """Whether this worker can serve: the shared history store answers."""
    try:
        connection = RUNTIME.open_connection()
    except Exception:
        return False
    connection.close()
    return True


def _start_metrics_listener():
    """Expose the scrape and probe paths on their own port, when the deployment names one.

    Unset, no listener starts and no collector registers, so an invocation outside the deployment —
    the test suite, a local run — binds no port and the registry stays empty.
    """
    port = int(os.environ.get("DAST_METRICS_PORT", "0") or 0)
    if not port:
        return None
    metrics_mod.register(
        metrics_mod.RunTreeCollector(
            RUNTIME.layout.runs_dir,
            phases=PHASES,
            check_statuses=CHECK_STATUSES,
            steps=RUN_STEPS,
            gates=scenarios_registry_mod.gate_names(),
            reports_dir=RUNTIME.layout.reports_dir,
            job_statuses=workflow_models_mod.JOB_STATUSES,
            workflow_operations=workflow_models_mod.WORKFLOW_OPERATIONS,
        )
    )
    metrics_mod.register(metrics_mod.RunTokenCollector(RUNTIME.layout.runs_dir))
    credential_state_dir = os.environ.get("DAST_CREDENTIAL_STATE_DIR", "")
    if credential_state_dir:
        metrics_mod.register(metrics_mod.CredentialStateCollector(credential_state_dir))
    metrics_mod.publish_run_capacity(
        in_flight=supervisor_mod.active_run_count, cap=RUNTIME.max_concurrent_runs
    )
    metrics_mod.prime_labels(
        run_outcomes=[state.value for state in DastRunState if state.terminal],
        rejection_reasons=sorted(refusal.value for refusal in integrators_mod.AuthRefusal),
        auth_surfaces=["gateway"],
        run_supervision=True,
    )
    return listener_mod.start(
        host=os.environ.get("DAST_METRICS_HOST", "0.0.0.0"), port=port, is_ready=_is_ready
    )


_start_metrics_listener()


# ---------------------------------------------------------------------------------------------
# Schemas — the single source of truth for the request/response contract. OpenAPI (/openapi.json)
# is generated from these; nothing here is hand-documented separately from what's enforced.
# ---------------------------------------------------------------------------------------------

# APIFlask otherwise documents its generic ``message/detail`` errors even though every
# gateway rejection is normalized by ``_gateway_error_processor`` to V2ErrorSchema.
app.config["HTTP_ERROR_SCHEMA"] = V2ErrorSchema
app.config["VALIDATION_ERROR_SCHEMA"] = V2ErrorSchema


@app.get("/integrations/v2/ping")
@app.output(V2PingResponseSchema)
@app.doc(operation_id="pingIntegrationV2", security="BearerAuth")
@limiter.limit("30 per minute")
def ping_v2():
    return {"contract_version": V2_CONTRACT_VERSION, "gateway_version": GATEWAY_VERSION, "status": "ok"}


@app.get("/integrations/v2/targets")
@app.output(V2TargetsResponseSchema)
@app.doc(operation_id="listTargetsV2", security="BearerAuth")
@limiter.limit("30 per minute")
@contract_spec.conditional_read("the catalog this caller is served")
def targets_v2():
    specs = [RUNTIME.load_spec(target_id) for target_id in g.integrator.allowed_targets]
    catalog, refused = targets_mod.build_target_catalog(
        [spec for spec in specs if spec is not None],
        allowed_target_ids=set(g.integrator.allowed_targets),
        resolve_launch_requirements=scenarios_registry_mod.launch_requirements_for,
    )
    for refusal in refused:
        LOGGER.warning("target left out of the catalog: %s", refusal)
    etag = targets_mod.target_catalog_etag(catalog)
    # This one names its tag: the catalog publishes the same value in its body, and a caller that
    # already compares `etag` must see the two agree.
    return responses.Tagged({
        "contract_version": V2_CONTRACT_VERSION,
        "etag": etag,
        "targets": [item.to_wire() for item in catalog],
    }, etag=etag)


@app.post("/integrations/v2/runs")
@app.input(V2RunRequestSchema)
@app.output(V2RunAcceptedSchema, status_code=202)
@app.doc(operation_id="startRunV2", security="BearerAuth")
@limiter.limit("10 per minute")
def start_run_v2(json_data):
    correlation_id = json_data.get("correlation_id")

    def start():
        command = DastStartCommand.from_wire(json_data)
        result = admission_mod.admit_run(
            RUNTIME.admission_runtime(),
            integrator=g.integrator,
            command=command,
        )
        return result.accepted.to_wire()

    return responses.v2_call(start, correlation_id=correlation_id)


@app.post("/integrations/v2/retests/preview")
@app.input(V2RetestPreviewRequestSchema)
@app.output(V2RetestPreviewSchema)
@app.doc(operation_id="previewRetestV2", security="BearerAuth")
@limiter.limit("30 per minute")
def preview_retest_v2(json_data):
    return responses.v2_call(
        lambda: admission_mod.preview_retest(
            RUNTIME.admission_runtime(),
            target_id=json_data["target_id"],
            request=DastRetestRequest.from_wire(json_data["retest"]),
            parameters=json_data.get("parameters"),
        ),
    )


@app.get("/integrations/v2/runs/<run_id>")
@app.output(V2RunStatusSchema)
@app.doc(operation_id="getRunStatusV2", security="BearerAuth")
def run_status_v2(run_id):
    return responses.v2_call(
        lambda: query_service_mod.get_run_status(
            RUNTIME.admission_runtime().history_db,
            integrator_id=g.integrator.id,
            run_id=run_id,
        ).to_wire(),
    )


@app.get("/integrations/v2/runs/<run_id>/logs")
@app.input(V2LogsQuerySchema, location="query")
@app.output(V2LogsResponseSchema)
@app.doc(operation_id="getRunLogsV2", security="BearerAuth")
@limiter.limit("120 per minute")
def run_logs_v2(run_id, query_data):
    return responses.v2_call(
        lambda: query_service_mod.get_log_page(
            RUNTIME.admission_runtime().history_db,
            integrator_id=g.integrator.id,
            run_id=run_id,
            cursor=query_data["cursor"],
            limit=query_data["limit"],
        ).to_wire(),
    )


@app.get("/integrations/v2/runs/<run_id>/results")
@app.output(V2TerminalResultSchema)
@app.doc(operation_id="getRunResultsV2", security="BearerAuth")
def run_results_v2(run_id):
    return responses.v2_call(
        lambda: query_service_mod.get_terminal_result(
            RUNTIME.admission_runtime().history_db,
            integrator_id=g.integrator.id,
            run_id=run_id,
        ),
    )


@app.post("/integrations/v2/runs/<run_id>/stop")
@app.output(V2StopResponseSchema)
@app.doc(operation_id="stopRunV2", security="BearerAuth")
@limiter.limit("10 per minute")
def stop_run_v2(run_id):
    def stop():
        status_value, requested = query_service_mod.request_stop(
            RUNTIME.admission_runtime(),
            integrator_id=g.integrator.id,
            run_id=run_id,
        )
        return {**status_value.to_wire(), "stop_requested": requested}

    return responses.v2_call(stop)


@app.get("/integrations/v2/runs/<run_id>/queue")
@app.doc(operation_id="getRunQueueV2", security="BearerAuth")
@app.input(QueueQuery, location="query")
@app.output(QueuePage)
@limiter.limit("60 per minute")
@contract_spec.conditional_read(
    "the page this caller is served, filtered and counted as it asked"
)
def run_queue_v2(run_id, query_data):
    return _read_queue(run_id, query=query_data)


@app.get("/integrations/v2/runs/<run_id>/queue/<item_id>")
@app.doc(operation_id="getRunQueueItemV2", security="BearerAuth")
@app.output(QueuePage)
@limiter.limit("60 per minute")
@contract_spec.conditional_read("the page this caller is served for that one item")
def run_queue_item_v2(run_id, item_id):
    return _read_queue(run_id, item_id)


def _read_queue(run_id, item_id="", query=None):
    from dastlib.gateway import queue_service

    def read():
        result = queue_service.query(
            RUNTIME, g.integrator, run_id, item_id=item_id,
            **(query or QueueQuery()).model_dump(),
        )
        return result

    return responses.v2_call(read)


def _queue_mutation(run_id, action, body, item_id=""):
    from dastlib.gateway import queue_service

    def apply():
        payload = body.model_dump(mode="json")
        # expected_revision is the shared CLI/API CAS field; an HTTP ETag is its read-side representation.
        return queue_service.control(RUNTIME, g.integrator, run_id, {**payload, "action": action, "item_id": item_id})

    return responses.v2_call(apply)


@app.get("/integrations/v2/runs/<run_id>/queue/descriptor")
@app.doc(operation_id="getRunQueueDescriptorV2", security="BearerAuth")
@app.output(QueueDescriptor)
@limiter.limit("60 per minute")
@contract_spec.conditional_read("the description this caller is served")
def run_queue_descriptor_v2(run_id):
    """What this run's queue is, and how to drive it, for the caller asking.

    A static rule, so it is matched ahead of `/queue/<item_id>`; a job whose id is `descriptor` is
    read through the queue page instead.
    """
    from dastlib.gateway import queue_service

    def read():
        return queue_service.descriptor(RUNTIME, g.integrator, run_id)

    return responses.v2_call(read)


@app.route(QUEUE_ADDRESSES[QueueAction.PAUSE].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.PAUSE].method])
@app.doc(operation_id="pauseRunQueueV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def pause_queue_v2(run_id, json_data):
    return _queue_mutation(run_id, QueueAction.PAUSE, json_data)


@app.route(QUEUE_ADDRESSES[QueueAction.RESUME].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.RESUME].method])
@app.doc(operation_id="resumeRunQueueV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def resume_queue_v2(run_id, hold_id, json_data):
    return _queue_mutation(run_id, QueueAction.RESUME, json_data, hold_id)


@app.route(QUEUE_ADDRESSES[QueueAction.EDIT].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.EDIT].method])
@app.doc(operation_id="editRunQueueV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def edit_queue_v2(run_id, item_id, json_data):
    return _queue_mutation(run_id, QueueAction.EDIT, json_data, item_id)


@app.route(QUEUE_ADDRESSES[QueueAction.CANCEL].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.CANCEL].method])
@app.doc(operation_id="cancelRunQueueItemV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def cancel_queue_v2(run_id, item_id, json_data):
    return _queue_mutation(run_id, QueueAction.CANCEL, json_data, item_id)


@app.route(QUEUE_ADDRESSES[QueueAction.DELAY].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.DELAY].method])
@app.doc(operation_id="delayRunQueueItemV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def delay_queue_v2(run_id, item_id, json_data):
    return _queue_mutation(run_id, QueueAction.DELAY, json_data, item_id)


@app.route(QUEUE_ADDRESSES[QueueAction.RERUN].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.RERUN].method])
@app.doc(operation_id="rerunRunQueueItemV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def rerun_queue_v2(run_id, item_id, json_data):
    return _queue_mutation(run_id, QueueAction.RERUN, json_data, item_id)


@app.route(
    QUEUE_ADDRESSES[QueueAction.ANNOTATE].full_rule, methods=[QUEUE_ADDRESSES[QueueAction.ANNOTATE].method]
)
@app.doc(operation_id="annotateRunV2", security="BearerAuth")
@app.input(QueueMutation)
@app.output(QueueReceiptView)
@limiter.limit("10 per minute")
def annotate_run_v2(run_id, json_data):
    return _queue_mutation(run_id, QueueAction.ANNOTATE, json_data)


#: The reads that answer a conditional request, and what each one's entity tag tracks. One list, so
#: the published contract declares 304 exactly where a handler performs it.
@app.get("/integrations/v2/onboarding/descriptor")
@app.doc(operation_id="getTargetOnboardingDescriptorV2", security="BearerAuth")
@app.output(OnboardingDocument)
def onboarding_descriptor_v2():
    return responses.v2_call(lambda: onboarding_service.descriptor(g.integrator))


@app.input(CreateOnboardingCommand)
def _create_onboarding_json(json_data):
    return responses.v2_call(lambda: onboarding_service.create(RUNTIME, g.integrator, json_data))


@app.route(ONBOARDING_ADDRESSES["create"].full_rule, methods=[ONBOARDING_ADDRESSES["create"].method],
           endpoint="create_onboarding_v2")
@app.doc(operation_id="createTargetOnboardingV2", security="BearerAuth")
@contract_spec.multipart_request
@app.output(OnboardingTaskView, status_code=202)
@wraps(_create_onboarding_json)
def create_onboarding_v2():
    if request.mimetype == "multipart/form-data":
        return responses.v2_call(lambda: onboarding_service.create(
            RUNTIME, g.integrator, request.form.get("command", ""),
            [item.stream for item in request.files.getlist("attachments")],
        ))
    return _create_onboarding_json()


@app.get("/integrations/v2/onboarding/tasks/<task_id>")
@app.doc(operation_id="getTargetOnboardingV2", security="BearerAuth")
@app.output(OnboardingTaskView)
def read_onboarding_v2(task_id):
    return responses.v2_call(lambda: onboarding_service.read(RUNTIME, g.integrator, task_id))


@app.route(ONBOARDING_ADDRESSES["message"].full_rule, methods=[ONBOARDING_ADDRESSES["message"].method])
@app.doc(operation_id="continueTargetOnboardingV2", security="BearerAuth")
@app.input(MessageOnboardingCommand)
@app.output(OnboardingTaskView, status_code=202)
def message_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.message(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["configure"].full_rule, methods=[ONBOARDING_ADDRESSES["configure"].method])
@app.doc(operation_id="configureTargetOnboardingV2", security="BearerAuth")
@app.input(ConfigureOnboardingCommand)
@app.output(OnboardingTaskView, status_code=202)
def configure_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.configure(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["approve"].full_rule, methods=[ONBOARDING_ADDRESSES["approve"].method])
@app.doc(operation_id="approveTargetOnboardingV2", security="BearerAuth")
@app.input(ApproveOnboardingCommand)
@app.output(OnboardingTaskView, status_code=202)
def approve_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.approve(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["stop"].full_rule, methods=[ONBOARDING_ADDRESSES["stop"].method])
@app.doc(operation_id="stopTargetOnboardingV2", security="BearerAuth",
         description="Stop the work under way and keep the task waiting for the next message, which continues it.")
@app.input(OnboardingMutation)
@app.output(OnboardingTaskView, status_code=202)
def stop_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.stop(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["cancel"].full_rule, methods=[ONBOARDING_ADDRESSES["cancel"].method])
@app.doc(operation_id="cancelTargetOnboardingV2", security="BearerAuth")
@app.input(OnboardingMutation)
@app.output(OnboardingTaskView)
def cancel_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.cancel(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["delete"].full_rule, methods=[ONBOARDING_ADDRESSES["delete"].method])
@app.doc(operation_id="deleteTargetOnboardingV2", security="BearerAuth")
@app.input(OnboardingMutation)
@app.output(OnboardingTaskView, status_code=202)
def delete_onboarding_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.delete(RUNTIME, g.integrator, task_id, json_data))


@app.route(ONBOARDING_ADDRESSES["attach"].full_rule, methods=[ONBOARDING_ADDRESSES["attach"].method])
@app.doc(operation_id="attachTargetOnboardingResourceV2", security="BearerAuth",
         description="Stream the raw file body; command query parameter carries the JSON upload metadata.")
@contract_spec.binary_request
@app.input(ResourceUploadQuery, location="query")
@app.output(OnboardingTaskView, status_code=202)
def attach_onboarding_resource_v2(task_id, query_data):
    return responses.v2_call(lambda: onboarding_service.attach(
        RUNTIME, g.integrator, task_id, query_data.command, request.stream,
    ))


@app.route(ONBOARDING_ADDRESSES["remove-attachment"].full_rule,
           methods=[ONBOARDING_ADDRESSES["remove-attachment"].method])
@app.doc(operation_id="removeTargetOnboardingAttachmentV2", security="BearerAuth")
@app.input(RemoveResourceCommand)
@app.output(OnboardingTaskView)
def remove_onboarding_attachment_v2(task_id, json_data):
    return responses.v2_call(lambda: onboarding_service.remove_attachment(RUNTIME, g.integrator, task_id, json_data))


if __name__ == "__main__":
    host = os.environ.get("DAST_GATEWAY_HOST", "0.0.0.0")
    port = int(os.environ.get("DAST_GATEWAY_PORT", "8771"))
    print(f"dast-engine integration gateway on http://{host}:{port}")
    app.run(host=host, port=port)
