"""How this gateway answers: who is authorized, what a refusal looks like, and conditional reads.

Every rejection leaves the same typed envelope, and every read marked `conditional_read` is served
through `conditional`, so the status a caller sees and the tag it compares are decided in one place.
"""

import dataclasses
import json
import time

from apiflask import abort
from flask import current_app, g, request

from dastlib import kernel as kernel_mod, observability
from dastlib.gateway import admission as admission_mod, integrators as integrators_mod
from dastlib.integration_contract import ContractErrorCode, DastContractError
from dastlib.observability import metrics as metrics_mod

LOGGER = observability.get_logger()

def _client_ip():
    return request.remote_addr


def parse_bearer():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None, None
    token = header[len("Bearer "):].strip()
    if "." not in token:
        return None, None
    public_id, _, secret = token.partition(".")
    return public_id, secret


def _log_rejection(refusal):
    """Record one refusal: its own label as the metric, and the event behind it."""
    metrics_mod.record_rejection(refusal.value)
    LOGGER.warning("gateway.rejected", reason=refusal.value, ip=_client_ip(), path=request.path)
    if refusal.status == 401:
        metrics_mod.record_auth_failure("gateway")
        LOGGER.warning("gateway.auth.failed", reason=refusal.value, ip=_client_ip(), path=request.path)


def authorize(runtime):
    public_id, secret = parse_bearer()
    if not public_id or not secret:
        _log_rejection(integrators_mod.AuthRefusal.MALFORMED_TOKEN)
        abort(401, message="missing or malformed bearer token")

    target = None
    if request.path.endswith(("/runs", "/retests/preview")) and request.method == "POST":
        body = request.get_json(silent=True) or {}
        target = body.get("target_id")

    # /ping is a readiness/health probe: token-authenticated, but not source-IP-restricted, so the
    # bootstrap and infra can health-check the deployment from a non-client vantage (e.g. the
    # compose network). Every functional endpoint still enforces the source-IP allowlist.
    enforce_ip = request.path != "/integrations/v2/ping"

    conn = runtime.open_connection()
    try:
        integrator, refusal = integrators_mod.resolve_authorized_integrator(
            conn, public_id=public_id, secret=secret, client_ip=_client_ip(),
            target=target, now=runtime.now(), enforce_ip=enforce_ip,
        )
    finally:
        conn.close()

    if refusal:
        _log_rejection(refusal)
        code = (
            ContractErrorCode.POLICY_DENIED
            if refusal.status == 403
            else ContractErrorCode.AUTHENTICATION_FAILED
        )
        return v2_error_response(DastContractError(code, "request authorization failed"), refusal.status)

    g.integrator = integrator
    LOGGER.info(
        "gateway.request",
        integrator=public_id,
        method=request.method,
        path=request.path,
        ip=_client_ip(),
    )
    return None


def v2_error_response(error, status_code, *, correlation_id=None):
    envelope = admission_mod.error_envelope(error, correlation_id=correlation_id)
    return current_app.response_class(
        json.dumps(envelope.to_wire(), separators=(",", ":")),
        status=status_code,
        mimetype="application/json",
    )


def _validation_field_paths(detail):
    """The dotted field paths a validation error names — structure only, never a value or message.

    A rejection at the input-schema layer returns before any handler runs, so without this the
    refusal is invisible except as a bare status counter. The leaf of `detail` is the list of
    marshmallow messages; this stops at it and records the path that failed, so the log says which
    field was refused without echoing what the caller sent.
    """
    paths = []

    def walk(node, prefix):
        if isinstance(node, dict):
            for key, child in node.items():
                walk(child, f"{prefix}.{key}" if prefix else str(key))
        else:
            paths.append(prefix)

    walk(detail, "")
    return sorted(path for path in paths if path)


def error_processor(error, limiter):
    LOGGER.warning(
        "gateway.request.invalid",
        status=error.status_code,
        fields=_validation_field_paths(error.detail or {}),
        ip=_client_ip(),
        path=request.path,
    )
    correlation_id = None
    if error.status_code != 413:
        body = request.get_json(silent=True)
        if isinstance(body, dict) and isinstance(body.get("correlation_id"), str):
            correlation_id = body["correlation_id"][:128]
    if error.status_code == 429:
        contract_error = DastContractError(
            ContractErrorCode.RATE_LIMITED,
            "request rate limit exceeded",
            retryable=True,
        )
        # Told rather than guessed: a consumer reading on a timer needs the wait, not a bare 429.
        error.headers = {**(error.headers or {}), "Retry-After": str(_retry_after(limiter))}
    elif error.status_code == 413:
        contract_error = DastContractError(
            ContractErrorCode.RESPONSE_TOO_LARGE,
            "request body exceeds size limit",
        )
    else:
        contract_error = DastContractError(
            ContractErrorCode.INVALID_REQUEST,
            "request validation failed",
        )
    envelope = admission_mod.error_envelope(
        contract_error,
        correlation_id=correlation_id,
    )
    return envelope.to_wire(), error.status_code, error.headers


def _retry_after(limiter):
    """Seconds until the exhausted limiter window reopens, floored at one second.

    Read from the limiter that refused the request, so the wait a caller is told is the wait the
    gateway is actually keeping rather than a number written beside it.
    """
    reset = getattr(limiter.current_limit, "reset_at", 0) if limiter.current_limit else 0
    return max(int(reset - time.time()), 1) if reset else 1


def _v2_error_status(error):
    code = getattr(error, "code", None)
    if code == ContractErrorCode.AUTHENTICATION_FAILED:
        return 401
    if code == ContractErrorCode.POLICY_DENIED:
        return 403
    if code in {ContractErrorCode.UNKNOWN_RUN, ContractErrorCode.UNKNOWN_ONBOARDING_TASK}:
        return 404
    if code in {
        ContractErrorCode.CHECK_BUDGET_EXHAUSTED,
        ContractErrorCode.IDEMPOTENCY_CONFLICT,
        ContractErrorCode.QUEUE_CONFLICT,
        ContractErrorCode.ONBOARDING_CONFLICT,
        ContractErrorCode.CAPACITY_BUSY,
        ContractErrorCode.CAPABILITY_REVISION_MISMATCH,
        ContractErrorCode.RUN_NOT_TERMINAL,
    }:
        return 409
    if code == ContractErrorCode.RESPONSE_TOO_LARGE:
        return 413
    if code == ContractErrorCode.INTERNAL_ERROR:
        # Not 400: this code says the provider failed, and a caller told its request was bad
        # retries a request that was never the problem.
        return 500
    return 400


@dataclasses.dataclass(frozen=True, slots=True)
class Tagged:
    """A body whose entity tag the handler names, because the body publishes it too."""

    payload: dict
    etag: str


def conditional(answer):
    """Serve a read conditionally: 304 when the caller's tag still matches, else body and ETag.

    The tag is a digest of the body being served unless the handler names one, because a validator
    narrower than its representation answers 304 to a reader whose copy is in fact stale. The queue
    page is the case that forced it: its `revision` covers the ledger, while `descriptor_digest`,
    the handoff rows and each job's accrued spend move without a ledger write — and
    `descriptor_digest` is the one value the published caching protocol tells a consumer to watch.

    What a consumer reading on a timer saves: an unchanged resource costs it a status line instead
    of a page. The header is parsed by werkzeug's own `If-None-Match` reader, which knows the list
    and weak-tag forms a hand-written compare does not.
    """
    payload, tag = (
        (answer.payload, answer.etag) if isinstance(answer, Tagged)
        else (answer, kernel_mod.canonical_digest(answer))
    )
    if request.if_none_match.contains(tag):
        return current_app.response_class(status=304, headers={"ETag": f'"{tag}"'})
    return payload, 200, {"ETag": f'"{tag}"'}


def v2_call(callback, *, correlation_id=None):
    try:
        return callback()
    except DastContractError as error:
        status = _v2_error_status(error)
        LOGGER.warning(
            "gateway.request.failed",
            code=getattr(getattr(error, "code", None), "name", None),
            status=status,
            ip=_client_ip(),
            path=request.path,
        )
        return v2_error_response(error, status, correlation_id=correlation_id)
