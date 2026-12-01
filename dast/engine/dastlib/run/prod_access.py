"""Whether a run can authenticate to its target's production tier."""

from __future__ import annotations

import dataclasses
import urllib.error
import urllib.parse
import urllib.request

from dastlib import (
    credentialed_http as credentialed_http_mod,
    kernel as kernel_mod,
    run_folder,
    secret_scrub as secret_scrub_mod,
)
from dastlib.domain import (
    prod_access_models as prod_access_models_mod,
    verdict_queues as verdict_queues_mod,
)
from dastlib.domain.workflow_models import EventLevel, WorkflowOperation
from dastlib.findings import check_publication as check_publication_mod
from dastlib.registry import targets as targets_mod

#: What this probe may answer; the words and what each authorises belong to `domain.prod_access_models`,
#: because the gate's condition reads them too.
AVAILABLE = prod_access_models_mod.AVAILABLE
UNAVAILABLE = prod_access_models_mod.UNAVAILABLE
UNKNOWN = prod_access_models_mod.UNKNOWN
NOT_REQUIRED = prod_access_models_mod.NOT_REQUIRED

_TIMEOUT_SECONDS = 25


def _token_endpoint(auth_methods, host):
    """Return a same-host HTTPS password grant, or a reason it cannot be driven safely."""
    production = urllib.parse.urlsplit(host).netloc or host
    for method in auth_methods or ():
        if not isinstance(method, dict) or method.get("type") != "oauth2-password":
            continue
        url = str(method.get("token_url") or "").replace("{host}", production)
        client = str(method.get("client_id") or "")
        if not url:
            continue
        if not client:
            return "", "", f"auth method {method.get('id') or '?'} names no client_id for the grant"
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or parsed.netloc != production:
            return "", "", f"token endpoint {parsed.netloc or url!r} is not https on the production host"
        return url, client, ""
    return "", "", "the spec declares no oauth2-password method this probe can drive"


def _authenticate(url, client_id, account):
    """`(status, detail)` for one credential against one token endpoint."""
    body = urllib.parse.urlencode(
        {
            "grant_type": "password",
            "client_id": client_id,
            "username": str(account.get("email") or account.get("user") or ""),
            "password": str(account.get("secret") or ""),
        }
    ).encode()
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        # The one opener that follows no redirect: this body carries a production password, and a
        # 307/308 re-issues a POST with its body at whatever origin the response names.
        with credentialed_http_mod.no_redirect_open(request, timeout=_TIMEOUT_SECONDS) as response:
            return AVAILABLE, f"token endpoint answered HTTP {response.status}"
    except urllib.error.HTTPError as refused:
        if refused.code in (401, 403):
            return UNAVAILABLE, f"production rejected the credential (HTTP {refused.code})"
        # Any other code says the endpoint did not accept the REQUEST, which is ours to form and proves
        # nothing about the credential.
        return UNKNOWN, f"token endpoint answered HTTP {refused.code}"
    except Exception as fault:  # noqa: BLE001 - a transport fault proves nothing about the credential
        return UNKNOWN, f"{type(fault).__name__}: {fault}"


def handler(spec, *, context, run_id):
    """The `probe-prod-access` scenario handler, shared by every scenario that owes a prod verdict."""
    probe(
        spec,
        runs_dir=context.runs_dir,
        run_id=run_id,
        creds_path=secret_scrub_mod.credential_store_path(context.project_root),
        event=context.event,
    )
    return 0


@dataclasses.dataclass(frozen=True, slots=True)
class _ProductionReach:
    """What this run knows about reaching production, gathered before any of it is judged."""

    tier: str
    host: str
    keys: list
    #: The store and the accounts drawn from it hold secrets, so they stay out of the generated
    #: `__repr__`: a formatted value reaches the event stream already rendered, past the redactor.
    store: object = dataclasses.field(repr=False)
    accounts: list = dataclasses.field(repr=False)
    url: str
    client_id: str
    undrivable: str
    production_asset: str
    unreadable: str


def _gathered_reach(spec, *, runs_dir, run_id, creds_path):
    """Read the spec, the credentials store and the run's own armed spec; judge none of it."""
    tier, host = targets_mod.production_environment(spec)
    keys = spec.account_keys(tier=tier) if tier else []
    store = secret_scrub_mod.load_credentials_store(creds_path) if creds_path else None
    url, client_id, undrivable = (
        _token_endpoint(spec.sanitized_auth_methods(), host)
        if host
        else ("", "", "the spec identifies no production host")
    )
    try:
        production_asset, unreadable = targets_mod.production_asset_for_run(runs_dir, run_id), ""
    except targets_mod.ArmedSpecUnreadable as error:
        production_asset, unreadable = "", str(error)
    return _ProductionReach(
        tier=tier,
        host=host,
        keys=keys,
        store=store,
        accounts=[store[key] for key in keys if isinstance(store, dict) and isinstance(store.get(key), dict)],
        url=url,
        client_id=client_id,
        undrivable=undrivable,
        production_asset=production_asset,
        unreadable=unreadable,
    )


def _nothing_to_measure(reach, verdicts):
    """Why there is no access to measure at all, or `None` to go and try the credentials.

    These three are facts about the run and the spec rather than about any account, so they are ruled
    out before a credential is read: a run whose production standing is unreadable, one no confirmed
    finding owes a production verdict, and a target that declares no production tier.
    """
    if reach.unreadable:
        # Phase 7b owes a measurement either way. Refusing before the write leaves no artifact, and the
        # completion gate reads an absent one as a run that never measured, which no later phase revisits.
        return UNKNOWN, reach.unreadable
    if not verdict_queues_mod.prodval_candidates(verdicts, production_asset=reach.production_asset):
        return NOT_REQUIRED, "no confirmed finding owed a production verdict when measured"
    if not reach.tier or not reach.host:
        return UNAVAILABLE, "the spec identifies no production tier to validate against"
    return None


def _credential_outcome(reach):
    """What trying this tier's declared accounts answers, or why none could be tried."""
    if reach.store is None:
        return UNKNOWN, "the credentials store could not be read"
    if not reach.keys:
        return UNAVAILABLE, f"the spec declares no account for the {reach.tier} tier"
    if not reach.accounts:
        return UNAVAILABLE, f"the credentials store holds none of {', '.join(reach.keys)}"
    if reach.undrivable:
        return UNKNOWN, f"{reach.undrivable}; the prod-validation jobs settle it themselves"
    status, detail = UNKNOWN, "no credential was tried"
    for account in reach.accounts:
        status, detail = _authenticate(reach.url, reach.client_id, account)
        if status == AVAILABLE:
            break
    return status, detail


def probe(spec, *, runs_dir, run_id, creds_path, event=None):
    """Measure and persist access to the registry-selected production environment."""
    reach = _gathered_reach(spec, runs_dir=runs_dir, run_id=run_id, creds_path=creds_path)
    # Refusing: "nothing to measure" is written into `prod-access.json` and settles the production step.
    verdicts = check_publication_mod.recorded_results(runs_dir, run_id)
    status, detail = _nothing_to_measure(reach, verdicts) or _credential_outcome(reach)
    payload = {
        "version": 1,
        "run_id": run_id,
        "target": spec.name,
        "tier": reach.tier,
        "host": reach.host,
        "account_keys": list(reach.keys),
        "status": status,
        "detail": detail,
        "measured_at": kernel_mod.now_iso(),
    }
    kernel_mod.jdump(run_folder.prod_access_file(runs_dir, run_id), payload)
    if event is not None:
        reachable = status in (AVAILABLE, NOT_REQUIRED)
        event(
            WorkflowOperation.STAGE_COMPLETED if reachable else WorkflowOperation.STAGE_DEGRADED,
            f"Phase 7b · production access {status}: {detail}",
            EventLevel.INFO if reachable else EventLevel.WARN,
        )
    return payload
