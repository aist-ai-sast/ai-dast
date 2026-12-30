"""HTTP metadata discovery used by snapshot assembly."""

from __future__ import annotations

import hashlib
import json
import urllib.parse

from dastlib import kernel as kernel_mod


def host_label(raw_host):
    """The host as a report and a headers map name it, with any scheme and trailing slash removed."""
    host_text = str(raw_host or "").strip()
    if not host_text:
        return ""
    if "://" in host_text:
        try:
            parsed_url = urllib.parse.urlsplit(host_text)
            return (parsed_url.netloc or parsed_url.path or "").strip().rstrip("/")
        except Exception:
            return host_text.rstrip("/")
    return host_text.rstrip("/")


def host_probe_url(raw_host, default_scheme="https"):
    """The URL to probe `raw_host` at, or `""` when it is not something that can be probed."""
    host_text = str(raw_host or "").strip()
    if not host_text or (" " in host_text and "://" not in host_text):
        return ""
    if "://" not in host_text:
        host_text = f"{default_scheme}://{host_text.lstrip('/')}"
    try:
        parsed_url = urllib.parse.urlsplit(host_text)
    except Exception:
        return ""
    if not parsed_url.netloc:
        return ""
    return urllib.parse.urlunsplit((parsed_url.scheme or default_scheme, parsed_url.netloc, "/", "", ""))


#: How often and how far apart curl asks an address again before it counts as silent, so that a lost packet or
#: a service restarting is not taken for a target that is down.
ANSWER_RETRIES = 3
ANSWER_RETRY_SECONDS = 5
ANSWER_TIMEOUT_SECONDS = 10
#: What curl's `%{http_code}` says when no HTTP response arrived.
_NO_RESPONSE = "000"


def unanswered_addresses(addresses):
    """Those of `addresses` that return no HTTP response at all; any status, an error page included, is an answer.

    Only an address that states `http` or `https` is asked: silence over HTTP says nothing about another service.
    """
    silent = []
    for address in sorted(addresses):
        if urllib.parse.urlsplit(address).scheme not in ("http", "https"):
            continue
        status = kernel_mod.sh(
            ["curl", "-sk", "-m", str(ANSWER_TIMEOUT_SECONDS), "--retry", str(ANSWER_RETRIES),
             "--retry-delay", str(ANSWER_RETRY_SECONDS), "--retry-connrefused",
             "-o", "/dev/null", "-w", "%{http_code}", host_probe_url(address)],
            timeout=(ANSWER_RETRIES + 1) * (ANSWER_TIMEOUT_SECONDS + ANSWER_RETRY_SECONDS),
        )
        if status == _NO_RESPONSE:
            silent.append(address)
    return silent


def security_headers_from_response(raw_headers):
    headers_by_name = {}
    for header_line in raw_headers.splitlines():
        for header_name in (
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "access-control-allow-origin",
            "access-control-allow-credentials",
            "server",
        ):
            if header_line.lower().startswith(header_name + ":"):
                headers_by_name[header_name] = header_line.split(":", 1)[1].strip()
    return headers_by_name


def snapshot_mitigation_headers(hosts):
    mitigation_headers = {}
    for raw_host in hosts:
        label = host_label(raw_host) or str(raw_host).strip()
        probe_url = host_probe_url(raw_host)
        if not probe_url:
            mitigation_headers[label] = {}
            continue
        raw_headers = kernel_mod.sh(
            ["curl", "-sS", "-m", "20", "-D", "-", "-o", "/dev/null", probe_url],
            timeout=30,
        )
        mitigation_headers[label] = security_headers_from_response(raw_headers)
    return mitigation_headers


def openapi_paths_from_body(body):
    try:
        openapi_spec = json.loads(body)
    except Exception:
        return []

    path_rows = []
    for endpoint_path, operations in (openapi_spec.get("paths") or {}).items():
        for http_method in operations:
            if http_method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            parameter_names = sorted(
                [parameter.get("name", "") for parameter in (operations[http_method].get("parameters") or [])]
            )
            params_hash = hashlib.sha1((",".join(parameter_names)).encode()).hexdigest()[:10]
            auth_required = bool(operations[http_method].get("security") or openapi_spec.get("security"))
            path_rows.append(
                {
                    "method": http_method.upper(),
                    "path": endpoint_path,
                    "auth": auth_required,
                    "params_hash": params_hash,
                }
            )
    return path_rows


def snapshot_endpoint_inventory(stand, spec=None, *, schema_urls):
    endpoint_inventory = {}
    # Spec-driven: a target that declares `schema_urls` (even empty) overrides the organisation's —
    # so a target with no OpenAPI fetches NOTHING and never probes another program's hosts. Only
    # spec-less callers fall back to the organisation-wide map the caller passed in.
    if spec is not None and isinstance(getattr(spec, "raw", None), dict) and "schema_urls" in spec.raw:
        schema_urls = spec.schema_urls or {}
    for api_name, template_url in schema_urls.items():
        schema_url = template_url.replace("<stand>", stand)
        response_body = kernel_mod.sh(["curl", "-skS", "-m", "25", schema_url], timeout=30)
        endpoint_inventory[api_name] = openapi_paths_from_body(response_body)
    return endpoint_inventory


for _public in (
    host_label,
    host_probe_url,
    security_headers_from_response,
    snapshot_mitigation_headers,
    openapi_paths_from_body,
    snapshot_endpoint_inventory,
):
    _public.__module__ = "dastlib.run.snapshot_runtime"
