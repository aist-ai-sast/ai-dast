"""One bounded passive collection operator for Phase 0 research inputs.

The operator invokes no shell and contacts no target.  It asks passive indexes — most through their
installed client, the keyless ones over HTTP from this process — normalises and redacts the result, and
writes one run-owned artifact.  Missing tools are recorded as degraded sources rather than turning an
empty PATH into an apparently empty attack surface.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import urllib.parse

from dastlib import kernel as kernel_mod, run_folder
from dastlib.recon import internet_view as internet_view_mod

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_ITEMS = 4000
#: How many of a host's addresses the keyless index is asked about. Its own cap, not `MAX_ITEMS`: that one
#: bounds how long a list an artifact may carry, while this one bounds a serial loop of HTTP calls, so
#: raising the artifact cap must not silently lengthen Phase 0.
_INTERNET_VIEW_ADDRESSES = 16


def _host(value):
    text = str(value or "").strip()
    parsed = urllib.parse.urlsplit(text if "://" in text else f"//{text}")
    return str(parsed.hostname or "").rstrip(".").lower()


def _safe_url(value):
    """Keep route and parameter names while dropping query/fragment values that commonly carry secrets."""
    text = str(value or "").strip()
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    query = urllib.parse.urlencode([(key, "") for key, _value in urllib.parse.parse_qsl(
        parsed.query, keep_blank_values=True
    )])
    return urllib.parse.urlunsplit((
        parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", query, "",
    ))


def _lines(text, *, kind="hosts"):
    values = []
    seen = set()
    for raw in str(text or "").splitlines():
        if kind == "urls":
            value = _safe_url(raw)
        elif kind == "text":
            value = kernel_mod.one_line(raw, 1000)
        else:
            value = _host(raw)
        if value and value not in seen:
            seen.add(value)
            values.append(value)
        if len(values) >= MAX_ITEMS:
            break
    return values


def _certificate_hosts(text):
    try:
        rows = json.loads(text)
    except (TypeError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    return _lines("\n".join(
        str(name)
        for row in rows if isinstance(row, dict)
        for name in str(row.get("name_value") or "").splitlines()
    ))


def _answered(source, *, status, items, detail="", event=None):
    """One source's result in the shape every source reports, for a source this process answers itself.

    Separate from `_run` because that one's status comes from a client's exit code, and a source with no
    client has no exit code to read — inventing one would make an empty index and a broken lookup the
    same row.
    """
    result = {"source": source, "status": status, "count": len(items), "items": list(items),
              "detail": detail}
    if event:
        event(
            "stage-progress" if status == "complete" else "stage-degraded",
            f"Phase 0 · {source} {status}: {len(items)} bounded item(s)"
            + (f"; {detail}" if detail else ""),
            "INFO" if status == "complete" else "WARN",
        )
    return result


def _internet_view(host, *, event=None):
    """What keyless public indexes say about the armed host: its addresses, and what Shodan's scanners
    reached on each from outside.

    Needs no credential, which is the point — it answers the Internet-wide-scanner question for a run
    whose operator holds no account with a scanner vendor.
    """
    source = f"shodan-internetdb:{host}"
    if event:
        event("stage-progress", f"Phase 0 · collecting passive source {source}", "INFO")
    _cnames, addresses = internet_view_mod.resolve_public(host)
    if addresses is None:
        return _answered(source, status="failed", items=[],
                         detail="every public DoH resolver failed", event=event)
    if not addresses:
        return _answered(source, status="complete", items=[],
                         detail="the name resolves to no address", event=event)
    probed = addresses[:_INTERNET_VIEW_ADDRESSES]
    items, unreadable = [], []
    for address in probed:
        record = internet_view_mod.observed_ports(address)
        if record is None:
            unreadable.append(address)
            continue
        if record.get("no_record"):
            items.append(f"{address} no-record")
            continue
        items.append(kernel_mod.one_line(
            f"{address}"
            f" ports={','.join(str(port) for port in record.get('ports') or []) or '-'}"
            f" cpes={','.join(record.get('cpes') or []) or '-'}"
            f" vulns={','.join(record.get('vulns') or []) or '-'}"
            f" hostnames={','.join(record.get('hostnames') or []) or '-'}", 1000))
    if unreadable and not items:
        # Nothing was measured, so `complete` would read as "this host has nothing exposed" — the
        # answer this module exists to keep distinct from an unavailable source.
        return _answered(source, status="failed", items=[],
                         detail=f"InternetDB unreadable for all {len(probed)} address(es) probed",
                         event=event)
    # A host with more addresses than the cap was measured in part, so `complete` would read as "this is
    # what the host exposes" when the answer covers a subset — the same conflation the branch above keeps
    # apart on the other axis. The unprobed count lives nowhere else: this is the only reader of the
    # resolved list.
    notes = []
    if unreadable:
        notes.append(f"InternetDB unreadable for {len(unreadable)} of {len(probed)} probed")
    if len(addresses) > len(probed):
        notes.append(f"{len(addresses) - len(probed)} of {len(addresses)} resolved "
                     f"address(es) not probed")
    return _answered(source, status="complete", items=items, detail="; ".join(notes), event=event)


def _run(source, command, *, stdin="", timeout=kernel_mod.HANG_BACKSTOP_SECONDS,
         kind="hosts", parser=None, event=None):
    binary = shutil.which(command[0])
    if binary is None:
        result = {"source": source, "status": "unavailable", "count": 0, "items": [],
                  "detail": f"{command[0]} is not installed"}
        if event:
            event("stage-degraded", f"Phase 0 · {source} unavailable: {result['detail']}", "WARN")
        return result
    if event:
        event("stage-progress", f"Phase 0 · collecting passive source {source}", "INFO")
    try:
        completed = subprocess.run(
            [binary, *command[1:]], input=stdin, capture_output=True, text=True, check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as error:
        result = {"source": source, "status": "failed", "count": 0, "items": [],
                  "detail": f"{type(error).__name__}: {error}"}
        if event:
            event("stage-degraded", f"Phase 0 · {source} failed: {result['detail']}", "WARN")
        return result
    stdout = completed.stdout[:MAX_OUTPUT_BYTES]
    items = parser(stdout) if parser else _lines(stdout, kind=kind)
    status = "complete" if completed.returncode == 0 else "failed"
    detail = "" if completed.returncode == 0 else (
        completed.stderr.strip().splitlines()[-1][:300] if completed.stderr.strip()
        else f"exit {completed.returncode}"
    )
    result = {"source": source, "status": status, "count": len(items), "items": items,
              "detail": detail}
    if event:
        operation = "stage-progress" if status == "complete" else "stage-degraded"
        level = "INFO" if status == "complete" else "WARN"
        event(operation, f"Phase 0 · {source} {status}: {len(items)} bounded item(s)"
              + (f"; {detail}" if detail else ""), level)
    return result


def collect(*, runs_dir, run_id, target, scenario_type, hosts, redactor, event=None):
    """Collect every deterministic passive input for one scenario in one operator call."""
    normalised_hosts = []
    for value in hosts:
        host = _host(value)
        if host and host not in normalised_hosts:
            normalised_hosts.append(host)
    normalised_hosts = tuple(normalised_hosts)
    if not normalised_hosts:
        raise ValueError("passive recon collection needs at least one resolved host")
    sources = []
    for host in normalised_hosts:
        sources.append(_run(
            f"subfinder:{host}", ["subfinder", "-silent", "-all", "-d", host], event=event))
        sources.append(_run(
            f"assetfinder:{host}", ["assetfinder", "--subs-only", host], event=event))
        query = urllib.parse.quote(f"%.{host}", safe="")
        sources.append(_run(
            f"certificate-transparency:{host}",
            ["curl", "--fail", "--silent", "--show-error",
             f"https://crt.sh/?q={query}&output=json"],
            parser=_certificate_hosts,
            event=event,
        ))
        sources.append(_run(
            f"shodan:{host}", ["shodan", "domain", host], kind="text", event=event))
        sources.append(_internet_view(host, event=event))
        sources.append(_run(
            f"public-repositories:{host}",
            ["gh", "search", "code", host, "--limit", "100", "--json", "repository,path,url"],
            kind="text",
            event=event,
        ))
        sources.append(_run(
            f"gau:{host}", ["gau", "--threads", "5", host], kind="urls", event=event))
        sources.append(_run(
            f"wayback:{host}", ["waybackurls"], stdin=host + "\n", kind="urls", event=event))
    payload = redactor.payload({
        "version": 1,
        "run_id": run_id,
        "target": target,
        "scenario_type": scenario_type,
        "hosts": list(normalised_hosts),
        "passive_only": True,
        "sources": sources,
        "collected_at": kernel_mod.now_iso(),
    })
    path = run_folder.recon_collection_file(runs_dir, run_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    kernel_mod.jdump(path, payload)
    if event:
        complete = sum(row["status"] == "complete" for row in sources)
        event(
            "stage-completed",
            f"Phase 0 · passive recon collection stored: {complete}/{len(sources)} sources complete",
            "INFO",
        )
    return payload
