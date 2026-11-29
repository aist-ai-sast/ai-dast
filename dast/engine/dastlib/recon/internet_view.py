"""What the public Internet says about a name, through indexes that need no credential.

Public DoH resolvers answer what an Internet client resolves a name to; Shodan's InternetDB answers what
its scanners reached on an address. Both are keyless, so a run gets this view without an operator holding
an account for it — which is why they are here rather than behind a scenario's own configuration.

Shared because two callers ask the same question of the same indexes: the passive Phase-0 collector, for
the host a run is armed with, and the perimeter scenario, for every address in its pool.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

DOH_RESOLVERS = ("https://dns.google/resolve?", "https://cloudflare-dns.com/dns-query?")

INTERNETDB = "https://internetdb.shodan.io/"

# InternetDB rejects the default urllib User-Agent outright, so a lookup with it returns nothing — which
# `observed_ports` reports as absence of evidence, losing addresses from the run rather than failing.
HTTP_UA = "Mozilla/5.0 (X11; Linux x86_64) dast-engine"


def http_json(url, timeout=15):
    """GET a JSON document; returns (payload, http_status). Both None on a transport error."""
    request = urllib.request.Request(url, headers={"User-Agent": HTTP_UA, "accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response), response.status
    except urllib.error.HTTPError as err:
        return None, err.code
    except Exception:
        return None, None


def resolve_public(name):
    """Resolve one name through public DoH resolvers — the view an Internet client gets.

    Returns (cnames, addresses); addresses is None when every resolver failed, which is
    "unknown", distinct from the empty list meaning the name authoritatively has no address.
    """
    for base in DOH_RESOLVERS:
        payload, _status = http_json(base + urllib.parse.urlencode({"name": name, "type": "A"}))
        if payload is None:
            continue
        if payload.get("Status") == 3:                    # NXDOMAIN
            return [], []
        if payload.get("Status") != 0:
            continue
        cnames = [a.get("data", "").rstrip(".") for a in payload.get("Answer", []) if a.get("type") == 5]
        addresses = [a.get("data") for a in payload.get("Answer", []) if a.get("type") == 1]
        return cnames, addresses
    return None, None


def observed_ports(ip):
    """Ports Shodan's Internet-wide scanners reached on this address, from outside our network.

    A 404 means Shodan holds no record — usually nothing externally reachable, but that is
    absence of evidence, so it is recorded as such rather than as a closed port.
    """
    payload, status = http_json(f"{INTERNETDB}{ip}")
    if payload is not None:
        return payload
    if status == 404:
        return {"ports": [], "vulns": [], "cpes": [], "hostnames": [], "no_record": True}
    return None
