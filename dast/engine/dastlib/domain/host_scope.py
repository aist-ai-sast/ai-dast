"""Dependency-neutral host normalization for engagement boundaries."""

from __future__ import annotations

import functools
import ipaddress
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import idna

from dastlib.domain.domain_base import comma_values


def split_address(text):
    """`urlsplit` of an address: a URL, or a bare `host[:port][/path]` read as the authority it names."""
    text = str(text if text is not None else "")
    return urlsplit(text if "://" in text else f"//{text}")


#: The placeholder an auth method's URL carries for its asset's host on the tested tier.
HOST_PLACEHOLDER = "{host}"


def url_on_host(url, address):
    """`url` with `{host}` standing for `address`'s host and port; unchanged where `address` is blank.

    The one statement of what `{host}` means, for every reader of an auth method's URLs.
    """
    text = str(address or "")
    host = split_address(text).netloc if text else ""
    return str(url or "").replace(HOST_PLACEHOLDER, host) if host else str(url or "")


#: The fields of an auth method that may carry `{host}`.
AUTH_URL_FIELDS = ("token_url", "authorize_url")


def auth_urls_on_host(method, addresses):
    """The URL fields of an auth `method` (anything with `asset` and `AUTH_URL_FIELDS`) with `{host}` bound to
    its asset's address in `addresses` — the update every auth-method model applies on a tier."""
    address = addresses.get(method.asset) if method.asset else ""
    return {name: url_on_host(url, address) for name in AUTH_URL_FIELDS if (url := getattr(method, name))}


def named_hosts(scope):
    """The hosts a comma-separated scope names, blanks and surrounding space dropped."""
    return comma_values(scope)


def scope_naming(addresses):
    """The operator-scope string naming where these addresses are served — what `named_hosts` reads back.

    Each is named by its scheme, host and port alone: a scope says which hosts a run may test, and a path or a
    query may hold the comma that separates its entries.
    """
    return ",".join(dict.fromkeys(filter(None, map(_served_at, addresses))))


def _served_at(address):
    """`address` without its path and query; its scheme only where it states one."""
    parts = split_address(address)
    return urlunsplit((parts.scheme, parts.netloc, "", "", "")).removeprefix("//")


#: A label DNS serves and a client therefore reaches, whether or not a host name may hold it: `my_app`, `www-`,
#: an `xn--` one that decodes to nothing.
_SERVED_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


@functools.lru_cache(maxsize=4096)
def _domain_name(value, *, as_served=False):
    """`value` as the ASCII name a resolver is asked for; `None` when it is no domain name.

    An asset is a well-formed host name; `as_served` reads the wider set of names a client can reach.
    Cached because one boundary's own hosts are read again for every host judged against them.
    """
    try:
        ascii_name = ".".join(
            label if as_served and _SERVED_LABEL.fullmatch(label) else idna.alabel(label).decode("ascii")
            for label in idna.uts46_remap(value, std3_rules=False).split("."))
    except idna.IDNAError:
        return None
    if len(ascii_name) > 253 or "." not in ascii_name:
        return None
    top_level = ascii_name.rpartition(".")[2]
    if len(top_level) < 2 or (not top_level.isalpha() and not top_level.startswith("xn--")):
        return None
    return ascii_name.lower()


def is_ip_or_cidr(value):
    """True if value is a bare IPv4/IPv6 address or CIDR network."""
    text = (value or "").strip()
    return bool(text) and _address_range(text) is not None


def normalize_host(value):
    """Reduce a URL, host, IP, or CIDR to a normalized host value."""
    normalized = None
    if value is not None:
        text = str(value).strip()
        candidate = text.rstrip(".")
        if candidate and is_ip_or_cidr(candidate):
            normalized = candidate
        elif candidate:
            candidate = candidate.removeprefix("*.")
            try:
                parsed = split_address(candidate)
                host = parsed.hostname
                _ = parsed.port
            except ValueError:
                host = None
            if host:
                host = host.rstrip(".").removeprefix("*.")
                normalized = host if is_ip_or_cidr(host) else _domain_name(host)
    return normalized


#: What may sit either side of an asset name without the match being that asset: the characters a host name is
#: made of mean the match is part of a longer one. Both sides are needed and each drops its own class —
#: `example.com` inside `maps.example.com` on the left, `10.0.0.1` inside `10.0.0.15` on the right. The optional `.`
#: on the right admits one form and one only, the trailing-dot FQDN a resolver prints (`dig example.com.`),
#: while still refusing a longer name that extends the asset by a label. `/` and `:` are outside the class, so
#: `host/path` and `host:port` match regardless.
_LEFT_OF_ASSET = r"(?<![A-Za-z0-9.\-_])"
_RIGHT_OF_ASSET = r"(?!\.?[A-Za-z0-9\-_])"


def asset_matcher(names):
    """Compile a case-insensitive whole-asset matcher, longest names first."""
    wanted = sorted({str(name).strip() for name in names if str(name or "").strip()}, key=len, reverse=True)
    if not wanted:
        return None
    alternatives = "|".join(re.escape(name) for name in wanted)
    return re.compile(f"{_LEFT_OF_ASSET}({alternatives}){_RIGHT_OF_ASSET}", re.IGNORECASE)


def matched_assets(text, matcher):
    """The distinct asset names `matcher` finds in `text`, lower-cased, in first-seen order."""
    if not (text and matcher):
        return []
    return list(dict.fromkeys(match.group(1).lower() for match in matcher.finditer(text)))


def is_at_or_below(host, domain):
    """Whether normalised `host` is `domain` or a host below it — the one statement of that relation."""
    return bool(host) and bool(domain) and (host == domain or host.endswith("." + domain))


def _canonical_ip(text):
    """One spelling per address: compressed lower-case IPv6, an IPv4-mapped IPv6 address as its IPv4."""
    address = ipaddress.ip_address(text)
    mapped = getattr(address, "ipv4_mapped", None)
    return str(mapped or address)


def canonical_host(text):
    """`normalize_host` with one spelling per IP address, plus the malformed names a client still reaches and —
    in a URL — the shorthand IPv4 spellings a resolver accepts (`http://2130706433/`, `http://0x7f.1/`).

    For comparing a host read out of free text a tool will act on: curl contacts `http://2130706433/` at
    `127.0.0.1`, and `[2001:DB8::1]` is `2001:db8::1`. The shorthand is read only in a URL, where it names a
    host; a bare `10.5` in free text is a number.
    """
    host = normalize_host(text)
    if host:
        return _canonical_ip(host) if is_ip_or_cidr(host) and "/" not in host else host
    candidate = str(text or "").strip()
    try:
        bare = split_address(candidate).hostname or ""
    except ValueError:
        return None
    if served := _domain_name(bare.rstrip(".").removeprefix("*."), as_served=True):
        return served
    if "://" not in candidate:
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(bare)) if bare else None
    except OSError:
        return None


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


@dataclass(frozen=True)
class _Locator:
    host: str
    port: int | None
    path: str


def _locator(value):
    """The host, port and path a URL, host or `host:port` names; the port is unknown when neither a port
    nor a scheme states it."""
    text = str(value or "").strip()
    host = normalize_host(text)
    if not host:
        return None
    if is_ip_or_cidr(text.rstrip(".")):
        return _Locator(host, None, "")
    parsed = split_address(text)
    port = _explicit_port(text)
    if port is None and parsed.scheme:
        port = _DEFAULT_PORTS.get(parsed.scheme.lower())
    path = parsed.path.strip("/")
    return _Locator(host, port, f"/{path}" if path else "")


def _ports_agree(first, second):
    return first.port is None or second.port is None or first.port == second.port


def same_origin(first, second):
    """Whether two addresses name the same host on the same port; an unstated port agrees with any."""
    one, other = _locator(first), _locator(second)
    return one is not None and other is not None and one.host == other.host and _ports_agree(one, other)


def owning_key(target, addresses):
    """The key whose address owns `target`, or `""` when none does or two keys own it equally.

    `addresses` maps a key to its address, or is `(key, address)` pairs where one key has several (an
    asset on every tier). The one answer to "which declared address is this host part of". An address owns
    a target on its own host and on every host below it, on its port when both state one. The most
    specific owner wins: the exact host over a parent domain, then an address whose path the target sits
    under, the longer path first. Two keys equally specific for the target answer nothing rather than one
    picked at random.
    """
    located = _locator(target)
    if located is None:
        return ""
    best = {}
    for key, address in addresses.items() if isinstance(addresses, Mapping) else addresses:
        owner = _locator(address)
        if owner is None or not is_at_or_below(located.host, owner.host) or not _ports_agree(located, owner):
            continue
        under_path = not owner.path or located.path == owner.path or located.path.startswith(owner.path + "/")
        rank = (located.host == owner.host, len(owner.path) if under_path else -1)
        best[str(key)] = max(rank, best.get(str(key), rank))
    ranked = sorted(((rank, key) for key, rank in best.items()), reverse=True)
    if not ranked or (len(ranked) > 1 and ranked[0][0] == ranked[1][0]):
        return ""
    return ranked[0][1]


def served_by(named, addresses):
    """The keys of `addresses` a named host designates: every address on its origin, or — when the name
    states a path — the one address owning that path."""
    serving = {key: address for key, address in addresses.items() if same_origin(named, address)}
    located = _locator(named)
    if located is not None and located.path and serving:
        owner = owning_key(named, serving)
        return (owner,) if owner else tuple(serving)
    return tuple(serving)


def _rehosted(declared, named):
    """`declared` moved to the host `named` gives, keeping the declared scheme and path where `named` states
    none.

    A tier's address can carry the path the product is served under; an operator naming the stand to test
    names a host, and the product is still served under that path there.
    """
    target = split_address(named)
    source = split_address(declared)
    if target.path.strip("/"):
        return named
    scheme = target.scheme or source.scheme
    rebuilt = urlunsplit((scheme, target.netloc, source.path, source.query, ""))
    return rebuilt if scheme else rebuilt.removeprefix("//")


def narrowed(addresses, named):
    """`addresses` confined to the hosts `named` gives, and the named hosts no address serves.

    The one rule for confining a run to what someone named. A named host keeps every address it designates
    (`served_by`); a name stating a port the address leaves open is that address on the port named, and a
    second such name for the same address joins the run beside it. When nothing named is served and there is
    exactly one address and one named host, that host is the one address at another place — a stand chosen by
    name — and keeps the declared path.
    """
    wanted = tuple(str(host).strip() for host in named or () if str(host).strip())
    if not wanted:
        return dict(addresses), ()
    kept, unserved = {}, []
    for host in wanted:
        keys = served_by(host, addresses)
        if not keys:
            unserved.append(host)
        for key in keys:
            on_named_port = bool(_explicit_port(host)) and not _explicit_port(addresses[key])
            address = _rehosted(addresses[key], host) if on_named_port else addresses[key]
            if key not in kept or kept[key] == address:
                kept[key] = address
            elif on_named_port:
                unserved.append(host)
    if not kept and len(addresses) == 1 and len(unserved) == 1:
        return {key: _rehosted(address, unserved[0]) for key, address in addresses.items()}, ()
    return {key: kept[key] for key in addresses if key in kept}, tuple(unserved)


def _explicit_port(address):
    """The port `address` writes out, or `None` when it states none (a scheme's default is not stated)."""
    try:
        return split_address(address).port
    except ValueError:
        return None


def _address_range(text):
    """The IP network `text` names — one address as a network of one — or `None` for a name."""
    try:
        return ipaddress.ip_network(str(text or ""), strict=False)
    except ValueError:
        return None


def is_address_range(text):
    """Whether `text` names more than one IP address (a CIDR wider than one host)."""
    network = _address_range(normalize_host(text) or "")
    return network is not None and network.num_addresses > 1


def _excluded_by(host, exclusion):
    """Whether one `exclude` entry names `host`: a host exactly, an address range that shares any address
    with it — an IP inside an excluded CIDR, a CIDR holding an excluded IP — or `*.domain` naming every host
    below that domain (not the domain itself)."""
    entry = str(exclusion or "").strip()
    if entry.startswith("*."):
        domain = normalize_host(entry)
        return bool(domain) and host != domain and is_at_or_below(host, domain)
    entry_host = canonical_host(entry) or entry
    host_range, entry_range = _address_range(host), _address_range(entry_host)
    if host_range is not None and entry_range is not None:
        return host_range.version == entry_range.version and host_range.overlaps(entry_range)
    return host == entry_host


def canonical_exclusion(entry):
    """An `exclude` entry in the one spelling every reader compares: `*.` and the normalised domain, the
    normalised network of a range, the canonical host or address of anything else; `""` for no host."""
    text = str(entry or "").strip()
    if text.startswith("*."):
        domain = normalize_host(text)
        return f"*.{domain}" if domain else ""
    if is_address_range(text):
        return str(_address_range(normalize_host(text)))
    return canonical_host(text) or ""


def url_host(line):
    """The host a URL — or a bare `host[:port][/path]` — is sent to, read as an HTTP client reads it; `""` when
    the line names none."""
    try:
        return (split_address(str(line or "").strip()).hostname or "").rstrip(".")
    except ValueError:
        return ""


#: One character of a host name in a URL: anything up to the port, path, query, fragment or user part.
_HOST_CHAR = r"[^/?#@:\[\]]"


def _none_of(words):
    """A pattern for any non-empty run of host characters except exactly one of `words` — RE2 has no lookahead,
    so the exceptions are spelled out along a trie of them."""
    def node(prefixes, top):
        children = sorted({word[0] for word in prefixes if word})
        alternatives = [re.escape(char) + node({word[1:] for word in prefixes if word[:1] == char}, False)
                        for char in children]
        other = "".join(re.escape(char) for char in children)
        alternatives.append(r"[^/?#@:\[\]" + other + "]" + _HOST_CHAR + "*")
        group = "(?:" + "|".join(alternatives) + ")"
        return group if top or "" in prefixes else group + "?"
    return node(set(words), True)


def excluded_url_pattern(exclusions, *, kept=()):
    """One regular expression (RE2, as Go crawlers read it) matching a URL on a host `exclusions` names and on
    no host `kept` lists — `excluded`'s rule for the names and addresses a pattern can spell; `""` when there
    is none. A range is no pattern: a crawler's output still goes through `excluded`."""
    kept_hosts = {host for host in (canonical_host(address) for address in kept) if host}
    hosts = []
    for entry in filter(None, (canonical_exclusion(raw) for raw in exclusions or ())):
        if "/" in entry:
            continue
        if entry.startswith("*."):
            domain = entry[2:]
            below = {host[: -len(domain) - 1] for host in kept_hosts if host.endswith("." + domain)}
            hosts.append((_none_of(below) if below else _HOST_CHAR + "+") + r"\." + re.escape(domain))
        elif entry not in kept_hosts:
            hosts.append(r"\[" + re.escape(entry) + r"\]" if ":" in entry else re.escape(entry))
    if not hosts:
        return ""
    return r"(?i)^[a-z][a-z0-9+.-]*://([^/?#@]*@)?(" + "|".join(hosts) + r")\.?(:[0-9]+)?([/?#]|$)"


def excluded(target, exclusions, *, in_scope=()):
    """The `exclude` entry that puts `target` outside the engagement, or `""` when none does.

    A host that is one of `in_scope` is never excluded, whatever pattern covers it: an engagement that
    lists a host has authorised it.
    """
    host = canonical_host(target)
    if not host:
        return ""
    if host in {canonical_host(address) for address in in_scope}:
        return ""
    return next((str(entry) for entry in exclusions or () if _excluded_by(host, entry)), "")
