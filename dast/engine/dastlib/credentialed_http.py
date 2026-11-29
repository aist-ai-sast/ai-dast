"""The engine's transport policy for a request that carries a credential.

Its own module, not a helper in `kernel`: this decides whether a 3xx is followed and whether TLS is
verified for every request in `dast/engine/` that attaches an `Authorization` header, which is a
policy with its own blast radius rather than a convenience the foundation happens to hold.
"""

from __future__ import annotations

import ssl
import urllib.request


class CredentialTransportRefused(ValueError):
    """A request carrying a credential named a transport this policy does not open."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follows no redirect, so a credential is never replayed to a redirect-selected origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


#: Opens a request over verified TLS and without following redirects, so a 3xx fails the call
#: instead of replaying the caller's credential to whatever origin the response names. The TLS
#: context is bound to the opener rather than passed per call, because `OpenerDirector.open` takes
#: no `context` — passing one raises `TypeError` on every call.
_opener = urllib.request.build_opener(
    NoRedirectHandler(),
    urllib.request.HTTPSHandler(context=ssl.create_default_context()),
)


def no_redirect_open(request, **kwargs):
    """Open a credentialed request, over https alone.

    `build_opener` keeps urllib's `file:`, `ftp:` and `data:` handlers, so without this an
    `Authorization` header follows whatever scheme the URL names — and the URLs here come from
    target specs and org config, where `https` is what every declaration means.
    """
    url = request if isinstance(request, str) else request.full_url
    if not str(url).lower().startswith("https://"):
        raise CredentialTransportRefused(f"a credentialed request may only be opened over https: {url}")
    return _opener.open(request, **kwargs)
