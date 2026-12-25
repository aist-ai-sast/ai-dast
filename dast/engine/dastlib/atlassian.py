"""Small, deterministic Atlassian Cloud REST transport used by Jira and Confluence collectors."""

from __future__ import annotations

import base64
import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from dastlib import (
    credentialed_http as credentialed_http_mod,
    kernel as kernel_mod,
)
from dastlib.credentials_store import CredentialsUnavailable, stored_records

#: How much of the service's own explanation a refusal carries.
REFUSAL_CHARS = 300


class AtlassianError(RuntimeError):
    """A configuration, authentication, protocol, or availability failure."""


@dataclass(frozen=True)
class AtlassianCredential:
    email: str
    secret: str


#: The Atlassian products this transport speaks to. One owner for the set, so a caller enumerating the
#: configured credentials asks here rather than pattern-matching config keys.
SERVICES = ("jira", "confluence")


def credential_ref_key(service: str) -> str:
    """The `org.yaml` key naming one service's credential ref."""
    return f"{service}_credential_ref"


def _credential(org: dict, service: str) -> AtlassianCredential:
    atlassian = org.get("atlassian") if isinstance(org, dict) else None
    if not isinstance(atlassian, dict):
        raise AtlassianError("org.yaml has no atlassian configuration")
    ref = str(atlassian.get(credential_ref_key(service)) or "")
    if not ref:
        raise AtlassianError(f"atlassian.{service}_credential_ref is not configured")
    try:
        entry = stored_records([ref], org.get("creds_path"))[ref]
    except CredentialsUnavailable as error:
        raise AtlassianError(str(error)) from error
    email = str(entry.get("email") or "")
    secret = str(entry.get("secret") or "")
    if not email or not secret:
        raise AtlassianError(f"credential {ref!r} must contain non-empty email and secret")
    return AtlassianCredential(email=email, secret=secret)


class AtlassianClient:
    """Authenticated JSON requests with bounded retries and response sizes."""

    def __init__(
        self,
        site_url: str,
        credential: AtlassianCredential,
        *,
        timeout: float = 30,
        attempts: int = 3,
        max_response_bytes: int = 5 * 1024 * 1024,
        opener=credentialed_http_mod.no_redirect_open,
        sleeper=time.sleep,
    ) -> None:
        parsed = urllib.parse.urlsplit(site_url)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.path not in ("", "/")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise AtlassianError("atlassian.site_url must be an HTTPS site origin without a path")
        self.site_url = site_url.rstrip("/")
        self.credential = credential
        self.timeout = timeout
        self.attempts = max(1, attempts)
        self.max_response_bytes = max_response_bytes
        self._opener = opener
        self._sleeper = sleeper

    def _authorization(self) -> str:
        raw = f"{self.credential.email}:{self.credential.secret}".encode()
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def request_json(self, path: str, *, method: str = "GET", payload: dict | None = None,
                     idempotent: bool | None = None) -> dict:
        if not path.startswith("/") or path.startswith("//"):
            raise AtlassianError("Atlassian API path must be absolute and site-relative")
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        headers = {
            "Accept": "application/json",
            "Authorization": self._authorization(),
            "User-Agent": "dast-atlassian/1",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        attempts = self.attempts if (method == "GET" if idempotent is None else idempotent) else 1
        for attempt in range(1, attempts + 1):
            request = urllib.request.Request(
                self.site_url + path,
                data=body,
                headers=headers,
                method=method,
            )
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    raw = response.read(self.max_response_bytes + 1)
                if len(raw) > self.max_response_bytes:
                    raise AtlassianError("Atlassian response exceeded the configured size limit")
                decoded = json.loads(raw.decode("utf-8"))
                if not isinstance(decoded, dict):
                    raise AtlassianError("Atlassian response is not a JSON object")
                return decoded
            except urllib.error.HTTPError as error:
                retryable = error.code == 429 or 500 <= error.code < 600
                if retryable and attempt < attempts:
                    retry_after = error.headers.get("Retry-After", "") if error.headers else ""
                    try:
                        delay = min(30.0, max(0.0, float(retry_after)))
                    except ValueError:
                        delay = float(attempt)
                    self._sleeper(delay)
                    continue
                raise AtlassianError(f"Atlassian API returned HTTP {error.code}{_explanation(error)}") from error
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as error:
                if attempt < attempts:
                    self._sleeper(float(attempt))
                    continue
                raise AtlassianError(f"Atlassian API request failed: {error}") from error
            except (UnicodeDecodeError, ValueError) as error:
                raise AtlassianError("Atlassian API returned invalid JSON") from error
        raise AtlassianError("Atlassian API request exhausted its retry budget")

    def jira_search(self, jql: str, *, fields: list[str], page_size: int, limit: int) -> list[dict]:
        issues: list[dict] = []
        next_page_token = ""
        while len(issues) < limit:
            body = {"jql": jql, "fields": fields, "maxResults": min(page_size, limit - len(issues))}
            if next_page_token:
                body["nextPageToken"] = next_page_token
            page = self.request_json("/rest/api/3/search/jql", method="POST", payload=body, idempotent=True)
            rows = page.get("issues")
            if not isinstance(rows, list):
                raise AtlassianError("Jira search response has no issues list")
            issues.extend(row for row in rows if isinstance(row, dict))
            next_page_token = str(page.get("nextPageToken") or "")
            if not next_page_token or not rows:
                break
        return issues[:limit]

    def jira_query_errors(self, jql: str) -> list[str]:
        """What is wrong with a query. Search itself answers an unknown field or value with no issues."""
        parsed = self.request_json("/rest/api/3/jql/parse?validation=strict", method="POST",
                                   payload={"queries": [jql]}, idempotent=True)
        return [str(error) for query in parsed.get("queries") or () for error in query.get("errors") or ()]

    def jira_issue(self, key: str) -> dict:
        """One issue with its comments; `renderedFields` holds their text as HTML."""
        fields = ("summary", "status", "issuetype", "priority", "assignee", "reporter", "labels", "parent", "subtasks",
                  "issuelinks", "attachment", "description", "comment")
        query = urllib.parse.urlencode({"fields": ",".join(fields), "expand": "renderedFields"})
        return self.request_json(f"/rest/api/3/issue/{urllib.parse.quote(key, safe='')}?{query}")

    def confluence_page(self, page_id: str, *, body_format: str = "storage") -> dict:
        if not page_id.isdigit():
            raise AtlassianError("Confluence page id must contain digits only")
        return self.request_json(f"/wiki/api/v2/pages/{page_id}?body-format={body_format}")

    def confluence_search(self, cql: str, *, limit: int) -> list[dict]:
        query = urllib.parse.urlencode({"cql": cql, "limit": limit, "excerpt": "highlight_unescaped"})
        found: list[dict] = []
        following = f"/rest/api/search?{query}"
        while following and len(found) < limit:
            page = self.request_json(f"/wiki{following}")
            rows = page.get("results")
            if not isinstance(rows, list):
                raise AtlassianError("Confluence search response has no results list")
            found += rows
            # Relative to the wiki, and absent on the last page.
            following = str((page.get("_links") or {}).get("next") or "") if rows else ""
        return found[:limit]


def _explanation(error: urllib.error.HTTPError) -> str:
    """What the service says is wrong with the request, such as the refused part of a query."""
    try:
        body = json.loads(error.read(64 * 1024))
        reasons = body.get("errorMessages") or [body["message"]]
    except (OSError, http.client.HTTPException, ValueError, KeyError, AttributeError, TypeError):
        return ""
    return ": " + kernel_mod.one_line(" ".join(map(str, reasons)), REFUSAL_CHARS)


def site_url(org: dict) -> str:
    """The Atlassian site every issue link and API call is built from, or `""`.

    One reader for one config key: `tracker_sync` links issues through the client's own site and
    `tracker_record` validates a supplied link against it, so a second spelling would let a link the
    engine wrote fail the engine's own check.
    """
    atlassian = org.get("atlassian") if isinstance(org, dict) else None
    if not isinstance(atlassian, dict):
        return ""
    return str(atlassian.get("site_url") or "").rstrip("/")


def page_body(page: dict, body_format: str = "storage") -> str:
    """The text of a `confluence_page` answer in the format it was asked for; empty when it holds none."""
    body = page.get("body")
    shown = body.get(body_format) if isinstance(body, dict) else None
    return str(shown.get("value") or "") if isinstance(shown, dict) else ""


def issue_url(site: str, key: str) -> str:
    """The one address of an issue the engine writes and accepts."""
    return f"{site.rstrip('/')}/browse/{key}"


def client_from_org(
    org: dict, service: str, *, opener=credentialed_http_mod.no_redirect_open, sleeper=time.sleep
) -> AtlassianClient:
    atlassian = org.get("atlassian") if isinstance(org, dict) else None
    if not isinstance(atlassian, dict):
        raise AtlassianError("org.yaml has no atlassian configuration")
    site = site_url(org)
    timeout = float(atlassian.get("timeout_seconds") or 30)
    return AtlassianClient(
        site,
        _credential(org, service),
        timeout=timeout,
        opener=opener,
        sleeper=sleeper,
    )
