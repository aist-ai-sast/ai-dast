import base64
import http.client
import io
import json
import urllib.error

import pytest
from dastlib import atlassian, credentialed_http as credentialed_http_mod


class _Response:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit):
        return self.payload[:limit]


def test_issue_create_timeout_is_not_retried_by_the_transport():
    calls = []

    def timeout(request, **_kwargs):
        calls.append(request)
        raise TimeoutError("response lost after commit")

    client = atlassian.AtlassianClient("https://tracker.example", atlassian.AtlassianCredential("writer", "secret"),
                                        opener=timeout, sleeper=lambda _delay: None)
    with pytest.raises(atlassian.AtlassianError):
        client.request_json("/rest/api/3/issue", method="POST", payload={"fields": {}})
    assert len(calls) == 1


def test_a_refusal_whose_explanation_breaks_off_is_still_a_refusal():
    class Broken(io.BytesIO):
        def read(self, *_limit):
            raise http.client.IncompleteRead(b"")

    def refuse(request, **_kwargs):
        raise urllib.error.HTTPError(request.full_url, 400, "refused", {}, Broken())

    client = atlassian.AtlassianClient("https://tracker.example", atlassian.AtlassianCredential("reader", "secret"),
                                        opener=refuse)
    with pytest.raises(atlassian.AtlassianError, match="HTTP 400"):
        client.request_json("/rest/api/3/issue/APP-1")


def test_jira_enhanced_search_paginates_with_next_page_token():
    requests = []
    pages = iter(
        [
            {"issues": [{"key": "SEC-1"}], "nextPageToken": "next"},
            {"issues": [{"key": "SEC-2"}]},
        ]
    )

    def opener(request, timeout):
        requests.append(json.loads(request.data))
        return _Response(next(pages))

    client = atlassian.AtlassianClient(
        "https://tracker.example",
        atlassian.AtlassianCredential("reader@example.com", "api-token"),
        opener=opener,
    )
    issues = client.jira_search("project = SEC", fields=["summary"], page_size=1, limit=10)

    assert [issue["key"] for issue in issues] == ["SEC-1", "SEC-2"]
    assert "nextPageToken" not in requests[0]
    assert requests[1]["nextPageToken"] == "next"


def test_retry_after_is_bounded_and_token_never_appears_in_error():
    sleeps = []
    calls = 0

    def opener(request, timeout):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise urllib.error.HTTPError(request.full_url, 429, "rate limited", {"Retry-After": "120"}, io.BytesIO())
        return _Response({"issues": []})

    client = atlassian.AtlassianClient(
        "https://tracker.example",
        atlassian.AtlassianCredential("reader@example.com", "super-secret-token"),
        opener=opener,
        sleeper=sleeps.append,
    )
    assert client.jira_search("project = SEC", fields=[], page_size=100, limit=100) == []
    assert sleeps == [30.0]

    def rejected(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 401, "unauthorized", {}, io.BytesIO())

    refusing_client = atlassian.AtlassianClient(
        "https://tracker.example",
        atlassian.AtlassianCredential("reader@example.com", "super-secret-token"),
        attempts=1,
        opener=rejected,
    )
    try:
        refusing_client.jira_search("project = SEC", fields=[], page_size=100, limit=100)
    except atlassian.AtlassianError as error:
        rendered = str(error)
        assert "super-secret-token" not in rendered
        assert refusing_client._authorization() not in rendered
        assert "HTTP 401" in rendered
    else:
        raise AssertionError("an authentication refusal was reported as a successful Jira read")


def test_site_origin_rejects_embedded_credentials_query_and_fragment():
    credential = atlassian.AtlassianCredential("reader@example.com", "api-token")

    for site_url in (
        "https://reader:token@tracker.example",
        "https://tracker.example?tenant=other",
        "https://tracker.example#other",
    ):
        try:
            atlassian.AtlassianClient(site_url, credential)
        except atlassian.AtlassianError as error:
            assert "HTTPS site origin" in str(error)
        else:
            raise AssertionError(f"unsafe site origin was accepted: {site_url}")


def test_org_credentials_drive_both_read_only_atlassian_business_calls(tmp_path):
    """A deployed org supplies refs, not inline tokens: the real factory resolves each ref, builds
    Basic auth, calls the Jira/Confluence read endpoints, and refuses redirect forwarding."""
    credentials = tmp_path / "credentials.json"
    credentials.write_text(
        json.dumps(
            {
                "jira-reader": {"email": "jira@example.com", "secret": "jira-api-token"},
                "confluence-reader": {"email": "wiki@example.com", "secret": "wiki-api-token"},
            }
        ),
        encoding="utf-8",
    )
    org = {
        "creds_path": str(credentials),
        "atlassian": {
            "site_url": "https://tracker.example",
            "jira_credential_ref": "jira-reader",
            "confluence_credential_ref": "confluence-reader",
        },
    }
    requests = []

    def opener(request, timeout):
        requests.append(request)
        if request.full_url.endswith("/rest/api/3/search/jql"):
            return _Response({"issues": []})
        if request.full_url.endswith("/wiki/api/v2/pages/123?body-format=storage"):
            return _Response({"id": "123", "body": {"storage": {"value": "<p>owned</p>"}}})
        raise AssertionError(f"unexpected Atlassian request: {request.full_url}")

    jira = atlassian.client_from_org(org, "jira", opener=opener)
    assert jira.jira_search("project = SEC", fields=["summary"], page_size=100, limit=100) == []
    confluence = atlassian.client_from_org(org, "confluence", opener=opener)
    assert confluence.confluence_page("123")["id"] == "123"

    expected_jira = "Basic " + base64.b64encode(b"jira@example.com:jira-api-token").decode()
    expected_wiki = "Basic " + base64.b64encode(b"wiki@example.com:wiki-api-token").decode()
    assert requests[0].get_header("Authorization") == expected_jira
    assert requests[1].get_header("Authorization") == expected_wiki
    # The default this function binds, not a handler the case builds: a client that went back to a
    # redirect-following opener would replay the Basic credential to whatever origin a 3xx names.
    assert atlassian.client_from_org(org, "jira")._opener is credentialed_http_mod.no_redirect_open
