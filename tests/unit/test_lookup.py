"""What `dast lookup` prints for links and searches, with the services' HTTP answers replaced."""

import base64
import functools
import io
import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest
from dastlib import atlassian
from dastlib.cli import registry as cli_registry
from dastlib.cli.lookup_commands import run_lookup
from dastlib.lookup import registry, slack_source
from slack_sdk import WebClient

SITE, WORKSPACE = "https://tracker.example", "https://team.slack.example"
SLACK_TOKEN = "xoxp-synthetic"


@pytest.fixture
def org(tmp_path):
    store = tmp_path / "credentials.json"
    store.write_text(json.dumps({"reader": {"email": "reader@example.com", "secret": "api-token"},
                                 "slack": {"secret": SLACK_TOKEN}}))
    return {
        "creds_path": str(store),
        "atlassian": {"site_url": SITE, "jira_credential_ref": "reader", "confluence_credential_ref": "reader"},
        "slack": {"site_url": WORKSPACE, "credential_ref": "slack"},
    }


@pytest.fixture
def lookup(org, isolated_dast, capsys):
    def run(*argv):
        args = cli_registry.build_parser().parse_args(["lookup", *argv])
        code = run_lookup(args, SimpleNamespace(settings=SimpleNamespace(org=org)))
        output = capsys.readouterr()
        return code, output.out if code == 0 else output.err

    return run


@pytest.fixture
def atlassian_answers(monkeypatch):
    """Answers by API path; a `(status, body)` tuple is refused with that status."""
    answers = {}

    def opener(request, timeout):
        answer = answers[urlsplit(request.full_url).path]
        if isinstance(answer, tuple):
            status, body = answer
            raise urllib.error.HTTPError(request.full_url, status, "refused", {}, io.BytesIO(json.dumps(body).encode()))
        return io.BytesIO(json.dumps(answer).encode())

    monkeypatch.setattr(atlassian, "client_from_org", functools.partial(atlassian.client_from_org, opener=opener))
    return answers


@pytest.fixture
def slack_answers(monkeypatch):
    """Slack's Web API on a local port, answering by method with a function of the request's fields."""
    answers = {}

    class Api(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"] or 0)).decode()
            fields = {name: values[0] for name, values in parse_qs(body).items()}
            url = urlsplit(self.path)
            fields |= {name: values[0] for name, values in parse_qs(url.query).items()}
            assert self.headers["Authorization"] == f"Bearer {SLACK_TOKEN}"
            status, headers, payload = answers[url.path.rpartition("/")[2]](fields)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode())

        do_GET = do_POST

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    connect = functools.partial(WebClient, base_url=f"http://127.0.0.1:{server.server_port}/api/")
    monkeypatch.setattr(registry, "SlackSource", functools.partial(slack_source.SlackSource, connect=connect))
    yield answers
    server.shutdown()
    server.server_close()


def ok(**payload):
    return 200, {}, {"ok": True, **payload}


ISSUE = {
    "key": "APP-7",
    "fields": {
        "summary": "Timeline API", "status": {"name": "Open"}, "assignee": None,
        "attachment": [{"filename": "scope.pdf"}],
        "issuelinks": [{"type": {"inward": "is blocked by", "outward": "blocks"},
                        "inwardIssue": {"key": "APP-3", "fields": {"summary": "Gateway"}}}],
    },
    "renderedFields": {
        "description": '<p>Spec: <a href="https://tracker.example/wiki/spaces/A/pages/12/Spec">page</a></p>',
        "comment": {"total": 3, "comments": [
            {"author": {"displayName": "Dana"}, "created": "today", "body": "<p>Use the <b>beta</b> stand</p>"}]},
    },
}


@pytest.mark.parametrize("path", ["/browse/APP-7", "/jira/software/projects/APP/boards/1?selectedIssue=APP-7",
                                  "/jira/software/c/projects/APP/issues/APP-7", "/projects/APP/issues/APP-7",
                                  "/jira/servicedesk/projects/APP/queues/custom/12/APP-7"])
def test_an_issue_link_prints_text_comments_and_the_links_to_follow(lookup, atlassian_answers, path):
    atlassian_answers["/rest/api/3/issue/APP-7"] = ISSUE
    code, output = lookup("open", SITE + path)
    assert code == 0
    for expected in ("APP-7 Timeline API", "https://tracker.example/wiki/spaces/A/pages/12/Spec", "Dana", "**beta**",
                     "is blocked by APP-3 Gateway", "scope.pdf", "2 further comments"):
        assert expected in output


def _short_code(page_id):
    packed = page_id.to_bytes(8, "little")
    return base64.b64encode(packed, altchars=b"_-").decode().rstrip("=").rstrip("A")


@pytest.mark.parametrize("page_id", [12, 986776641, 3407872])
def test_every_kind_of_page_link_opens_the_page(lookup, atlassian_answers, page_id):
    atlassian_answers[f"/wiki/api/v2/pages/{page_id}"] = {
        "title": "Spec", "body": {"view": {"value": "<h2>Scope</h2><table><tr><th>API</th></tr></table>"}}}
    for link in (f"/wiki/spaces/A/pages/{page_id}/Spec", f"/wiki/pages/viewpage.action?pageId={page_id}",
                 f"/wiki/x/{_short_code(page_id)}"):
        code, output = lookup("open", SITE + link)
        assert code == 0, output
        assert "## Scope" in output and "API" in output


def test_a_query_jira_does_not_understand_is_not_reported_as_no_matches(lookup, atlassian_answers):
    atlassian_answers["/rest/api/3/search/jql"] = {"issues": []}
    atlassian_answers["/rest/api/3/jql/parse"] = {"queries": [{"errors": ["Field 'nofield' does not exist"]}]}
    code, output = lookup("search", "jira", "nofield = 1")
    assert code == 1 and "nofield" in output
    atlassian_answers["/rest/api/3/jql/parse"] = {"queries": [{"query": "project = APP"}]}
    assert lookup("search", "jira", "project = APP") == (0, "No matches.\n")


def test_a_refused_page_carries_the_services_reason(lookup, atlassian_answers):
    atlassian_answers["/wiki/rest/api/search"] = (400, {"message": "Could not parse cql"})
    code, output = lookup("search", "confluence", "zzz ~~")
    assert code == 1 and "Could not parse cql" in output and "api-token" not in output


def test_page_search_follows_further_pages_up_to_the_limit(lookup, atlassian_answers):
    def row(number):
        return {"title": f"Page {number}", "url": f"/spaces/A/pages/{number}"}

    atlassian_answers["/wiki/rest/api/search"] = {
        "results": [row(1), row(2)], "_links": {"next": "/rest/api/search/more?cursor=second"}}
    atlassian_answers["/wiki/rest/api/search/more"] = {"results": [row(3), row(4)]}
    code, output = lookup("search", "confluence", "type = page", "--limit", "3")
    assert code == 0, output
    assert "Page 3" in output and "Page 4" not in output


def test_a_thread_stays_readable_when_slack_no_longer_knows_an_author(lookup, slack_answers):
    slack_answers["conversations.info"] = lambda fields: ok(channel={"name": "timeline"})
    slack_answers["users.info"] = lambda fields: (200, {}, {"ok": False, "error": "user_not_found"})
    slack_answers["conversations.replies"] = lambda fields: ok(messages=[
        {"ts": "100.000000", "user": "U9", "text": "the decision"}])
    code, output = lookup("open", WORKSPACE + "/archives/C1/p100000000")
    assert code == 0 and "U9: the decision" in output


def test_a_channel_reads_in_order_with_threads_names_and_what_was_left_out(lookup, slack_answers):
    messages = [{"ts": f"{second}.000000", "user": "U1", "text": f"message {second}"}
                for second in (400, 300, 200, 100)]
    messages[1] |= {"reply_count": 1, "files": [{"id": "F1", "name": "design.png"}]}
    slack_answers["conversations.info"] = lambda fields: ok(channel={"name": "timeline"})
    slack_answers["users.info"] = lambda fields: ok(user={"name": "x", "real_name": f"Name {fields['user']}"})
    slack_answers["conversations.replies"] = lambda fields: ok(messages=[
        messages[1], {"ts": "350.000000", "user": "U2", "text": "<@U1> agreed &amp; done"}])
    dropped = iter([ConnectionResetError("the peer closed the connection")])
    limited = iter([(429, {"Retry-After": "0"}, {"ok": False, "error": "ratelimited"})])

    def history(fields):
        if failure := next(dropped, None):
            raise failure
        refused = next(limited, None)
        if refused:
            return refused
        if fields.get("cursor"):
            return ok(messages=messages[2:])
        return ok(messages=messages[:2], has_more=True, response_metadata={"next_cursor": "second"})

    slack_answers["conversations.history"] = history
    code, output = lookup("open", WORKSPACE + "/archives/C1", "--limit", "3")
    assert code == 0, output
    assert "message 100" not in output and "--limit" in output
    order = [output.index(text) for text in ("message 200", "message 300", "@Name U1 agreed & done", "message 400")]
    assert order == sorted(order)
    assert "design.png" in output
    assert "--limit" not in lookup("open", WORKSPACE + "/archives/C1")[1]


@pytest.mark.parametrize("link, thread", [
    ("/archives/C1/p1700000000000100", "1700000000.000100"),
    ("/archives/C1/p1700000005000200?thread_ts=1700000000.000100&cid=C1", "1700000000.000100"),
])
def test_a_message_link_reads_its_whole_thread(lookup, slack_answers, link, thread):
    asked = []
    slack_answers["conversations.info"] = lambda fields: ok(channel={"name": "timeline"})
    slack_answers["users.info"] = lambda fields: ok(user={"name": "dana"})
    slack_answers["conversations.replies"] = lambda fields: asked.append(fields["ts"]) or ok(
        messages=[{"ts": thread, "user": "U1", "text": "the decision"}])
    code, output = lookup("open", WORKSPACE + link)
    assert code == 0 and "the decision" in output
    assert asked == [thread]


def test_slack_search_collects_pages_up_to_the_limit(lookup, slack_answers):
    def search(fields):
        start = int(fields.get("cursor") or 0)
        numbers = range(start, start + int(fields["limit"]))
        rows = [{"channel_name": "timeline", "author_name": "Dana", "message_ts": "100.0", "content": f"hit {number}",
                 "permalink": f"{WORKSPACE}/archives/C1/p{number}"} for number in numbers]
        return ok(results={"messages": rows}, response_metadata={"next_cursor": str(start + len(rows))})

    slack_answers["assistant.search.context"] = search
    code, output = lookup("search", "slack", "timeline", "--limit", "25")
    assert code == 0
    assert "hit 24" in output and "hit 25" not in output


def test_a_missing_scope_is_named(lookup, slack_answers):
    slack_answers["conversations.info"] = lambda fields: (
        200, {}, {"ok": False, "error": "missing_scope", "needed": "groups:read"})
    code, output = lookup("open", WORKSPACE + "/archives/G1")
    assert code == 1 and "groups:read" in output and SLACK_TOKEN not in output


def test_text_that_is_not_a_link_is_refused_by_name(lookup):
    code, output = lookup("open", "https://[tracker")
    assert code == 1 and "not a link" in output


def test_a_link_no_source_reads_says_what_is_configured(lookup):
    code, output = lookup("open", "https://docs.example/document")
    assert code == 1
    assert "docs.example" in output and SITE in output and WORKSPACE in output


def test_only_configured_sources_are_offered(org):
    assert [source.name for source in registry.configured_sources(org)] == ["jira", "confluence", "slack"]
    del org["slack"]["credential_ref"], org["atlassian"]["jira_credential_ref"]
    assert [source.name for source in registry.configured_sources(org)] == ["confluence"]
    assert registry.configured_sources({}) == ()
