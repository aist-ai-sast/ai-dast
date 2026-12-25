"""Jira issues and Confluence pages through the engine's Atlassian client."""

import base64
import binascii
from contextlib import contextmanager
from urllib.parse import SplitResult, parse_qs, urlsplit

from dastlib import atlassian
from dastlib.lookup.models import Document, Extent, LookupRefused, Source, SourceName


@contextmanager
def _answered():
    try:
        yield
    except atlassian.AtlassianError as error:
        raise LookupRefused(str(error)) from error


def _markdown(html) -> str:
    from markdownify import markdownify  # Every command loads this module; only reading a link needs the library.

    return markdownify(str(html or ""), heading_style="ATX").strip()


class _AtlassianSource(Source):
    def __init__(self, org: dict):
        self._org = org
        self.site = atlassian.site_url(org)

    def _client(self) -> atlassian.AtlassianClient:
        return atlassian.client_from_org(self._org, self.name)

    def _on_site(self, link: SplitResult) -> bool:
        return link.hostname == urlsplit(self.site).hostname


class JiraSource(_AtlassianSource):
    name = SourceName.JIRA
    query_language = "JQL"

    def owns(self, link):
        return self._on_site(link) and not link.path.startswith("/wiki/")

    def open(self, link, extent: Extent):
        key = self._issue_key(link)
        with _answered():
            issue = self._client().jira_issue(key)
        return Document(f"{issue['key']} {issue['fields'].get('summary') or ''}", self._address(issue["key"]),
                        self._issue_text(issue))

    def search(self, query, *, limit):
        with _answered():
            client = self._client()
            issues = client.jira_search(
                query, fields=["summary", "status", "issuetype", "updated"], page_size=min(limit, 100), limit=limit)
            errors = [] if issues else client.jira_query_errors(query)
        if errors:
            raise LookupRefused("Jira does not accept this query: " + " ".join(errors))
        return [Document(
            f"{issue['key']} {issue['fields'].get('summary') or ''}", self._address(issue["key"]),
            f"{_named(issue['fields'], 'issuetype')}, {_named(issue['fields'], 'status')}, "
            f"updated {issue['fields'].get('updated') or 'unknown'}",
        ) for issue in issues]

    def _address(self, key):
        return atlassian.issue_url(self.site, key)

    @staticmethod
    def _issue_key(link) -> str:
        """The issue a link selects or, whatever view it opens, the last part of its path that is an issue key."""
        named = [*parse_qs(link.query).get("selectedIssue", ()), *reversed(link.path.split("/"))]
        for part in named:
            project, _, number = part.partition("-")
            if number.isdecimal() and project[:1].isalpha() and project.replace("_", "").isalnum():
                return part
        raise LookupRefused("this Jira link names no issue; search for the issue with JQL instead")

    def _issue_text(self, issue) -> str:
        fields, rendered = issue["fields"], issue.get("renderedFields") or {}
        lines = [f"{label}: {value}" for label, value in (
            ("Type", _named(fields, "issuetype")), ("Status", _named(fields, "status")),
            ("Priority", _named(fields, "priority")),
            ("Assignee", _named(fields, "assignee", "displayName")),
            ("Reporter", _named(fields, "reporter", "displayName")),
            ("Labels", ", ".join(fields.get("labels") or ())),
            ("Parent", _reference(fields.get("parent"))),
        ) if value]
        lines += [f"Subtask: {_reference(item)}" for item in fields.get("subtasks") or ()]
        for relation in fields.get("issuelinks") or ():
            direction = "outward" if relation.get("outwardIssue") else "inward"
            lines.append(f"Link: {relation['type'][direction]} {_reference(relation[direction + 'Issue'])}")
        lines += [f"Attachment (not readable here): {item['filename']}" for item in fields.get("attachment") or ()]
        sections = ["\n".join(lines), "## Description\n\n" + (_markdown(rendered.get("description")) or "None.")]
        comments = rendered.get("comment") or {}
        shown = comments.get("comments") or ()
        for comment in shown:
            author = (comment.get("author") or {}).get("displayName") or "unknown"
            sections.append(f"## Comment by {author}, {comment.get('created')}\n\n{_markdown(comment.get('body'))}")
        if comments.get("total", 0) > len(shown):
            sections.append(f"{comments['total'] - len(shown)} further comments are not shown; open the issue itself.")
        return "\n\n".join(sections)


class ConfluenceSource(_AtlassianSource):
    name = SourceName.CONFLUENCE
    query_language = "CQL"

    def owns(self, link):
        return self._on_site(link) and link.path.startswith("/wiki/")

    def open(self, link, extent: Extent):
        page_id = self._page_id(link)
        with _answered():
            page = self._client().confluence_page(page_id, body_format="view")
        return Document(page["title"], f"{self.site}/wiki/pages/viewpage.action?pageId={page_id}",
                        _markdown(atlassian.page_body(page, "view")) or "The page is empty.")

    def search(self, query, *, limit):
        with _answered():
            rows = self._client().confluence_search(query, limit=limit)
        return [Document(row["title"], f"{self.site}/wiki{row['url']}",
                         f"{row.get('excerpt') or ''}\nupdated {row.get('lastModified') or 'unknown'}") for row in rows]

    @staticmethod
    def _page_id(link) -> str:
        parts = link.path.strip("/").split("/")
        named = parse_qs(link.query).get("pageId")
        if named:
            return named[0]
        if "pages" in parts[:-1] and (identity := parts[parts.index("pages") + 1]).isdigit():
            return identity
        if parts[1:2] == ["x"] and len(parts) > 2:
            return _short_link_page(parts[2])
        raise LookupRefused("this Confluence link names no page; search for the page with CQL instead")


def _short_link_page(code: str) -> str:
    """The page id Confluence packs into `/wiki/x/<code>`: its little-endian bytes in base64, without the zeros."""
    try:
        packed = base64.b64decode(code.ljust(11, "A") + "=", altchars=b"_-", validate=True)
    except (binascii.Error, ValueError) as error:
        raise LookupRefused("this Confluence short link is not valid") from error
    return str(int.from_bytes(packed, "little"))


def _named(fields, name, attribute="name") -> str:
    return str((fields.get(name) or {}).get(attribute) or "")


def _reference(issue) -> str:
    return f"{issue['key']} {(issue.get('fields') or {}).get('summary') or ''}".strip() if issue else ""
