"""Which sources this organisation configured, and which of them reads a link."""

from urllib.parse import urlsplit

from dastlib import atlassian
from dastlib.lookup.atlassian_sources import ConfluenceSource, JiraSource
from dastlib.lookup.models import Document, Extent, LookupRefused, Source
from dastlib.lookup.slack_source import SlackSource


def configured_sources(org: dict) -> tuple[Source, ...]:
    """Every source `org.yaml` names both a site and a credential for."""
    tracker, slack = org.get("atlassian") or {}, org.get("slack") or {}
    sources: list[Source] = [
        source(org) for source in (JiraSource, ConfluenceSource)
        if atlassian.site_url(org) and tracker.get(atlassian.credential_ref_key(source.name))
    ]
    if slack.get("site_url") and slack.get("credential_ref"):
        sources.append(SlackSource(org))
    return tuple(sources)


def _known(sources) -> str:
    return ", ".join(f"{source.name} ({source.site})" for source in sources) or "none"


def open_link(org: dict, url: str, extent: Extent) -> Document:
    sources = configured_sources(org)
    try:
        link = urlsplit(url)
    except ValueError as error:
        raise LookupRefused(f"this is not a link: {error}") from error
    for source in sources:
        if source.owns(link):
            return source.open(link, extent)
    raise LookupRefused(f"no configured source reads {link.hostname or url}; configured: {_known(sources)}")


def search(org: dict, name: str, query: str, *, limit: int) -> list[Document]:
    sources = configured_sources(org)
    for source in sources:
        if source.name == name:
            return source.search(query, limit=limit)
    raise LookupRefused(f"{name} is not configured; configured: {_known(sources)}")
