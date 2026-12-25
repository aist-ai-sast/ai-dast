"""What every configured source answers with, whatever service it reads."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from urllib.parse import SplitResult


class SourceName(StrEnum):
    JIRA = "jira"
    CONFLUENCE = "confluence"
    SLACK = "slack"


class LookupRefused(RuntimeError):
    """The source could not answer; the message says why and carries no credential."""


@dataclass(frozen=True)
class Document:
    """A whole page, issue or discussion, or the excerpt a search found of one."""

    title: str
    url: str
    text: str

    def __str__(self) -> str:
        return f"# {self.title}\n{self.url}\n\n{self.text.strip()}\n"


@dataclass(frozen=True)
class Extent:
    """How much of a discussion to read: its newest `limit` messages, none older than `since`."""

    limit: int
    since: date | None = None


class Source(ABC):
    """One service the organisation configured. Creating it reads no credential and sends no request."""

    name: SourceName
    #: The query language `search` takes, as research has to write it.
    query_language: str
    site: str

    @abstractmethod
    def owns(self, link: SplitResult) -> bool:
        """Whether this source is the one that reads `link`."""

    @abstractmethod
    def open(self, link: SplitResult, extent: Extent) -> Document:
        """The document `link` addresses."""

    @abstractmethod
    def search(self, query: str, *, limit: int) -> list[Document]:
        """At most `limit` matches, each with its address."""
