"""Slack discussions through Slack's own client.

Every command loads this module and only reading Slack needs its client, so the client is imported on use.
"""

import html
from contextlib import contextmanager
from datetime import UTC, datetime
from itertools import islice
from urllib.parse import parse_qs, urlsplit

from dastlib.credentials_store import CredentialsUnavailable, stored_records
from dastlib.lookup.models import Document, Extent, LookupRefused, Source, SourceName

#: Where the desktop and browser clients address a conversation, whatever the workspace.
CLIENT_HOST = "app.slack.com"
#: The largest page Slack recommends for a conversation, and the largest one its search serves.
MESSAGE_PAGE, SEARCH_PAGE = 200, 20
RATE_LIMIT_RETRIES = 5
#: Slack no longer tells who this author was; what they wrote is still readable.
UNKNOWN_AUTHOR = {"user_not_found", "user_not_visible", "users_not_found"}


@contextmanager
def _answered():
    from slack_sdk.errors import SlackApiError, SlackClientError

    try:
        yield
    except SlackApiError as error:
        needed = error.response.get("needed")
        raise LookupRefused(f"Slack refused: {error.response.get('error')}"
                            + (f"; the token needs {needed}" if needed else "")) from error
    except (SlackClientError, OSError) as error:
        raise LookupRefused(f"Slack could not be reached: {error}") from error
    except CredentialsUnavailable as error:
        raise LookupRefused(str(error)) from error


class SlackSource(Source):
    name = SourceName.SLACK
    query_language = "words or a question"

    def __init__(self, org: dict, *, connect=None):
        self._org = org
        self._connect = connect
        self.site = str(org["slack"]["site_url"]).rstrip("/")

    def _client(self):
        from slack_sdk import WebClient
        from slack_sdk.http_retry.builtin_handlers import RateLimitErrorRetryHandler

        ref = str(self._org["slack"]["credential_ref"])
        token = stored_records([ref], self._org.get("creds_path"))[ref].get("secret")
        if not token:
            raise CredentialsUnavailable(f"the credentials record {ref} holds no secret")
        client = (self._connect or WebClient)(token=token)
        client.retry_handlers.append(RateLimitErrorRetryHandler(max_retry_count=RATE_LIMIT_RETRIES))
        return client

    def owns(self, link):
        return link.hostname in {urlsplit(self.site).hostname, CLIENT_HOST}

    def open(self, link, extent: Extent):
        channel, thread = self._address(link)
        with _answered():
            client = self._client()
            name = client.conversations_info(channel=channel)["channel"]["name"]
            reader = _Transcript(client, channel)
            if thread:
                return Document(f"Thread in #{name}", link.geturl(), reader.thread(thread))
            return Document(f"#{name}", f"{self.site}/archives/{channel}", reader.channel(extent))

    def search(self, query, *, limit):
        with _answered():
            client, found, cursor = self._client(), [], None
            while len(found) < limit:
                page = client.assistant_search_context(
                    query=query, channel_types=["public_channel"], cursor=cursor,
                    limit=min(SEARCH_PAGE, limit - len(found)))
                found += page["results"]["messages"]
                cursor = (page.get("response_metadata") or {}).get("next_cursor")
                if not cursor:
                    break
        return [Document(f"#{row['channel_name']}, {row['author_name']}, {_moment(row['message_ts'])}",
                         row["permalink"], html.unescape(row["content"])) for row in found[:limit]]

    @staticmethod
    def _address(link) -> tuple[str, str]:
        """The channel a link names, and the thread in it when the link points at a message."""
        parts = link.path.strip("/").split("/")
        if parts[0] == "archives" and len(parts) > 1:
            message = parts[2].removeprefix("p") if len(parts) > 2 else ""
            thread = parse_qs(link.query).get("thread_ts", [""])[0]
            return parts[1], thread or (f"{message[:-6]}.{message[-6:]}" if message else "")
        if parts[0] == "client" and len(parts) > 2:
            thread = parts[4].partition("-")[2] if parts[3:4] == ["thread"] and len(parts) > 4 else ""
            return parts[2], thread
        raise LookupRefused("this Slack link names no channel or message")


class _Transcript:
    """Messages as text in reading order, with their authors' names and thread replies."""

    def __init__(self, client, channel: str):
        self._client = client
        self._channel = channel
        self._names: dict[str, str] = {}

    def thread(self, timestamp: str) -> str:
        return self._text(self._replies(timestamp))

    def channel(self, extent: Extent) -> str:
        oldest = datetime.combine(extent.since, datetime.min.time(), UTC).timestamp() if extent.since else 0
        pages = self._client.conversations_history(
            channel=self._channel, oldest=str(oldest), latest=str(datetime.now(UTC).timestamp()), limit=MESSAGE_PAGE)
        newest = list(islice((message for page in pages for message in page["messages"]), extent.limit + 1))
        messages = newest[:extent.limit]
        # Gathered before rendering, so a mention of anyone who wrote here reads as their name.
        threads = [self._replies(message["ts"]) if message.get("reply_count") else [message]
                   for message in reversed(messages)]
        scope = f"{len(messages)} messages, oldest first, each followed by its thread."
        if len(newest) > extent.limit:
            scope += " Older ones exist: raise --limit to read them."
        for thread in threads:
            self._learn(thread)
        return "\n\n".join([scope, *map(self._text, threads)])

    def _replies(self, timestamp) -> list[dict]:
        pages = self._client.conversations_replies(channel=self._channel, ts=timestamp, limit=MESSAGE_PAGE)
        return [message for page in pages for message in page["messages"]]

    def _learn(self, messages):
        for user in {message["user"] for message in messages if message.get("user")} - self._names.keys():
            self._names[user] = self._name(user)

    def _name(self, user: str) -> str:
        from slack_sdk.errors import SlackApiError

        try:
            profile = self._client.users_info(user=user)["user"]
        except SlackApiError as error:
            if error.response.get("error") not in UNKNOWN_AUTHOR:
                raise
            return user
        return profile.get("real_name") or profile["name"]

    def _text(self, messages) -> str:
        self._learn(messages)
        return "\n".join(
            ("    " if index else "") + self._line(message) for index, message in enumerate(messages))

    def _line(self, message) -> str:
        author = self._names.get(message.get("user", "")) or message.get("username") or "app"
        parts = [message.get("text") or "", *(
            item.get("text") or item.get("fallback") or "" for item in message.get("attachments") or ())]
        text = html.unescape("\n".join(filter(None, parts)))
        for user, name in self._names.items():
            text = text.replace(f"<@{user}>", f"@{name}")
        files = "".join(f"\n[file, not readable here: {item.get('name') or item['id']}]"
                        for item in message.get("files") or ())
        return f"[{_moment(message['ts'])}] {author}: {text}{files}"


def _moment(timestamp: str) -> str:
    return datetime.fromtimestamp(float(timestamp), UTC).strftime("%Y-%m-%d %H:%M")
