"""`dast lookup`: read the organisation's issues, pages and discussions."""

import sys
from datetime import date
from enum import StrEnum

from dastlib.cli.arguments import positive_int
from dastlib.lookup import registry
from dastlib.lookup.models import Extent, LookupRefused, SourceName

DEFAULT_MESSAGES, DEFAULT_MATCHES = 500, 20


class LookupAction(StrEnum):
    OPEN = "open"
    SEARCH = "search"


def configure_lookup(parser):
    actions = parser.add_subparsers(dest="lookup_action", required=True)
    opened = actions.add_parser(LookupAction.OPEN, help="print the issue, page, thread or channel a link addresses")
    opened.add_argument("url")
    opened.add_argument("--since", type=date.fromisoformat, help="a channel's messages from this day on (YYYY-MM-DD)")
    opened.add_argument("--limit", type=positive_int, default=DEFAULT_MESSAGES,
                        help="a channel's newest messages to read")
    searched = actions.add_parser(LookupAction.SEARCH, help="print matches with their links")
    searched.add_argument("source", choices=list(SourceName))
    searched.add_argument("query", help="JQL for jira, CQL for confluence, words or a question for slack")
    searched.add_argument("--limit", type=positive_int, default=DEFAULT_MATCHES)


def run_lookup(args, runtime):
    org = runtime.settings.org
    try:
        if args.lookup_action == LookupAction.OPEN:
            documents = [registry.open_link(org, args.url, Extent(args.limit, args.since))]
        else:
            documents = registry.search(org, args.source, args.query, limit=args.limit)
    except LookupRefused as refusal:
        print(refusal, file=sys.stderr)
        return 1
    print("\n".join(map(str, documents)) or "No matches.")
    return 0
