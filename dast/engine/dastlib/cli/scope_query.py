"""`dast scope`: the engagement boundary's exclusions applied to what a check found, for the corpus to call.

The one exclusion rule is `host_scope.excluded`, asked through the run's boundary statement
(`workflow.facts.engagement_boundary`): a host the boundary's `in_scope` or `production` lists outranks any
entry. A check hands this command the URL list it is about to send to, or asks it for the pattern a crawler's
own out-of-scope option takes, so no second implementation of the rule exists beside the engine's.
"""

from __future__ import annotations

import io
import sys

from dastlib import current_run as current_run_mod
from dastlib.domain import host_scope as host_scope_mod
from dastlib.registry import targets as targets_mod
from dastlib.workflow import facts as facts_mod

#: What `dast scope` answers: a filtered URL list, or the pattern a crawler takes.
ACTIONS = ("filter", "crawler-pattern")


def configure_scope(parser):
    parser.add_argument(
        "action",
        choices=ACTIONS,
        help=(
            "filter: read URLs or hosts one per line on stdin and print every line whose host the engagement "
            "does not exclude, naming each excluded host once on stderr; crawler-pattern: print one RE2 "
            "pattern matching a URL on an excluded host, for a crawler's out-of-scope option (empty when the "
            "engagement excludes nothing)"
        ),
    )
    parser.add_argument(
        "--run",
        default="",
        help="the run to answer for; defaults to the run this session armed",
    )


def run_scope(args, runtime):
    """Answer one `dast scope` action for the armed run; 4 when no run or no boundary can be read."""
    layout = runtime.layout
    run_id = (args.run or "").strip() or (current_run_mod.read_for_session(layout.history_dir) or "")
    if not run_id:
        print("no run is armed, so there is no engagement boundary to apply. Pass --run.", file=sys.stderr)
        return 4
    try:
        boundary = facts_mod.engagement_boundary(layout.runs_dir, run_id)
    except targets_mod.EngagementSpecUnreadable as unreadable:
        print(f"cannot read run {run_id!r}'s engagement boundary: {unreadable}", file=sys.stderr)
        return 4
    if args.action == "crawler-pattern":
        if any("/" in host_scope_mod.canonical_exclusion(entry) for entry in boundary.excluded):
            print("an excluded range is no URL pattern; filter the crawl's output with `dast scope filter`",
                  file=sys.stderr)
        print(host_scope_mod.excluded_url_pattern(
            boundary.excluded, kept=(*boundary.in_scope, *boundary.production)))
        return None
    _filter(boundary, io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace"))
    return None


def _filter(boundary, lines):
    """Print every line whose host is not excluded, unchanged; name each excluded host once on stderr."""
    named = set()
    for raw in lines:
        line = raw.rstrip("\n")
        host = host_scope_mod.url_host(line)
        # A host no canonical spelling reads (a malformed `xn--` label) cannot be judged, so it is not sent.
        entry = (boundary.exclusion_of(host) or "") if host_scope_mod.canonical_host(host) else (
            "a name no host reading admits" if host else "")
        if not entry:
            print(line)
        elif host not in named:
            named.add(host)
            print(f"[scope] {host} is excluded ({entry}) — dropped, nothing is sent to it", file=sys.stderr)
