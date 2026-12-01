"""Reading one value out of an ad-hoc `ansible` run's stdout.

`deployment/deploy` asks the gateway for its revision marker with `ansible … -m slurp`. Ad-hoc runs
use the `minimal` callback regardless of `stdout_callback`/`result_format` in `ansible.cfg` (those
govern `ansible-playbook`), so the output is one `<host> | <STATUS> => {json}` block per host.

Scraping that with a regex for `"content": "…"` matches any line carrying those characters — a
second host, a warning, a `-v` run — and concatenating the matches produces a value that decodes to
nothing recognisable. The failure is silent and shaped exactly like "the host has no marker", which
is the branch that lets a release skip its drift check. So the parse is here, as a pure function
with tests, rather than inline in the shell.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum

# The separator the minimal callback puts between its header and the JSON result body.
_SEPARATOR = " => "


class AnsibleResultError(Exception):
    """The output is not a shape this can read a result out of."""


class SucceededStatus(StrEnum):
    """The header statuses Ansible's minimal callback prints for a host whose module ran."""

    SUCCESS = "SUCCESS"
    CHANGED = "CHANGED"


@dataclass(frozen=True)
class HostResult:
    host: str
    #: As printed: text, because Ansible owns the vocabulary and prints failure statuses not listed here.
    status: str
    result: dict

    @property
    def ok(self) -> bool:
        return self.status in set(SucceededStatus)


def parse_adhoc_output(stdout: str) -> list[HostResult]:
    """Every `<host> | <STATUS> => {json}` block in an ad-hoc run's stdout, in order.

    Blocks are found by their header rather than by brace counting: the JSON body is pretty-printed
    across many lines, so a line-oriented scan cannot bound it, but `json.JSONDecoder.raw_decode`
    stops exactly at the end of one document and reports where.
    """
    results: list[HostResult] = []
    decoder = json.JSONDecoder()
    position = 0
    while True:
        separator = stdout.find(_SEPARATOR, position)
        if separator == -1:
            return results

        header = stdout[:separator].rsplit("\n", 1)[-1] if position == 0 else \
            stdout[position:separator].rsplit("\n", 1)[-1]
        host, _, status = header.partition(" | ")

        body_start = separator + len(_SEPARATOR)
        try:
            body, consumed = decoder.raw_decode(stdout, body_start)
        except ValueError:
            # A header with no JSON after it (a plain-text failure line). Skip past it and keep
            # looking rather than treating the whole output as unreadable.
            position = body_start
            continue

        if isinstance(body, dict):
            results.append(HostResult(host=host.strip(), status=status.strip(), result=body))
        position = consumed


def slurped_content(stdout: str) -> str | None:
    """The single decoded `content` a `slurp` returned, or None when no host reported one.

    Raises when more than one host answered: the caller asks one gateway for one marker, and
    silently taking the first of several would report one host's revision as the deployment's.
    """
    results = [r for r in parse_adhoc_output(stdout) if r.ok and "content" in r.result]
    if not results:
        return None
    if len(results) > 1:
        raise AnsibleResultError(
            f"{len(results)} hosts returned a marker ({', '.join(r.host for r in results)}); "
            "the release path expects exactly one gateway"
        )
    return str(results[0].result["content"])
