"""Prove the external accesses a run depends on, before the run depends on them.

Every access here is one the organisation config declares, so a profile or a credential added there is
checked without an edit to this module.

An access that is gone otherwise shows up as a source that contributed nothing, which reads as a smaller
estate rather than as a broken credential. So each one is stated at the start of a run, the same way
whether the answer is yes or no, before a reduced pool can be mistaken for the whole of it.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess

from dastlib import atlassian as atlassian_mod, kernel as kernel_mod, org_config as org_config_mod

#: How long one identity call may take. An identity endpoint that has not answered by then is
#: unavailable for this purpose whatever it is doing, and the run has an answer to record either way.
IDENTITY_TIMEOUT_SECONDS = 30


@dataclasses.dataclass(frozen=True)
class Access:
    """One external access the config declares, and whether it currently works.

    `name` is `<kind>:<config identifier>` so the log line names the config entry to fix.
    """

    name: str
    ok: bool
    detail: str


def _aws_profiles(org):
    """Every declared profile, through the module that owns that config block.

    Read inline instead, a block `org_config` would refuse reads here as "none declared" — the preflight
    would report nothing wrong for precisely the configuration error it exists to surface.
    """
    return sorted(org_config_mod.aws_profiles(org))


def _atlassian_refs(org):
    """Each Atlassian service the config names, with its credential ref, de-duplicated by ref.

    By ref rather than by service: one API token covers the whole Atlassian site, so two services
    pointing at one ref are one access and one call.

    The service names come from `atlassian.SERVICES`, so the key convention has one owner: recovered by
    slicing a suffix instead, a change to that convention would leave this finding no refs and reporting
    nothing wrong.
    """
    atlassian = (org.get("atlassian") or {}) if isinstance(org, dict) else {}
    by_ref = {}
    for service in atlassian_mod.SERVICES:
        ref = str(atlassian.get(atlassian_mod.credential_ref_key(service)) or "")
        if ref:
            by_ref.setdefault(ref, []).append(service)
    return [(ref, sorted(services)) for ref, services in sorted(by_ref.items())]


def _check_aws(profile, *, run=None):
    # Resolved at the call rather than captured as a default: a default binds the function this module
    # imported, so a caller — or a test — replacing `subprocess.run` would be running against the real
    # CLI while believing it had substituted one.
    run = run or subprocess.run
    try:
        completed = run(
            ["aws", "sts", "get-caller-identity", "--profile", profile, "--output", "json"],
            capture_output=True, text=True, timeout=IDENTITY_TIMEOUT_SECONDS, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return Access(f"aws:{profile}", False, f"the identity call did not complete: {error}")
    if completed.returncode != 0:
        # The CLI's own message names which of the many causes it was — an expired SSO session, an
        # unknown profile, a denied role — and that is what decides who fixes it.
        return Access(f"aws:{profile}", False, kernel_mod.one_line(
            completed.stderr or f"exit {completed.returncode}", 200))
    try:
        identity = json.loads(completed.stdout)
    except ValueError as error:
        return Access(f"aws:{profile}", False, f"the identity response was not JSON: {error}")
    return Access(f"aws:{profile}", True, f"account {identity.get('Account') or 'unknown'}")


def _check_atlassian(org, ref, services):
    served = "/".join(services)
    try:
        # Whichever service names this ref: one site, one credential, and the identity endpoint needs
        # no product permission, so a 401 here is the credential and never the rights it was granted.
        client = atlassian_mod.client_from_org(org, services[0])
        identity = client.request_json("/rest/api/3/myself")
    except atlassian_mod.AtlassianError as error:
        return Access(f"atlassian:{ref}", False, f"{served}: {error}")
    return Access(
        f"atlassian:{ref}", True,
        f"{served} as {identity.get('emailAddress') or identity.get('accountId') or 'unknown'}")


def check(org, *, run=None):
    """Every declared access, checked, printed as it is decided, and answered as a list.

    Printed here because the caller runs this inside the stage runner, which turns each line into a
    durable run event: that is the run's operator log, and a second channel for the same fact could
    disagree with it.
    """
    try:
        aws = _aws_profiles(org)
    except org_config_mod.AwsProfilesInvalid as error:
        # A block that cannot be read is a configuration error, not an absence of AWS: reported as one
        # unavailable access rather than as a clean "none declared".
        aws, refused = [], Access("aws:profiles", False, f"aws.profiles cannot be read: {error}")
    else:
        refused = None
    accesses = [] if refused is None else [refused]
    accesses += [_check_aws(profile, run=run) for profile in aws]
    accesses += [_check_atlassian(org, ref, services) for ref, services in _atlassian_refs(org)]
    for access in accesses:
        print(f"access {access.name}: {'ok' if access.ok else 'unavailable'} — {access.detail}")
    if not accesses:
        print("access: the organisation config declares no AWS profile and no Atlassian credential")
    return accesses
