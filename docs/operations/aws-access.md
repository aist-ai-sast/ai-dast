# AWS access

Some targets are cloud-backed: resolving which stands exist, which build is deployed on each, and
what the cloud's own security services already observed all require AWS access. That access avoids a
static key on disk wherever the cloud team can supply an alternative — an interactive SSO session or a
certificate. Where it can supply neither yet, a profile may instead hold a long-lived key, used
directly or to assume a role; that path is named as such below.

![The ways a cloud profile obtains credentials](../assets/aws-access.svg)

## Where profiles are declared

The organisation configuration is the one place a profile is defined, and how it is declared says
how its credentials are obtained. Everywhere else — a target's environment tier, the perimeter asset
sources, a deployment setting — a profile name is a *reference*.

An undeclared reference is refused rather than treated as "this one has no cloud". The declaration is
what decides whether a run needs an interactive login at all, so an undeclared name would mean the
login gate silently does not happen. A target's reference is caught when its specification is
validated and again on every load during a run; a deployment setting's reference is caught at deploy
time.

## The interactive path

The profile is declared as needing a person, and one logs in once on the host, as the account that
runs scans:

```bash
sudo -u <runner> aws sso login --profile <profile>
```

A timer then fires every twenty minutes to keep that cached session warm, staying comfortably under
the one-hour access-token lifetime so the token is never left expired between ticks. It runs as that
same account, directly on the host — the gateway container has no cloud configuration and cannot
have one, since its filesystem is read-only and it holds no operator credentials by design.

Two failure modes are worth knowing, because both look healthy:

- The timer can only refresh a session that is refreshable. That depends on the account's own cloud
  configuration having a session block behind the profile; a plain profile without one cannot be
  kept warm this way and will simply go cold.
- If the timer fires a command at a path that does not exist on this host, every tick fails while
  the timer itself still reports as healthy. So check the *unit's* recent status, not the timer's:

```bash
systemctl list-timers 'aws-sso-keepalive@*'
systemctl status 'aws-sso-keepalive@<profile>.service' --no-pager
```

An unattended run fails closed when its policy requires cloud access and the session is unavailable.
It does not proceed with reduced coverage and call that a result.

## The certificate-backed path

The profile is declared as certificate-backed, and no person is involved at run time. A certificate
and private key are placed on the host once, by an operator, and the profile is configured so that
every call exchanges them for a short-lived session.

The deployment asserts both files exist, restricts the key to the scanning account, and then proves
the profile actually works before finishing. With no such profile declared, none of this runs and a
clean machine deploys in full.

**What this exposes.** The long-lived secret is the private key, not the session. The session lasts
as long as the profile declares and is never written to disk; the key sits on the host for the
certificate's life, readable only by the account the unattended agent runs as. Credentials are not
cached — each call mints a new session — and the helper's local-service mode is deliberately unused,
because it would hand credentials to any process that can reach the loopback interface.

**What a cloud team supplies.** The trust anchor, the profile and role identifiers, the certificate
and key, and the region the trust anchor lives in. Confirm the host can reach the credential
exchange endpoint before switching a profile over.

## The access-key path (interim)

The profile is declared `access-key`, for the case where the cloud team can supply neither an SSO
session nor a certificate yet but has issued a long-lived IAM access key. The key is used directly, or
to assume a role — the engine does not distinguish; it only calls `aws --profile <name>`. It is
non-interactive and no person is involved at run time.

Like an SSO profile, the declaration in the organisation config is only `{source: access-key}`: the
profile itself lives in the runner's own `~/.aws`, placed once by an operator. `~/.aws/config` holds
`[profile <name>]` with its `region` (and, when it assumes a role, `role_arn`/`external_id`/
`source_profile`); `~/.aws/credentials` holds the same-named section with the access key.

**What this exposes.** The long-lived secret is the access key in `~/.aws/credentials`; the operator
places it there with owner-only permissions, readable by the account the unattended agent runs as. It
is the one standing case of a static key on disk, intended to convert to the certificate-backed path in
place once the cloud team can issue a certificate. Nothing about this profile is rendered by the
deployment and the key is never written to the organisation config.

## Checking it

```bash
sudo -u <runner> aws sts get-caller-identity --profile <profile>
journalctl -t dast-aws-creds -n 5 -o cat | jq -Rr 'fromjson?'
```

And confirm nothing sensitive is being recorded — this should return nothing at all:

```bash
journalctl -t dast-aws-creds -o cat | grep -F SecretAccessKey
```

For a certificate-backed profile, the two metric series naming when its credentials last refreshed
and when they expire are the standing answer to "has this gone cold":

```bash
docker compose --project-directory <install root>/deployment --profile gateway \
  exec dast-gateway curl -s localhost:<metrics listener port>/metrics | grep dast_aws_credential
```
