# Configuration

There are three places a setting can live, and they are read by different things at different times.
Knowing which is which is most of what makes a setting easy to find.

| Surface | Read by | Read when | Holds |
|---|---|---|---|
| The deployment configuration | the deploy entry point | at deploy time | everything about the machine: hosts, addresses, ports, identities, allowlists, policy |
| The organisation configuration | the engine | at run time | everything about the organisation: source repositories, the durable backup repository, cloud profiles, logging |
| A small set of environment values | each running process | at start-up | where a process logs, at what level, and whether it publishes metrics |

Keep secrets out of the deployment and organisation configuration. Run credentials live in the
credentials store and are referenced by name; deployed services keep their generated secrets in
protected files.

## The deployment configuration

One file for the whole deployment, not one per component. It is written by answering the questions
`init-config` asks, and it is kept outside the repository because it names hosts and addresses.

It holds no secret. The certificate authority password, the board's session-signing key and the
integration token are generated on the host. The integration token is included in the protected
onboarding bundle downloaded to the controller for handover to the calling system; the authority's
private material and the session-signing key stay on the host.

Log shipping is configured here as well, and its token is not — that one is read from the credentials
store. What the settings mean, and what naming no destination does to a host
that was shipping, is in
[Logs and metrics](../operations/telemetry.md#shipping-records-to-a-log-platform).

Configuration validation rejects unknown names and checks declared constraints such as port ranges,
absolute install paths, service identities, network ranges and TLS setting combinations. Relay service
switches require YAML booleans (`true` or `false`), not quoted strings. Gateway bind addresses and
interfaces are additionally checked against host facts before its roles run. Acceptance of the
configuration does not prove DNS, SSH access or service reachability; deployment probes establish those
separately.

For an existing triage authority, preserve `dast_triage_ca_name` and
`dast_triage_ca_trust_filename` explicitly in the instance's deployment configuration.
The latter is a `.crt` filename inside the system CA directory, without a directory
component. Keep `dast_triage_initialise_new_ca: false` and retain the existing CA data.
Generic role defaults are intended for a new installation.

Three settings deserve to be read twice:

- **Where the shared store lives.** Point it at the tree the scans actually use. That single choice
  is what makes an unattended run and an operator's run share one history.
- **Where the toolchain lives.** `dast_data_root` names the data disk's mount point. With it, `/opt`
  and the runner home are bind-mounted from that disk, Docker keeps its data in `<data root>/docker`, and
  every provision checks that they are on it.
  Without it, all three stay on whatever disk holds them, and on a small system disk the toolchain fills it.
  [Install](install.md#before-you-start) has the one-time step for a host that already has data there.
- **Which account runs scans.** It has to be a real operator account, distinct from the gateway's own
  service identity, already logged in once as itself. The path that account's tools are found on is
  configured too: a scan resolves its tools at run time, so an account keeping tools in its own
  directories needs those directories on that path — otherwise an unattended run silently has fewer
  tools available than the same scan run by hand.

## The organisation configuration

This is what makes the system portable: everything specific to an organisation, nothing specific to a
target, in one file. A different organisation edits this file rather than the product.

An absent or empty file means defaults. The gateway and the scan runner refuse to start on a file that
exists but cannot be read, or is not a valid YAML mapping, and name it. The deployment gives the gateway
account read access to this one file. After replacing the file or changing its mode, run a provision or
release: it restores that access.

What it declares:

- which local directories hold which source repositories
- which schema endpoints to snapshot when watching for drift
- where the durable backup repository is, and which file holds its password
- the board's hostname
- the Atlassian site and credential references, the Jira transport limits, the Confluence perimeter
  pages
- every cloud profile the organisation uses
- optional product token prefixes for redacting target-issued credentials before they reach logs or reports

Product- and asset-specific JQL is deliberately **not** here. It lives in each target's
`tracker.queries`, beside the surface that gives the query its meaning.

`redaction.token_prefixes` is a list of literal prefixes, for example
`["application-bearer-"]`. It supplements the existing credential-store values and
JWT recognition; it does not create another credential store or broaden masking
to arbitrary long identifiers. Product-specific prefixes belong to the instance
configuration and must be carried along when migrating that instance.

### The shared checks

Checks grow from what runs confirm. Instances that share one repository of checks declare it under
`checks.library`; an instance without this block keeps the checks it was deployed with, and what its runs teach
stays in their records.

| Key | Holds |
|---|---|
| `accepted_branch` | the branch a person accepts changes into |
| `growth_branch` | the branch every instance publishes its audited changes to; one pull request offers it to the person |
| `author_name`, `author_email` | who the instance's commits are by |
| `credential_ref` | optional: the credentials-store record that may read and publish the checks |

Without `credential_ref` the runner account's own GitHub login (`gh auth login`) reads and publishes them, so it needs
write access to the checks repository. Agent sessions of that account can use the same login to write to every
repository it may write to. An account that does not administer the checks repository limits that.

The credentials-store record is `{"secret": "github_pat_..."}`: a fine-grained token with write access to contents
and pull requests of the checks repository and to nothing else, because what it writes, every instance runs.
[Store it](#what-research-can-read) like any other record; an agent session that reads the credentials store
[can read it](../security/trust-boundaries.md). With such a record, the GitHub login agents use for research is a
different one, and needs no write access anywhere.

With either credential, an agent session can push to any branch of the checks that the credential may write to, past
both the audit and the redaction, and other instances take the growth branch as described below. Protect the accepted
branch. GitHub offers that for a private repository only on a paid plan; without it, a commit on the accepted branch
does not prove that a person accepted it.

`dast check-library` proves that the instance can read the repository, publish to the growth branch and list its
pull requests, and changes nothing. It uses the GitHub client, which `deployment/deploy provision` installs. A release
that includes the gateway runs it before it changes the gateway, and stops if it fails.

A run writes, audits and publishes its checks in its last phase, before it ends. When the repository does not answer,
the run asks again under its ordinary retry policy, for about twenty minutes, then ends without publishing; its lessons
and any accepted text stay in its records. Before a new run the runner moves to the latest version, whether or not a
person has accepted it yet. It stays on its version and logs why when the checkout holds edits or commits the
repository does not, when the repository does not answer, when a check in the latest version asks for an argument this
engine cannot supply, when a target would stop being valid, or while another run on the host is live. An attended run uses the version on the host, and one that waits for its operator
does not hold that version in place.
The gateway validates targets against the checks of the last release, so ship a release that pins a new check before a
target names it.

### The Atlassian readers

They are ordinary engine operations, not agent connector calls.

| Reader | Does | Stores |
|---|---|---|
| Jira sync | runs the target's reviewed JQL through Jira Cloud REST | the bounded, normalised result in `artifacts/jira-known-issues.json` |
| `perimeter-discover` | fetches the configured Confluence pages through Confluence Cloud REST | domains, taken only from explicitly named table columns, or from a page configured as an explicit line list |

Page bodies and Jira issue descriptions are never retained in run artifacts.

`dast lookup` reads the same sites for onboarding research; see
[What research can read](#what-research-can-read).

Both resolve Basic-auth credentials by the refs under `atlassian` in `org.yaml`. Each
credentials-store entry has this shape:

```json
{"email": "service-account@example.com", "secret": "Atlassian API token"}
```

Use **separate read-only refs** for Jira and Confluence, even where the service account is shared
today.

### What research can read

`dast lookup` prints an issue, a page, a thread or a channel by its link, and searches each
source in its own language. It only reads, and it works with every model backend, because it uses
the credentials of this installation rather than connectors of a model account. Onboarding research
is told which sources are configured and starts without the account's connectors.

| Source | Configured by | Search |
|---|---|---|
| Jira | `atlassian.site_url` and `jira_credential_ref` | JQL |
| Confluence | `atlassian.site_url` and `confluence_credential_ref` | CQL |
| Slack | `slack.site_url` and `slack.credential_ref` | words or a question |

```yaml
slack:
  site_url: "https://example.slack.com"
  credential_ref: slack-readonly
```

The Slack record is `{"secret": "xoxp-..."}`: the user token of an installed Slack app with the
user scopes `channels:history`, `channels:read`, `users:read` and `search:read.public`. It reads
every public channel its user can open; private channels and direct messages stay closed to it.
The token stops working when that user is deactivated, so prefer a service account. A bot token
reads only the channels the bot is a member of and cannot search.

Files attached to an issue or a message are named in the output and not downloaded; attach the
ones research needs to the onboarding conversation.

Store records as the runner account. Outside the engine's services `DAST_ORG_CONFIG` selects the
installation's `org.yaml`, which names the credential store:

```sh
DAST_ORG_CONFIG=/path/to/org.yaml dast credentials apply < private-update.json
```

The input wraps each record in its name: `{"updates": {"slack-readonly": {"secret": "xoxp-..."}}}`.

### What a tracker query declares: the two JQL placeholders

| Placeholder | Expands to |
|---|---|
| `${asset_clause}` | escaped `text ~ "..."` terms from the resolved host, the selected perimeter assets where enabled, and the target's reviewed aliases |
| `${key_clause}` | empty for the ordered selection request; a bounded `AND key in (...)` filter for exact per-asset attribution |

Place `${key_clause}` explicitly **before** the target's `ORDER BY` — that avoids parsing JQL text.

Target validation rejects a query that sets `require_asset_match: true` without both placeholders.
Validation **cannot** prove JQL Boolean grouping, so review the query yourself to confirm the
placeholder is a restrictive condition and not an alternative branch.

### Cloud profiles

This file is the one place a profile is **defined**. A profile named anywhere else — a target's
environment tier, the perimeter asset sources, a deployment setting — is a reference checked against
it. A reference with no definition is a configuration error, not a profile that quietly has no
access, because the definition is what decides whether a run needs an interactive login at all. See
[AWS access](../operations/aws-access.md).

### Claude backend

Scan jobs and onboarding use the same `claude` configuration in `org.yaml`:

```yaml
claude:
  backend: anthropic
  backends:
    anthropic: {}
    local:
      provider: ollama
      base_url: http://127.0.0.1:11434
      model: qwen3-coder:30b
```

Select `local` to use an Anthropic-compatible server such as Ollama. The process-level
`DAST_CLAUDE_BACKEND=local` override selects that configured backend for an attended
run, a runner service or the onboarding worker. An unknown name refuses execution.
Already running CLI processes keep their connection; selection applies to new sessions.
Without a `claude` block, the CLI's existing authentication and model defaults apply.

Run `dast model-check` as the runner account to validate the selected configuration.
Deployment includes `--onboarding` when `targets:onboard` is enabled; this uses the
same host environment and authentication as scan sessions, including the runner
account's ordinary home or a configured dedicated authentication directory.
The deployment uses this same command: native profiles check authentication through
`claude auth status`; compatible profiles resolve their configured credentials without
requiring a Claude subscription login. Profiles with a server URL also perform the
capacity discovery described below.

### Accepting a new model backend

A compatible backend serves no session — scan job, correction or onboarding research —
until it has passed acceptance; the plain `model-check` above refuses it too,
and with `--onboarding` warns when only the probes onboarding needs are missing. Onboard a
model by running, as the runner account:

```sh
dast model-check --acceptance
```

Every backend reaches its model through the same Claude CLI, so tools, background work,
structured output and spend accounting are the client's. What differs is whether a model
on a given server hands the client structured tool calls, results in the required schema
and usage figures. The command probes exactly that through the real CLI, the agent
contract and the job session supervisor, and judges each probe by its effect:

- a tool call made after a sentence to the operator really runs its command;
- a command run in the background is waited for and the answer carries its output; the
  record says whether the model declared a wait or waited without one;
- a result satisfies the check contract's full schema;
- a subagent started with the `Task` tool runs its command and leaves its transcript;
- a message the operator sends while a command runs is read and shapes the answer;
- a session stopped while a command runs ends that command and, continued later, still knows what it was told; only
  onboarding research depends on this probe and the one before it, and a backend that fails them still serves scans;
- every probe session's input and output tokens are read back through the engine's own
  accounting.

The narrated tool call must pass three tries out of three, because it is the core of every
job and the call a server's parser can lose intermittently; every other probe gets two
tries and passes on either, and the record says how many tries each needed. The record is
kept per provider, server URL and model under the history directory's
`model-acceptance/`; changing any of them needs a new acceptance. The native Anthropic
service is the reference and needs none. The command prints the record with what it accepts the
backend for, `accepted` and `accepted_for_onboarding`, and exits non-zero when a probe failed.

The adapter uses Claude Code's native `ANTHROPIC_BASE_URL`, `ANTHROPIC_MODEL` and
model-alias environment variables; DAST implements no model protocol or proxy.
For a compatible server, Claude aliases resolve to the profile's selected model.
With `provider: ollama`, the official Ollama client loads that installed model
without a prompt or option overrides, then reads its effective `context_length`
from the running-model API. DAST supplies this capacity through the native
`CLAUDE_CODE_MAX_CONTEXT_TOKENS` setting. It neither guesses from a model-name table
nor changes Ollama's memory allocation, sampling or output limits. Configure model
capacity on the inference server; a new CLI session discovers it again.

If Ollama cannot report an effective window, session launch reports the missing
capacity instead of substituting a fixed limit. Any other Anthropic-compatible server
is asked through its `/v1/models` listing, and the window it states for the selected
model reaches the CLI the same way. A server without a listing, or one that states no
window for the model, leaves the native CLI context behavior; an unreachable server or
a refused key fails the session launch. With
`provider: llamacpp`, DAST verifies the selected model through `/v1/models` and reads
the server's allocated `default_generation_settings.n_ctx` through `/props`.
It does not substitute the model's training maximum or change the server's automatic
memory fitting. Native Claude profiles remain
unchanged. A backend change never modifies an already running CLI process.
See [Claude model configuration](https://code.claude.com/docs/en/model-config) and
[Ollama's Claude Code integration](https://docs.ollama.com/integrations/claude-code).
The llama.cpp endpoints are documented in its
[server API](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md).

For an authenticated endpoint, set `auth_token_ref` to a credential-store record
containing `token`, or set `auth_token_env` to a protected environment variable name.
Do not put token values in `org.yaml`. A hosted model with a key from its provider's
console is declared like this, whichever provider it is:

```yaml
claude:
  backend: kimi
  backends:
    anthropic: {}
    kimi:
      base_url: https://api.kimi.ai/coding
      model: k3.1-pro
      auth_token_ref: kimi-code
```

Store the key as the runner account through `dast credentials apply`, which reads
`{"updates": {"kimi-code": {"token": "..."}}}` from stdin; replacing a stored key is
described in [targets and scenarios](../architecture/targets-and-scenarios.md). The key
is resolved when a session starts, so it must outlive the longest session: use a
long-lived provider key, not a short-lived login token.

A compatible backend with neither `auth_token_ref` nor `auth_token_env` uses a
non-secret placeholder for servers that require the header but do not authenticate it.
Ambient Anthropic credentials are removed when selecting a compatible backend.
Its CLI state is private and excluded from durable backup. There is no automatic
fallback to a paid provider if a local backend fails.

An explicit compatible connection is supplied through Claude's `--settings` file
so project settings cannot silently redirect its endpoint or replace its authentication.
The file is owner-readable and removed after the CLI exits. Existing project hooks,
settings and permissions load for both scans and onboarding; MCP servers load for scans only.

A native profile can select a dedicated `auth_directory` for the CLI's login and
refresh mechanism. Otherwise onboarding uses the host account's existing home and
authentication, like scan sessions.

### Source access for onboarding

Onboarding researches directly through the host runner's tools and environment.
Existing checkouts use the ordinary instance `source-target` root and Git authentication.
The [onboarding research authority](../security/trust-boundaries.md#onboarding-research-and-preparation)
comes from the host account; there is no `onboarding grant` step or task-specific access database.
The obsolete `onboarding_worker` settings `runtime_mounts` and `bwrap` are ignored when reading older
configuration. Existing checkouts and working changes remain research inputs; the subsequent scan uses
its normal source synchronization and pinning mechanisms.

### Two more things

- Each backup setting has a per-run environment override, for pointing one run elsewhere without
  editing the file.
- The ordinary run backup excludes the onboarding conversation/intake directory and the host's
  private onboarding workspace, including when the operator workspace is configured inside history.
  Uploaded credentials and recipe scratch remain on persistent local storage.
  Approved target bundles remain in the history backup. Recovering unpublished conversations
  after loss of the instance disk requires a separate protected backup of both onboarding stores;
  the run backup does not provide it.
- Callback infrastructure spans deployment **and** organisation settings. The
  [out-of-band relay](oob-relay.md) explains how to keep its switches, addresses and retention
  aligned with what runs use.

## Environment values

The deployment sets a handful of values on the processes it starts. Some control observability: where a
process's structured records go, at what level, which environment label they carry, and which port — if
any — serves metrics. Others carry what the deployment decided about the host: where the installation's
data lives, how many sessions may run, and which control group containers join.

One default is deliberate and should stay: anything an agent invokes directly logs nowhere by
default. A run captures the output of every command it executes into its own evidence, so a process
that wrote log records to that same output would end up quoting its own logs inside a published
finding. The wrapper used by scans turns journal logging on explicitly, which gets the records
without ever writing to a stream the run is reading.

See [Logs and metrics](../operations/telemetry.md) for what those records look like and how to read
them.

## Placeholders used in these pages

| Placeholder | What to substitute |
|---|---|
| `<config>` | path to your deployment configuration file, kept outside the repository |
| `<known-hosts>` | the SSH known-hosts file the host is verified against |
| `<bundle>` | the file the onboarding bundle is written to, owner-readable only |
| `<deploy key>` | the private key the deploy account authenticates with |
| `<user>@<host>` | the account and hostname to reach the target over SSH |
| `<install root>` | the root the deployment lays out on the host — the code tree is its `current` child, the shared store its `runtime` child |
| `<gateway install root>` / `<triage install root>` | the install root of that one stack. The two stacks have separate roots and separate compose files, each rendered with only its own profile, so a command naming one stack's compose file takes that stack's root and the other stack's services are not in it |
| `<fqdn>` | the name an edge serves and holds a certificate for |
| `<edge port>` | the host port that edge publishes |
| `<runner>` | the account that executes scans on the host |
| `<project root>` | the working tree scans run from, which holds the target source root and the runtime tree |
| `<clone>` | the directory name of one target's source clone, as the organisation configuration maps it |
| `<profile>` | a cloud profile name, as defined in the organisation configuration |
| `<account>` | a cloud provider account identifier |
| `<repository>` | a logical source repository name, as the target declares it |
| `<resource>` | the name a run recorded for a resource it created on the stand |
| `<package...>` | one or more distribution package names, spelled as the host's package manager knows them |
| `<metrics listener port>` | the port a stack's application serves metrics on, inside its own network — `dast_metrics_listener_port` |
| `<metrics edge port>` | the host port that stack's edge publishes metrics on — `dast_gateway_metrics_edge_port` or `dast_triage_metrics_edge_port` |
| `<shipper monitor port>` | the loopback port the log shipper answers its own status on — `dast_log_shipper_monitor_port` |
| `<run id>` / `<job id>` | the recorded run identity and the job identity within that run |

Where a setting carries a description at its declaration, the deployment prints it when it refuses a
value. Many do not yet, so a refusal may name only the setting and its type; when that happens the
component note beside the role is where the meaning is written down.
