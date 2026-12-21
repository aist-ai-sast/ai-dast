# Out-of-band relay

The relay receives callbacks from systems under test and serves files they need to fetch. It runs
on a separate, publicly reachable host, not on the scanning host or a target. Give it a dedicated DNS
zone delegated to its public address, SSH access for deployment, and an operator contact for its
landing page. Placeholders below are defined in [Configuration](configuration.md#placeholders-used-in-these-pages).

An out-of-band callback is a connection made by the tested server, browser or build worker to this
host, separately from the scanner's request. It makes otherwise invisible activity observable: a
URL was fetched, an XML parser loaded a DTD, a browser executed a marker, or a service authenticated
over SMB. The relay collects that observation; it does not decide whether a vulnerability exists.

## What runs here and what is public

These are the role's default ports, not a claim that every network path permits them. Auxiliary
ports are configurable. All listed allow rules accept any source address; there is no target-IP
allowlist. A target's outbound address need not equal its public web address.

| Service | Inbound ports | Purpose and access |
|---|---|---|
| SSH | TCP 22 | Deployment, file staging and capture reads. Network-accessible; SSH authentication is required. The role does not configure a separate SSH authentication policy. |
| Interactsh | UDP/TCP 53 | Authoritative callback DNS for the delegated zone; no caller login. |
| Interactsh | TCP 80, 443 | HTTP/HTTPS callbacks, landing page, staged files and client API. Callback/file requests are public; registration, polling and deregistration require the shared token. |
| Interactsh | TCP 25, 465, 587 | SMTP interactions, including mail-tool callbacks. Not an operator mailbox service. |
| Interactsh | TCP 389 | Observe LDAP lookups. Distinct from the class-referral service below. |
| Interactsh FTP, enabled by default | TCP 21, 990 | FTP/FTPS interactions and access to the shared staged-file root. These are control ports; their availability alone does not prove a file transfer works. |
| `oob-responder` / nginx | TCP 8080, 8443 | Public redirects, redirect chains, normal and rate-limited file delivery. No token or HTTP login. |
| `oob-ntlm` / Responder | TCP 445 | SMB negotiation and NTLMv2 capture from connecting clients. No source allowlist. Interactsh's alternative SMB listener is disabled by default. |
| `slapd` | TCP 1389 | Anonymous-readable Java naming reference; local administration uses the Unix `ldapi` socket. |
| `oob-listener@4444` / socat | TCP 4444 | Accept and log a TCP connection, then discard its bytes. No login, command execution or interactive shell. |

The firewall defaults to denying other inbound traffic. A listening socket is not necessarily an
open firewall port: Responder also binds TCP 139, which the role does not allow. The role is not a
firewall reset and does not remove every pre-existing rule. Inspect the deployed host when its
configuration or history differs from these defaults.

The interactsh token does **not** protect payload downloads, redirects, LDAP reads or the SMB/TCP
listeners. Knowing a staged URL is enough to fetch it. Run/job path prefixes separate filenames,
not readers. In the pinned FTP implementation, any login is accepted, listing and downloads reach
the document root, and upload/delete/rename operations are no-ops rather than file mutations.
[Interactsh HTTP access handling](https://github.com/projectdiscovery/interactsh/blob/v1.3.1/pkg/server/http_server.go),
[FTP access handling](https://github.com/projectdiscovery/interactsh/blob/v1.3.1/pkg/server/ftp_server.go).

The token and its environment file live outside that document root, under `/opt/interactsh`, with
mode `0600`; Responder text captures are under `/opt/responder/logs`, mode `0700` for the directory.
The SQLite database is outside the served root too, but this role does not normalize an existing
database's file permissions. This is not a container-isolated estate: interactsh and Responder run
as root; nginx has a root master and `www-data` workers; socat uses a systemd dynamic user.
The deployment selection does not install the scanner, its credentials store or its findings UI here.

## How a check uses the machine

The engine registers a separate interactsh channel for each check job and gives the job a callback
hostname and poll command. The target connects to that hostname; the engine resumes the saved
client session to collect events. The client need not run continuously between polls. The engine
stores the session and collected events under the run's `artifacts/oob/<job id>/` directory.

The inputs name different roles, even when they resolve to the same machine:

- `oob_host` receives this job's callbacks; `serve_host` currently resolves to the same job hostname,
  but denotes content the target must fetch and parse.
- `oob_server` names the registration server for tools that create their own channel. It is not the
  already-registered job hostname. `oob_token_ref` names a credential entry, not the token itself.
- `listener_host` and `listener_port` come from the operator configuration. A configured address does
  not turn a discard-only TCP listener into LDAP, a TLS server or an interactive shell.
- `responder_host` identifies the separate HTTP responder, including its port.

For file delivery, `dast oob stage <run id> --job <job id> --file <local file>` copies a file over SSH
and prints its HTTPS URL. Ordinary files live under `/opt/interactsh/www/<run id>/<job id>/` and
are served at `/s/<run id>/<job id>/<name>`. Use the printed URL: a callback URL with an invented
filename may return a generic response, not the required DTD, script or key set.
`--shared` instead places the file under `www/jndi/`, the fixed codebase used by the LDAP referral;
the same shared filename can be replaced by another run. Each staging job holds a hard link under
its own `.oob-shared/` directory. Identical shared content reuses the published inode; different
content replaces the public name without changing other jobs' ownership links. Staging and cleanup
use the same filesystem lock, so concurrent owners cannot remove each other's publication.

### Programmable HTTP and Java referral

The nginx responder offers the same routes over HTTP 8080 and HTTPS 8443:

| Route | What the target receives |
|---|---|
| `/r/<code>/<destination>` | One redirect with status 301, 302, 303, 307 or 308. The destination, including its scheme and encoded query, is passed in `Location`; nginx does not fetch it. |
| `/chain/<n>/<destination>` | Exactly `n` redirects, with mixed redirect statuses; configured for 1–40 hops by default. |
| `/loop` | A redirect back to itself, to observe the client's own stopping behavior. |
| `/f/<path>` | A staged file relative to `www/`, with content type chosen from its extension. |
| `/slow/<path>?rate=<bytes per second>` | The same file paced at the requested positive rate, default 64 bytes/s. Small files are affected by nginx's accounting granularity. |

These are deliberately public open redirects, not an outbound proxy. The slow route has a shared
256-connection limit by default, not a per-target quota; the nginx worker has 512 connection slots.
The responder's HTTPS certificate is self-signed, independently of interactsh's certificate on 443.
A target that validates certificate trust can reject 8443 before reaching any route.

The LDAP referral at the default DN `cn=Exploit,dc=oob` supplies `javaClassName`, `javaFactory` and
a `javaCodebase` pointing to `http://<relay zone>/s/jndi/`. It does not build or stage a class and
does not answer arbitrary lookup DNs as though they were that entry. Loading a class additionally
depends on the target JVM's behavior; an observed LDAP lookup alone does not prove class execution.

### Uses represented in the check catalogue

This is a reading of the check instructions, not a claim that every example has been executed or
is compatible with the deployed services. Names below are check names, grouped by what the relay
does for them; one check can use several services.

| Checks | Why they use the relay |
|---|---|
| `ssrf`, `web-vuln-hunter`, `search-injection`, `wordpress` | Observe server-side URL fetches. SSRF additionally uses redirects, hop chains and staged/slow response bodies. |
| `xxe`, `xslt-injection`, `xpath-injection`, `nosql-ldap` | Observe external resource resolution; serve DTDs, schemas or other second-stage content when parsing actual bytes is required. |
| `command-injection`, `argument-injection`, `rce`, `ssti`, `ssi-injection`, `latex-injection`, `redis` | Receive a DNS/HTTP execution marker when the command's normal output is invisible. Some branches additionally expect SMB or a separate listener. |
| `deserialization`, `java-rmi`, `jndi-log4shell`, `spring-actuator` | Observe DNS/HTTP/LDAP gadget activity; some branches need downloadable classes, JARs/configuration, or an actual referral service. |
| `sqli`, `command-injection`, `active-directory` | Observe coerced SMB authentication. SQLi and command-injection instructions query the NTLM metadata interface. |
| `xss`, `headless-browser`, `file-upload`, `prototype` | Receive browser/renderer or execution markers; some branches serve HTML/JavaScript. XSS also uses slow delivery for timing-dependent behavior. |
| `csrf`, `postmessage-dom`, `dom-clobbering`, `csp-bypass`, `clickjacking`, `client-side-path-traversal` | Host a separate-origin demonstration page or resource and, where needed, receive its callback. |
| `cors`, `websocket`, `css-injection`, `xs-leak`, `csv-injection` | Receive requests carrying the observed browser, stylesheet or spreadsheet result. A request is not automatically evidence of JavaScript execution. |
| `jwt`, `oauth-advanced`, `auth`, `open-redirect` | Observe key/discovery fetches or redirect destinations; JWT stages real JWKS content, and open-redirect can stage a receiver page. |
| `crlf-cache`, `trusted-headers`, `virtual-hosts`, `smuggling`, `signature-abuse` | Supply an operator-controlled host/destination and observe a follow-up request when the tested behavior causes one. |
| `prompt-injection` | Observe whether a model's tool or rendered output causes an HTTP request or sends a marker email. |
| `dependency-confusion`, `cicd-pipeline` | Receive a build/install-time callback, potentially after the scan finishes. The relay is not a package registry. |
| `archive-extraction`, `api-graphql-hunter`, `monitoring`, `reverse-proxy-misconfig` | Serve test archives, API descriptions/configuration or other content expected by a particular branch. |
| `electron`, `mobile-app` | Receive application/WebView callbacks or supply external content; Electron also describes FTP-based delivery. |

Do not equate a catalogue example with a provisioned capability. Some examples spell a root-level
file URL rather than a staged URL. Java examples can expect a separate marshalsec server and class
server on port 8000; neither is installed by this role. The raw listener cannot supply malformed
HTTP replies, TLS or shell interaction. The default DNS answers do not provide a programmable
DNS-rebinding sequence. FTP control-port checks do not verify passive data-channel reachability.
These are capability boundaries to account for, not new restrictions on the checks.

## Deploy and connect it

Set the relay host, SSH user, zone, public address and contact in the deployment configuration.
The relay is an explicit deployment selection; ordinary scanning-host provisioning does not install it:

```bash
deployment/deploy provision --config <config> --known-hosts <known-hosts> \
    --bundle-output <bundle> --only oob
```

The shared deployment command requires `--bundle-output` even for this selection, but an OOB-only
deployment does not produce a gateway onboarding bundle.

In `dast/config/org.yaml`, set `oob.interactsh_server` to that same zone. Put the relay's registration
token in the credentials store under the name declared by `oob.token_ref`; do not put the token in
either configuration file. Set `oob.stage_ref` to the credentials-store entry holding the SSH staging
and capture-read settings. That entry's `root` must name the relay's served document root, not a
directory on the scanning machine.

The entry named by `oob.stage_ref` is a mapping with these fields:

| Field | Value |
|---|---|
| `host` | Required SSH hostname or address of the relay; it need not be the callback DNS zone. |
| `user` | Required SSH account with access to the served directory and the requested capture sources. |
| `key` | Required path to the SSH private key on the scanning machine, readable by the account running scans. |
| `root` | Required absolute path of the served document root on the relay. |
| `listener_unit` | Optional journal unit name or glob, such as `oob-listener@*.service`; required when reading raw TCP connections. |
| `ntlm_logs` | Optional absolute path to Responder's logs directory on the relay; required when reading NTLM metadata. The database is `Responder.db` in its parent directory. |

The two optional fields can be omitted when only staging files. An absent capture setting makes its
corresponding read unavailable; it does not mean that no callback occurred.

The relay must accept the scanning host's key. Generate a dedicated key as the account that runs scans
(`ssh-keygen -t ed25519 -N '' -f ~/.ssh/oob-stage`), name its path in the entry's `key`, and list its
public half in the relay's deployment configuration, ideally bound to the scanning host's egress address,
then reapply the relay with `--only oob`. The relay installs listed keys for its own SSH user
(`oob_relay_ssh_user`) with `restrict`, so the entry's `user` must be that account:

```yaml
oob_relay_stage_authorized_keys:
  - key: "ssh-ed25519 AAAA... oob-stage"
    from: "203.0.113.10"
```

The scanning host's own deployment verifies all of this as the scan runner: with `oob.interactsh_server`
declared, the token must resolve, and with `oob.stage_ref` declared, the entry must be complete and the
relay must let its user write the served root with the named key. A gap fails that deployment with the
missing piece named, instead of surfacing later as checks settling `inconclusive`.

Deployment settings install services; organisation settings tell runs where to use them. Keep them
aligned when changing a service or port. In particular, `operator.responder_host` identifies the
separate HTTP responder, including its port. Disabling that service does not automatically clear the
organisation setting or rewrite existing check contracts.

## Choose the auxiliary services

The HTTP responder (`oob_relay_responder`), NTLM capture service (`oob_relay_ntlm`), JNDI referral
service (`oob_relay_jndi`) and raw TCP listener (`oob_relay_listener`) default to enabled. Set a flag
to `false` and reapply the relay deployment to stop and disable that service and close its managed
firewall ports. This leaves its captured data for the retention policy below; it is not a data wipe.

Upstream interactsh supports optional dynamic responses, but this deployment does not enable its
dynamic-response flag. The separate HTTP responder
preserves the path-based routes and paced body delivery used by runs. It is publicly accessible and
shows the operator contact when one is configured. While enabled, its dedicated nginx service
replaces the packaged nginx service, which is stopped and masked to avoid taking interactsh's ports.
Disabling the responder removes that mask but does not start the packaged service.

The NTLM capture service and interactsh's own SMB listener cannot both own port 445. The former is
enabled by default; `oob_relay_smb` defaults to disabled. A raw connection or authentication attempt
is evidence to attribute, not by itself evidence that a particular job succeeded.

## Read captures without confusing background traffic with evidence

```bash
dast oob hashes <run id> --job <job id>
dast oob connections <run id> --job <job id>
```

These reads select candidates from the job's recorded start through the time of the read, including
reads after the job completes. The engine samples the relay's clock and translates the window into
relay time, widening it by the measured clock-sample transit uncertainty rather than assuming the
two machines have identical clocks. This applies the current measured offset to the past window;
it cannot reconstruct earlier clock jumps. These reads do not filter solely by the target's inbound
address: its outbound address may differ. Attribute candidates using the recorded peer and independently
established target egress addresses; overlapping jobs and Internet background traffic can share the window.

`hashes` returns timestamp, peer and username metadata, not NTLM response material. The captured
responses remain on the relay. A failed read is not an empty result and cannot establish absence of
a callback. Ordinary per-job interactsh polling is a separate channel; its records also require
attribution rather than treating the result count as proof.

## Retention and staged files

`oob_relay_retention_days` defaults to 90. It is not a single machine-wide TTL: each store has its
own mechanism, and the raw TCP journal does not use this setting.

- Interactsh expires interaction storage by its sliding channel lifetime: accessing a channel extends
  its lifetime. Its disk store is under `/var/lib/interactsh`; this does not expire files in its HTTP
  document root. Normal per-channel polling drains the server's pending events, so the run's collected
  copy is the evidence record, not a replayable 90-day server archive. Disk mode is not a restart
  recovery guarantee: the pinned implementation creates a new database subdirectory at startup and
  holds channel registration state in memory. The role has no sweep for abandoned database directories.
  [Interactsh storage behavior](https://github.com/projectdiscovery/interactsh/blob/v1.3.1/pkg/storage/storagedb.go).
- The standard `systemd-tmpfiles-clean.timer` expires staged files by modification age. Fetching a
  file does not extend its lifetime. Its rule covers `/opt/interactsh/www`, including shared JNDI
  files, but not `/opt/interactsh/index.html`. Restage a payload if it must remain available beyond
  that period. Expiry occurs on a cleanup pass, not at an exact per-file deadline.
- Logrotate rotates Responder text logs daily, including empty logs, retaining up to 90 rotations
  with a 90-day maximum archive age checked on rotation. It compresses archives after one rotation's
  delay and uses `copytruncate` to keep the service's open log files writable. A small copy-to-truncate
  race can lose newly appended records. The rule covers `/opt/responder/logs/*.txt` and `*.log`.
- The HTTP responder logs requests, peer addresses, status and redirect destinations under
  `/var/log/oob-responder/`. Its separate logrotate rule rotates nonempty logs daily, uses the same
  rotation count and maximum age, compresses archives and signals nginx to reopen its files. With
  empty active logs, archive-age pruning waits for a subsequent rotation.
- A database-only cleanup runs daily at 03:17 in the relay's local time and expires Responder SQLite
  rows by their recorded timestamp. It handles the `responder`, `Poisoned` and `DHCP` tables in
  `/opt/responder/Responder.db`, enables SQLite secure deletion and checkpoints the WAL. It does not
  delete payloads or log files and is not a disk-size quota or a backup-erasure guarantee.
- Raw TCP peer records and service diagnostics use journald. Their retention follows the host's
  journald configuration and disk pressure, not `oob_relay_retention_days`; do not assume 90 days
  of TCP history. The TCP stream itself is discarded rather than journaled.

Run completion does not remove staged files, so delayed callbacks remain possible within their
retention period. Explicit `dast oob unstage <run id>` uses the run's staging ledger to remove its
recorded run-owned files. For shared codebase files it releases each job's ownership link and removes
the public file only when that job is its last owner. Files retained for another owner are reported
with exit code 4. Legacy shared files without ownership links are also preserved and reported with
exit code 4; a checksum alone does not establish their owner. Age-based cleanup still covers both
published files and ownership links. Do not invoke cleanup while waiting for a target to fetch files.

Keep the payload and its checksum with the run's evidence. A relay URL is temporary delivery, not a
durable report attachment. Relay cleanup does not delete the run's locally retained evidence.

## Inspect the deployed machine

These read-only commands run on the relay; they inspect services rather than exercise checks:

```bash
sudo ss -lntup
sudo ufw status verbose
systemctl is-active interactsh-server oob-responder oob-ntlm slapd oob-listener@4444.service
systemctl list-timers --all systemd-tmpfiles-clean.timer logrotate.timer
systemctl is-active cron
sudo journalctl -u 'oob-listener@*.service' --since '1 hour ago' -o json
sudo journalctl --disk-usage
sudo du -sh /var/lib/interactsh /opt/interactsh/www /opt/responder/logs /var/log/oob-responder
```

Substitute configured listener ports and installation paths where they differ. The expiry rules are
in `/etc/tmpfiles.d/oob-payloads.conf`, `/etc/logrotate.d/oob-ntlm` and
`/etc/logrotate.d/oob-responder`; the database schedule is in root's crontab. A service being active
does not prove external reachability, a trusted TLS certificate, successful FTP transfer or correct
check attribution. The role does not install relay backups or off-host log shipping; those need
separate operator arrangements if required. Capture files and URLs in logs may contain sensitive
data even when the CLI returns only metadata.
