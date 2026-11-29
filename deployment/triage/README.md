# The DAST triage board

A small Flask app for triaging generated DAST findings from another machine, behind a login. It is
the editor on top of the live triage state in `history.db`; the static board
(`dast/runtime/reports/triage.html` + `triage.json`) is the durable mirror included in the configured backup. What the
board is for, and how the three ways into the same state relate, is in
[docs/architecture/triage-board.md](../../docs/architecture/triage-board.md).

## Deploying it

The board is one of the five components `deployment/deploy` installs, under the `triage` tag:

```bash
deployment/deploy provision --config <cfg> --known-hosts <kh> --bundle-output <bundle.json>
deployment/deploy release   --config <cfg> --known-hosts <kh> --bundle-output <bundle.json> --only triage
```

The whole role is skipped when the config sets no `dast_triage_domain`, so a gateway-only host needs
no flag. The `dast_triage` role owns the stack and certificate-authority lifecycle; see
`tls/README.md`.

It serves **HTTPS only**, using a self-contained internal ACME CA (`step-ca`) plus Caddy, so a
browser-trusted certificate is issued for an internal hostname that Let's Encrypt cannot cover. The
role installs the CA root into the host trust store; for a workstation browser, import
`step-ca-data/certs/root_ca.crt` into Firefox or Chrome by hand.

The container mounts the shared runtime tree, so it operates on the real data and the existing
host-side durable backup preserves its state.

Target declarations and immutable bundles are separate read-only instance mounts,
resolved by the same layout owner used by the gateway. They are not copied into
the triage image. An empty instance can start the board, and approved target
publications become available through its ordinary spec loader without rebuilding
the image. Keep the instance paths and shared runtime configured for the same installation.

## Config keys

The `dast_triage` role declares these in `deployment/roles/dast_triage/meta/argument_specs.yml`, so a
missing one fails at role entry naming the option rather than part way through the play.

- **`dast_triage_domain`** — the hostname the TLS edge serves and requests its certificate for.
- **`dast_triage_acme_email`** — contact address the internal ACME account registers with.
- **`dast_triage_initialise_new_ca`** — whether this host may create a certificate authority.
  Defaults to false, and the default is the safe direction: with an empty state directory and no
  opt-in, the role would otherwise mint a fresh root, install it under the same trust-store filename
  the live root occupies, and leave every certificate the previous authority issued unverifiable —
  with every task still reporting success. Set it to true only for a genuinely new host. For a
  migration, move the CA state to `dast_triage_ca_data` first and leave this false so the role adopts
  what is there.
- **`dast_triage_edge_port`** — host TCP port the edge binds; 443 by default. The role refuses to run
  when a listener that is not its own already holds it.
- **`dast_triage_runtime_root`** — the store the board reads and writes. Point it at the same tree the
  gateway and the scans use; the role adopts an existing tree rather than taking ownership of it.
- **`dast_triage_compose_project`** — the stable compose project identity used across
  releases so upgrades address the same stack.

## The session-signing key

`SECRET_FILE` is required and has no fallback. The role creates the key once and mounts it read-only
from `<dast_triage_deployment_root>/triage-session-key`, deliberately outside the runtime tree: that
tree is group-writable at `02770` so the gateway and the board can share one SQLite database, and
group write on a directory means its entries can be replaced through the parent whatever mode they
carry. A signing key sitting there would be replaceable by the network-facing process.

A missing or empty key exits with a message naming what supplies it, rather than generating one — an
absent key is an unfinished deployment, and a fallback whose only available location is the shared
tree would silently re-open that exposure.

## Accounts

Accounts live in `history.db` (`triage_users`, pbkdf2-hashed). Add them on the host; they take effect
immediately, since the container shares the same store:

```bash
dast triage useradd alice     # prompts for a password; repeating a name resets that password
dast triage userlist          # who has access, deactivated accounts included
dast triage userdel alice     # withdraws access; exits 2 if no active account has that name
```

`userdel` clears the account's `active` flag rather than deleting its row, so the record of who once had
access survives — this store is not rebuildable, and every authorized request re-reads the flag, so the
withdrawal ends any session the account already holds. Editing `triage_users` by hand instead bypasses the
one writer and destroys that record.

## Operating the deployed stack

```bash
docker compose --project-directory <dast_triage_install_root>/deployment --profile triage ps
docker compose --project-directory <dast_triage_install_root>/deployment --profile triage logs -f triage
```

`--profile triage` is not optional: every service in the merged compose template carries a
`profiles:` key, so an invocation naming none of them selects nothing and exits 0.

## CLI (no server needed)

```bash
dast triage refresh                 # rebuild index + board from runs/reports
dast triage list [--status k] [--program p]
dast triage set  <id> --status risk_accepted --note "…"
dast triage link <id> --jira SECURITY-123
dast triage dup  <id> --of <id>
dast triage status-add "Reported to vendor" [--kind jira]
dast triage show <id-or-title-fragment>
dast triage status-list
dast triage export | import          # reconcile SQLite ⇄ dast/runtime/reports/triage.json
dast triage userlist | userdel <name>
```

## Notes

- **Auth** is app-level (sessions, hashed passwords, `SameSite=Lax` → CSRF-resistant). Network reach
  (VPN / internal only) is handled by your infrastructure, not the app.
- **Durability / crash recovery**: `dast restore` (materializes runtime history artifacts and
  `dast/runtime/reports/` from the durable repository) → `dast triage import` (replays portable triage
  state when needed) → `dast triage refresh` (rebuilds the index). How the durable store behaves — the
  consistent DB snapshot, the HARD GATE, where the repository and its password come from — is stated
  once in `monthly-dast` Phase 8; this README does not restate it.
- **`history.db` is intentionally NOT git-tracked** (`dast/runtime/` is gitignored); the durable
  repository is its only off-box copy, and `dast restore` is what brings it back.
