Interactively onboard a new target: interview the operator, map the surface, derive the worklist from the CHECK CORPUS rather than from memory, and emit a schema-valid `target.yaml`. Usage: $ARGUMENTS → optional target name (else ask).

This is the front door for adding a target in ANY organization. You gather the facts a run needs, the engine emits a neutral skeleton and validates the completed spec, and you derive the worklist by reading the checks against the surface you mapped. Emission, validation and capability resolution are engine commands; the surface map, the applicability pass and the fixture preparation contract are yours. The subsequent scan executes that contract.

Keep the interview tight — ask only what you cannot infer, and confirm inferences rather than re-asking.

## Phase 1 — interview (ask only what you can't infer; batch related questions)
Collect, in roughly this order:
- **Identity:** target `name` (kebab-case), one-line `description`, `product_family` (report/triage grouping), and the `component_type` (one of: `api-backend`, `spa-frontend`, `relay`, `auth-service`, `server`, `mobile-client`, `desktop-client`).
- **Scenario:** is this **source-driven** (you have the source and build/deploy info), **black-box** (a web/app target, facts only), or **network** (a set of IPs/domains → the `perimeter-pentest` scenario)? This sets `scenario_type` and which optional blocks apply.
- **Assets:** the product's components, one `assets[]` row each with a stable `id` (`site`, `admin`, `webhooks`…). The engagement is exactly what the operator lists: a host found only by your own discovery enters as an asset after the operator answers for it.
- **Environments/tiers:** for each tier (e.g. `test`, `prod`, `local`) its `rules` (`full` / `controlled-write` / `read-only`) and `addresses`: each asset's address on that tier — a URL, a host or an IP. A component the tier does not run has no address there. A one-URL target is one asset with one address.
- **Exclusions:** `exclude` lists what the engagement keeps out — a host, an IP/CIDR, or `*.domain` for every host below a domain (not the domain itself: list the apex too when it is out). Third-party hosts under the product's domains belong here. An asset's own address, and the production address a finding is re-tested at, outrank any exclude entry (`checks/.support/scope.md`). A zone pattern has a cost: every unlisted host of the zone stays out, including one a run later proves related, and a run cannot be pointed at one by name, so declare one only when the operator says the zone's other hosts are out of scope, and list each in-scope host of it as an asset.
- **Stands (a tier whose addresses contain `{stand}`):** which stand names this tier may be scanned on → `environments.<tier>.stands`. An autonomous run can only ever be pointed at a stand on this list, so ask for it explicitly rather than inferring one; an interactive run treats it as its default candidate set.
- **AWS (optional):** if authorized cloud access is available and useful for this target, collect its tier's `aws_profile` and applicable `aws_discovery` selectors (cluster_glob, regions, version_service). Hosting in AWS alone does not require a profile. With no cloud integration or access, omit these fields from a new draft and continue using the application's endpoints, source and supplied artifacts. Do not invent a profile or ask the operator to configure AWS for an otherwise independent target.
- **Auth:** the `auth.methods` to exercise (form / oauth2-bearer / SSO/OIDC / SAML …), each `oauth2-password` method's `client_id` (the product's registered OAuth client, which the engine will not assume), and the `auth.accounts[]` rows. Secrets go in the creds store, never the spec — keyed per environment (`<ref>@<stand>`, or `<ref>@<tier>` for a tier without stands), so ask which environment each account lives in: a row that exists only on one tier declares `tier: <name>`, and an account that is not an object on the tested environment at all (a cloud login a VMS run binds a server with) declares `scope: target` and keeps the bare ref.
- **A method's login asset:** a method whose `token_url` or `authorize_url` carries `{host}` names the `asset` whose address that host is on the tested tier.
- **Several principals of one privilege** (two tenants for cross-tenant access): declare each account, and mark exactly one of them `primary: true` per tier — `account_low` / `account_high` bind the primary, and every account reaches a check through `accounts`.
- **Repository clones (`repos`):** every logical repository name the spec uses — in `sources`, in each `source_pin` entry and in `integration.repository_keys` — mapped to the directory its clone sits in under the sources root. A name with no entry resolves to a directory of that name, so a clone checked out under any other name is read as absent: the run synchronises nothing for it and every check that reads it greps an empty tree.
- **Source & build (source-driven only):** which repos + paths (`sources`), how each deployed revision is pinned (`source_pin` is a LIST — one entry per repository this target reads a deployed revision for, primary first; each entry is `version-endpoint` / `branch-tip` / a `resolve_from`+`resolve_pattern` file), and whether/how to build (`build.from_source`, configure/target/launcher). A `version-endpoint` entry names the `asset` whose address serves the endpoint.
- **Dependencies/fixtures:** any `depends_on` (e.g. a server that must be running) and its setup runbook. Declare each service
  whose defects the checks can meet, a dependency's own dependency included: a re-test finds a declared one at its new address.
- **Tracker (when `org.yaml` declares tracker transport):** transport and credentials are org-wide; collect the target's reviewed `tracker.assets` and `tracker.queries` JQL block. Every asset-bounded JQL template carries both `${asset_clause}` and `${key_clause}` before its own `ORDER BY`: the first resolves the run surface and the second lets mechanical attribution restrict the already ordered key set without parsing JQL. With no org tracker, omit the target block and confirm `has_tracker: false` after validation.

## Phase 2 — self-detect (confirm, don't re-ask)
- **AWS identity:** check only an authorized profile supplied for this task with `aws sts get-caller-identity --profile <p>`. If access is unavailable, record the reason and the specific discovery/build/fixture/check prerequisites it affects, then continue every independent investigation and preparation step. A cloud access problem is not a failure of the whole onboarding. Ask for missing access or an alternative artifact/endpoint in the same conversation only where it is needed. When no independent work remains, explain the unresolved dependency; do not fabricate success or silently remove a promised check. A proposal can proceed with explicit AWS coverage limitations when its other prerequisites are satisfied; the operator approves that exact coverage. Later access resumes the same investigation and produces a new proposal. This onboarding rule does not change an existing scan's AWS session gate or its approved scope.
- **Deployed version endpoint:** probe likely `version`/`/static/version.txt`/`/*/version` endpoints on the host to propose a `version-endpoint` entry. One host often reports several components, each under its own path — declare an entry per repository that answers, because a trigger on a repository with no entry finds no stand and the run is refused. The engine reads the commit under the labels `registry/spec_models.py: COMMIT_LABELS` names; a body naming it anything else is pinned by declaring that name as the entry's `commit_label`.
- **Under `resolver: deployed-stands`, a tier listing more than one stand needs EVERY declared `source_pin` entry to be `version-endpoint`**, because a trigger ranks a stand on whichever declared repository it names, and only that method asks the stand itself what it runs — the rest answer the same commit for every stand, so `dast targets validate` refuses the spec. The consequence to plan for: on a multi-stand tier a repository that publishes no version signal cannot be made triggerable at all, so either the tier declares one stand or that repository stays reported-under only. Other tiers, and an attended run, are free to list as many stands as the target has.
- **Tech stack:** `httpx -tech-detect` / response headers / a JS-bundle peek to propose `component_type` and identify which explore skills matter.

## Phase 3 — write the surface map

The applicability pass in Phase 4 is only as good as this document, and nothing else in the run produces it. It IS the attack-surface map `CLAUDE.md` requires before probing, so it goes in that map's existing home — `dast/operator-workspace/<target>/recon/` — rather than in a second one. Keep it to what a reader can act on:

- **each component**, its language/framework and its store (a Go service on Mongo and a Django service on Postgres attract different checks);
- **every route you have found, with its authentication posture stated** — unauthenticated, optional-auth, session, cross-service token, digest — because the posture is what decides whether a technique is reachable, and an OPTIONAL-auth route whose token changes the response SHAPE is a finding magnet;
- **every parser fed caller-supplied bytes** (XML, archive, template, spreadsheet, image) and **every server-side fetcher** (a URL field the product retrieves);
- **the flows that mint or carry a secret**: mail with links or codes, invitations, resets, confirmation tokens, and the code format if you have seen one;
- **the intermediaries**: a reverse proxy and what it routes, a CDN or cache, an edge that strips or adds headers;
- **the identities this run will hold**, by role, including the outsider;
- **the tier and its `rules`.**

Establish how far the surface extends before describing it. What the operator listed is where that search starts. Which sources and tools fit depends on the customer; these outcomes do not:

- **Zones and addresses are followed until a pass finds no new one.** The product's own code, API descriptions, redirects, certificates and DNS name the customer's other systems. Enumerate the names below each zone found this way as you do below a listed one.
- Step 1 of `checks/subdomain.md` holds the enumeration techniques. Its `dast scope` and `dast job` calls answer only inside a run, so here you supply the zone, the wordlists and a working directory yourself, and drop the names the operator excluded before looking any up. Keep its wildcard control.
- **Each in-scope server's services are observed over all its TCP ports.** The operator's account of what is open is a claim this observation confirms or corrects.
- Pace that observation so the service stays unaffected: start slow on a production tier and back off when answers slow down or are refused. A limit the operator gave and `checks/.support/scope.md`'s "Hosting-provider testing policy" both bind it. A port that did not answer is unknown, not closed.
- Where only a CDN or shared-hosting address is known, ask for the server's own address instead of scanning the provider's. Until it is given, the unobserved ports are a coverage gap.
- **A service on an unusual port is identified and mapped like any other component**, because a database, a panel or a second application there needs its own checks.

What you may send depends on what the operator has said about the zone or server:

- in scope → the observation above;
- not answered for, including a server address you found yourself → DNS and public records only. Ask about it, naming what you found and why it looks like the customer's;
- excluded → record it; look up no names below it and send it nothing.

Every zone, server and service that looks like the customer's ends in the map with its standing: an asset, an exclusion the operator stated, or a question still open. A provider's or third party's system belongs under the intermediaries. An open question or a coverage gap is also a limitation of the proposal, or, in an attended onboarding, is put to the operator again at the Phase 9 hand-off, because otherwise it leaves the scope without anyone deciding so.

A route you have not confirmed goes in as a question, not as a fact. Probing to fill this in is ordinary recon; do it before Phase 4 rather than during it.

## Phase 4 — derive the worklist from the check corpus, by reading it

**Choose the checks by reading them against the surface map. Never by recalling check names, and never by searching the corpus for keywords.** A check can be the right one without containing any word you would have searched for, and a check whose name matches can be aimed at a stack this target does not run. A keyword shortlist produces a worklist that looks considered and is not, and it is the single most common way a target is onboarded with a hole in it.

Ask ONE question per check file, and answer it from the file's own techniques:

> Does this check contain at least one technique whose PRECONDITION this target actually has?

- **APPLIES** — a technique has a real sink, route, parser, flow or asset here. Name it concretely: the section heading, and the surface it is aimed at.
- **NO** — the premise is absent. Say which precondition is missing, in one sentence. "Low yield" is not NO; "this target runs no Spring" is.

Then place each APPLIES row, per asset: the surface map names which component a technique's sink is on, and the row is declared on that asset (`assets[].required_checks` / `assets[].explore`). A technique that applies to two components is two rows, each with its own scope. A check whose `arguments:` name neither `target_url` nor `target_host` reads an artifact (an APK, an asar) and is declared at target level instead; `dast targets validate` refuses any other placement.

- **floor (`required_checks`)** — the technique attacks what the product exists to protect. For an auth product that is the token-minting routes, the authorization decisions, the identity mapping and the trust boundary between services; for a money product it is the flows that move value. A floor row carries an `id` as well as its scope.
- **a row's `id`** — unique across the whole target, floor and menu alike, and stable: the rotation and the verdict history are keyed on it. Name it for the technique and the asset (`IDOR-admin`, `XPL-site-cors`).
- **a floor row's `repository`** — which of the spec's `sources[]` repositories the row is about. Omit it for a spec naming one. A spec naming several needs it on every source-reading row, and it must also be one of `integration.repository_keys`, because it is what files the row's findings under that repository in the integrator report. Only `required_checks` rows carry it — the menu has no such field, so on a multi-repository spec a source-reading check can only be planned from the floor.
- **menu (`explore`)** — real precondition, lower expected yield, or an instrument that backstops another row. The menu is where breadth lives; a deep run ranges across all of it. A menu row carries an `id` too.

**Every row, floor or menu, carries a `scope` tightened to THIS target**: the routes, parameters and objects the technique is aimed at here, and the reason it is worth running. A scope that restates the check's own description is the row an agent reads as "do the usual", which is how a menu becomes decoration. Where a reader's verdict named the section and the sink, that sentence is the scope.

The corpus is large, so read it in batches with several readers, each one reading its files COMPLETELY — the same discipline, parallelised, not a shortcut around it. Give every reader the surface map, the one question, the APPLIES/NO definitions and the floor/menu test.

Each reader returns one row per file it read, and the rows go into `dast/operator-workspace/<target>/recon/check-applicability.md` as they arrive — a verdict that exists only in a reader's reply cannot be re-checked by anyone, including you on the next pass. One row is:

`<check name> | APPLIES | NO | <the section heading the technique is in, for APPLIES> | <the surface it is aimed at, or the missing precondition for NO> | <floor | menu, proposed>`

Make the placement decision yourself from that file: a reader proposes, the spec is yours. The file is also what you answer with when someone asks why a check is absent, and what the next onboarding of the same product starts from instead of re-reading 92 files.

**Two traps that silently empty a row:**
- A check receives only what it DECLARES in its `arguments:` front matter and what this engine can BIND. Before putting a row in the floor, confirm the values it needs have a source — `dast/engine/dastlib/workflow/skill_arguments.py` holds the one map of bindable names, and a name absent from it refuses the job. Where the technique needs infrastructure the organisation runs (a listener, a responder, a delegated zone, an identity provider), that value belongs in `org.yaml`'s `operator` block and in that map, not in the spec's prose.
- A job binds ONE source checkout, so a source-reading row on a spec whose `sources[]` name several repositories carries `repository: <one of them>`; without it the row is settled unperformable at plan build, before a job exists. Write one floor row per repository the technique has to read — the menu carries no such field. `dast/engine/dastlib/workflow/skill_arguments.py` is where that binding is resolved.

## Phase 5 — scaffold, fill and set the budget
- Create a neutral skeleton: `dast targets scaffold <name> --component-type <ct> [--product-family <pf>] [--scenario <s>]`. It writes placeholder assets and addresses but does not guess any check. It refuses to overwrite without `--force`.
- Fill in the real `environments`/`auth`/`sources`/`source_pin`/`depends_on` and the collected `tracker` block from the interview, then the worklist Phase 4 produced. Add source-reading fields only for a source-driven target. A blackbox target can still need `build.setup` for environment preparation; follow Phase 6 below. Omit `tracker` only when the org declares no tracker transport.
- Set `checks.max_per_run` when the floor plus the menu exceeds the organisation default, and say in the field why this target's breadth is what it is. Left unset, most of the menu carries to later runs. **The cap spans the floor, the menu, change-driven rows and discovery leads together, and discovery is paid last** — it gets `budget − populated − handed_out`, so a cap set equal to the worklist buys coverage by spending the entire discovery stage and defers every lead the run finds. Leave headroom above the worklist, and state the arithmetic in the field so the next reader can check it rather than re-derive it.
- Set `checks.on_target_unavailable: pause` for a target that testing can take down or that a person has to bring back, such as a device or a single lab stand. The run then waits for an operator when an `http` or `https` address stops answering; an address of another protocol is not asked. Left unset, the run goes on with the remaining checks.
- Set `on_unavailable: pause` on a `depends_on` entry whose absence would leave the target's checks `inconclusive`, when an operator can bring it back: the run waits for that operator once preparation could not restore it. Leave `optional` unset on that entry. Leave the policy unset for a service nobody here can restore.
- Give a `depends_on` entry a `setup` wherever an agent can start the dependency.
- State in an asset's `note` every restriction the operator puts on testing that asset, such as a device that must not be broken. Write restrictions there and nothing else.
- **Source-build targets:** capture the concrete build/launch steps into a runbook file (e.g. `dast/targets/<name>/launch.md`, or a per-component `dast/targets/<name>/launch-<component>.md`) and reference it from `depends_on[].setup`.

## Phase 6 — accounts and fixtures

- Design the fixture preparation contract for scan Phase 3; do not populate the target during onboarding. Research the available interfaces and existing data, ask the operator which content is needed, and define inputs, dependencies, creation/reuse steps, output identities, postconditions and cleanup. Pending execution belongs to the scan, not to an onboarding task that waits for fixtures to exist.
- Provision the accounts the spec declares using the existing credential store. Preserve an explicit `credential_ref` when the account already has one; otherwise use the account key resolved by `TargetSpec.account_key`. `privilege: high` is the principal that legitimately owns what a lower one must not reach — on a product where the decisive permission belongs to a role other than the obvious administrator, `high` is that role, because four or more checks compare against it and the wrong choice turns a legitimate refusal into "the object is unreachable".
- Agree the required roles, environments and tenant relationships with the operator while the onboarding dialogue is available. For accounts to obtain at run time, provide a target-relative `auth.setup` runbook for Phase 1 with acquisition steps and login/identity/role postconditions. Declare `provisioning: operator-supplied` when self-service cannot obtain that role; mark accounts necessary to the agreed scope `required: true` so missing operator access blocks launch. Credentials and fixture population are separate: authorized account registration does not authorize filling the target with fixtures during onboarding.
- Where a check needs a precondition the product itself must build — a configured integration, a federated identity, a populated tenant — write the procedure as `dast/targets/<name>/fixtures.md`, distinguishing observed responses from the postconditions a scan must verify.
- In that procedure name each `resources` row and each `values` entry the scan records; every check receives both in its packet. A dependency's `resource` key is its `depends_on` entry's `target`.
- **A value a check binds as an ARGUMENT is recorded in `values` under that argument's name**: `skill_arguments.py` resolves it by that name, and one it does not know is only readable from the packet. A new argument needs its entry in that map first.
- Reference the target's preparation entry point through `build.setup`, relative to the target directory, for both source-driven and blackbox targets. It may link the fixture and launch procedures. A fixture file mentioned only in research notes is not delivered to scan Phase 3 (`environment-preparation`).
- Include the operator's selected fixture content, observed object identities, credential references, and verified login/ownership postconditions in that procedure. Describe how to find and reuse existing objects before creating missing ones; flag unverified steps explicitly. Do not embed secrets or transient onboarding workspace paths.
- Existing resources, including an account registered for onboarding research, predate every later scan. Scan Phase 3 must recheck them and record reused resources with `created_this_run: false` in its existing `RunbookArtifact`; never copy onboarding ownership into a scan's cleanup ledger. Only resources created by that scan qualify for its Phase 9 cleanup.
- **A fixture that needs a browser is still automatable.** The scripted browser is the one `CLAUDE.md` specifies — use its statement verbatim, including the sandbox option, rather than a remembered subset of it. Ship the driver beside the runbook as a script that prints one JSON object and exits non-zero when it did not reach its endpoint, so the runbook gates on the exit code rather than on parsing text.
- Teardown names a post-check per resource, and stays inside the autonomy envelope stated in `CLAUDE.md`: the Phase 9 cleanup exception, `full` only.

## Phase 7 — validate (deterministic gate)
- `dast targets validate <name>` — must report OK (all required fields present, every check row's skill exists and sits where its `arguments:` say, every address names a declared asset, no duplicate ids). Fix the spec until it passes.
- An `aws_profile` in a publishable spec must name an authorized profile declared under `org.yaml` `aws.profiles`. Optional AWS does not make an undeclared name valid. Keep an unconfigured candidate in the investigation's unresolved questions while continuing independent work; propose an AWS-free new target only with explicit limitations and working non-AWS resolution. Configuration changes belong to the installation operator. Do not remove a previously approved AWS binding merely to pass validation: that changes subsequent scan gates and stand selection and requires a reviewed replacement proposal.
- `dast targets capabilities <name> --tier <tier>` — show the operator the resolved flags (`scenario_type`, `has_source`, `has_aws`, `has_prod_tier`, `has_tracker`, …) so they can confirm the run will gate the optional blocks as intended.
- Confirm every declared account resolves. No command in this phase answers that — `missing_account_refs` is computed when a run is prepared, lands in `work/launch.json` under `prepared.auth`, and is printed by `workflow-next`'s `account_preconditions`. So either settle it by eye against the creds store now, or carry it to the first run of Phase 9's snapshot and read it there; what you are checking is that the only refs named are the ones you deliberately left for a fixture.

## Phase 8 — integration catalogue and launch readiness

Expose the reviewed target capability through its `integration:` block, then establish which launches are ready.

- Set `integration.enabled: true`, the supported `scenarios`, and `parameters` with the parameter schema and defaults. The catalog validates these through the existing scenario capability model. Re-run `dast targets validate <name>` after completing the block.
- For source-driven targets, `repository_keys` names the declared repositories that AIST may trigger and group findings by, primary first. Each repository used for stand ranking needs its real `source_pin`; an unreadable commit cannot select a stand.
- For blackbox targets without source, do not invent repository keys or Git triggers to make a binding: the catalogue advertises no `repository-trigger`, AIST launches with no trigger, and the binding names no repository.
- An autonomous run tests `environments.default_tier`. A blackbox target's `static` `inventory` lists that tier's stands an unattended run may use — the tier's own name when it declares no `stands` — each with the `labels` its `eligibility` policy reads and a `priority` (lowest wins). A blackbox stand declares no `source_commits`.
- A catalog entry or AIST binding may exist while runtime verification is pending. For an enabled integration offering the `autonomous` scenario, include `autonomous` with `enabled: false` and describe the missing prerequisites. The catalog reports `autonomous_ready: false`; autonomous admission refuses the launch with `POLICY_DENIED`.
- Enable autonomous execution only after reviewing its actual prerequisites. Supply the applicable `inventory` and `eligibility`: inventory selects stands, eligibility excludes denied ones. Missing fixtures and unavailable runtimes remain explicit coverage gaps; publishing a description does not verify them.

Give the integrator access through the authority that owns the target:

- For a target approved in an onboarding task, the engine publisher activates the exact approved bundle and grants it to that task's integrator. The dynamic grant survives deployment reconciliation. The research agent does not edit deployment allowlists or write grants.
- For a legacy target managed through deployment configuration, `dast_gateway_allowed_targets` owns the static allowlist reconciled on `deploy release`.
- For a manually managed integrator, `dast integrator list` shows its current access and `dast integrator update <public_id> --targets …` changes the static list. This flag replaces the list: supply the complete intended set, not only the new target.

Activate the target in the instance storage served by the gateway. Onboarding publication uses the configured local store, with Git persistence only when that installation enables it; target activation requires no engine release. Engine releases carry code, while the instance retains target versions and access grants. Legacy repository-managed descriptions follow that instance's synchronization process.

Both the target files and their directories must be readable/traversable by the gateway account. The publisher establishes those permissions for a bundle; when creating a legacy description manually, verify directory traversal as well as file readability. An invisible directory can remove the target from the listing without a file-read error.

Verify the resulting entry by fetching `/integrations/v2/targets` with the integrator's credential from its `allowed_cidrs`, checking both the target id and `autonomous_ready`. `/ping` does not prove target visibility and is excused from the source-IP allowlist; `source_ip_denied` on a catalog request describes the caller's vantage, not target validity.

Before enabling unattended scans, verify that unavailable fixtures make their dependent rows inconclusive and that resource cleanup obeys `CLAUDE.md`'s autonomy envelope, including the Phase 9 cleanup exception on `full` tiers.

## Phase 9 — hand off
In an attended onboarding, first put the surface map's open questions and coverage gaps to the operator (Phase 3).

Optionally dry-run a snapshot to confirm resolution, then hand off: the target is ready for `/monthly-dast <name>` (or `/perimeter-pentest` for a network target).
