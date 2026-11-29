Source-driven DAST research contract: a deployed product with repository or archive source inputs. Python's
scenario plugin owns stand resolution, source synchronisation and pinning as one restartable preparation
operator; the workflow owns every shared mechanical phase. An agent must not replay `assert-synced`,
`pin-source`, `changeset`, `plan-build`, tracker or phase commands.

## Authority and gates

- Treat the durable source pin as authoritative. `source-remote-auth: continue-caveat` makes every conclusion
  that needs the unavailable source explicitly `not-tested` with the exact work-order caveat.
  `source-pin: continue-caveat` is preserved verbatim on every source/change/white-box verdict and report and
  states that the deployed revision is unconfirmed; it never silently upgrades source evidence into fact.
- In attended mode the declared stands are the default menu, not a ceiling: an explicitly supplied outside stand
  is allowed after operator confirmation, and newly discovered stands may be offered to that operator. Present
  every candidate with the Python-prepared deployed version and deploy/push date; flag the freshest resolved row
  as a suggested default and let the operator choose. Never turn missing version/date into an invented ranking.
  Unattended mode is bound to the admitted inventory and registered policy: the workflow resolves the stand
  whose deployed commit is nearest the requested ref by git ancestry, and every other stand the ranking saw is
  excluded with its reason rather than tested.
- The ranking has one relaxation, and it applies when the trigger names the repository's own default branch —
  read from the mirror's `refs/remotes/origin/HEAD` — because that ref asks for the current mainline rather
  than one version. With no stand at or behind that ref, the stand whose deployed commit is newest among those
  sharing the ref's history is tested, whether it sits ahead of the ref or on a release line cut off it.
- The selection record states which rule decided it: `relation` holds the git relation and `fallback` holds
  `default-branch-freshest` when that relaxation admitted the winner, empty otherwise.
- Outside that relaxation the exact-version rule governs, one line per case:
  - a tag, a commit hash, or any branch other than the repository's default branch — answered only by a stand
    at or behind that exact version, and refused when none is;
  - a mirror that cannot name its own default branch — the relaxation needs that ref, so a default-branch
    trigger is answered by the exact-version rule instead.
- A stand is dropped rather than ranked when the mirror does not hold its deployed commit, or when its version
  could not be read at all; the run is refused only if that leaves no candidate.
- Stand eligibility labels are outside the relaxation entirely: the ranking has one, eligibility has none.
- Report a refusal by the exclusion codes it carries, which are upper-case: `DESCENDANT` is a stand ahead of the
  requested version, `DIVERGENT` a stand on a line cut off it, `COMMIT_RESOLUTION_FAILED` a stand whose deployed
  version could not be read. A refusal can also carry `MISSING_SAFETY_LABEL`, `EXPLICITLY_DENIED`,
  `REPOSITORY_MISMATCH` or `UNRESOLVED_COMMIT` — report whichever codes it names.
- AWS and production access gates are resolved by the workflow. An agent records the research consequence of a
  degradation but does not resolve or waive the gate itself.
- A dependency declared by `depends_on` needs the full build/launch/bind semantics in its runbook job, not only a
  reachability check.

## Phase 0 research — passive known-host reconnaissance

Judge `artifacts/recon-collection.json` without contacting the target: historical URLs and retired endpoints,
public-source configuration/secret indicators, deployed-source clues and hypotheses for later exposure,
technology and vhost/Host-routing validation. Tool output by itself is not a finding. Store one structured result
in the job's typed `ReconArtifact`; the host publishes it. Live fingerprinting and routing tests belong to Phase 6
after operator confirmation.

The JSON requires `target` and at least one of `observations`, `candidate_surfaces` or `anomalies`. An observation
has `item`, `kind`, `detail`, and durable `evidence` handles. Candidate/anomaly rows have `item`, `status`, and
`detail`. Include `evidence_files` and `next_hypotheses` when useful. Do not mix the later CVE sweep into this
artifact.

## Source-guided research

- Read the engine-prepared `source_checkouts` paths or the check's bound `source_root`.
  Archive entries carry SHA-256/provenance in the target sources and `archive_sources` in change
  intelligence. An archive has no Git history; an absent Git diff is not evidence of unchanged code.
  State whether its correspondence to the deployed application is established before attributing a
  source observation to that deployment. The engine prepares the tree; do not replace it with a checkout
  or unpack an unrelated attachment.
- Change analysis explains the security impact of the bounded deployed-revision diff and proposes
  `prioritized_checks`; it returns that analysis in the typed result. The host stores it, then Python materialises
  those hypotheses into the plan only after this job completes.
- Trace externally reachable inputs to sensitive sinks and controls in the pinned tree, then validate against the
  deployed service. Source evidence generates hypotheses; it does not replace a live verdict.
- This applies to every job of the run that reads this contract, the beyond-floor discovery job included, and
  the sinks worth tracing are the ones the floor's checks do not name: a scenario whose source is pinned and
  read by nobody tests the same surface a black-box run would.
- Confirm or refute a CVE's reachability in the pinned tree before rating it from a version string: the
  vulnerable pattern is either present in the deployed revision or it is not, and one read of the tree settles
  what an ambiguous live probe would leave `inconclusive`.
- Exercise every declared authentication method, including SSO and multi-account/tenant boundaries where present.
- The floor is a minimum. Pursue credible change-driven, source-derived and novel chains through child jobs.

## Production cross-validation

When the work order is a Phase 7b validation, re-test exactly one confirmed non-production finding on the resolved
production target under `controlled-write` rules. Never modify another user's resources.

- Every finding records the derived id `PRODVAL-<check-id>`; the base id is already registered plan/job work.
- Use `vuln`, `safe`, `inconclusive` or `not-tested` with evidence/reason. Missing access is an explicit
  `not-tested`, not an absent verdict.
- The engine measures production authentication first (`artifacts/prod-access.json`) and puts the
  `prod-cross-validation-access` gate only to a run whose production access that measurement leaves
  unproven — `unavailable`, or no measurement covering the work now due. Anything the probe could not
  measure answers `unknown` — a transport fault, an unreadable credentials store, a grant it cannot
  form, a run whose own production standing it cannot read — and this work then settles reachability
  itself with its own verdict.
