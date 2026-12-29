# Worked examples of the v2 queue API

Produce them with

```bash
python3 scripts/generate-queue-examples.py
```

For an engine checkout without instance targets, select the isolated example estate with
`DAST_TARGETS_ROOT=tests/fixtures/targets`. An installed instance can use its own target directory
through the same setting. The generator never starts a scan or contacts the targets.

One file per target an integrator can launch without anyone present, written beside this page. Each
is a real answer: the engine arms a throwaway run from that target's own spec, fills a queue, and
reads the payloads back through the same service an HTTP request reaches.

The payloads are **not committed**. They carry the wall-clock time they were produced at and the ids
the run minted, so a committed copy differs from a fresh one on every regeneration while telling a
reader nothing the generator would not. Running it is also the check: a case whose refusal no longer
answers the code and field it is published under fails the generator instead of being written out.

They are examples, not a schema. `contracts/dast-integration.openapi.json` is the contract, and it
is committed.

## What each file holds

| key | what it is |
|---|---|
| `target` | the capability revision and launch requirements this target publishes |
| `moment` | which point of a run the queue is shown at, and one sentence saying why it looks like this |
| `launch` | the `POST /integrations/v2/runs` body for this target, and its `202` |
| `GET …/queue/descriptor` | the whole vocabulary, the action catalog, the enums and the cadence |
| `GET …/queue` | the page, with every row's own actions and the verdicts it is about |
| `GET …/queue/{item_id}` | the same page read for one item, which is where `history` carries that item's receipts |
| `refusals` | the refusals this moment produces, each from the path that raises it |

`index.json`, written beside them, lists every example with its `run_state` and the statuses its
queue holds.

From the `verify` moment on, a row carries `work_subjects`. The recorded verdict appears from that
moment on; the derived work that names it appears at the moment that work is queued — the
verification at `verify`, the production validation at `prod-validation`, the report at `audit`.
[The work queue](../../../docs/architecture/work-queue.md) owns what the roles mean and how a
consumer composes a sentence from them.

## Reading them in the order a client would

1. **Launch.** Send `launch.request`. `capability_revision` is the one the catalog published; a
   stale one is refused rather than run.
2. **Fetch the descriptor once.** It carries one vocabulary per value a row or the page can show,
   each entry with its wording and a generic icon token, plus `enums` — the admissible values for
   each list-valued field. Cache it against `descriptor_digest`.
3. **Read the queue on the cadence it gives you.** `client_hints.poll_interval_seconds` is this
   side's decision. Send `If-None-Match` with the previous `ETag`; an unchanged page answers `304`
   with no body. Re-fetch the descriptor when the page reports a different `descriptor_digest`.
4. **Render each row from the row.** `actions` carries the method, the address and the exact fields
   each action takes. A field with `read_only: true` is shown and never submitted. A field with
   `values_from` draws its options from the descriptor's `enums` under that key.
5. **Drive it by calling back the addresses you were given.** They are relative to
   `/integrations/v2/`. Every mutation also carries `request_id` and `expected_revision`, described
   once in the descriptor's `mutation_envelope`.

## Every id on a row is rendered from the descriptor

A row carries ids, not words: `"phase": "6"`, `"status": "running"`, `"wait_reason":
"research-environment"`, `"type": "planned"`. The wording for each lives once, in the descriptor's
`vocabulary`, keyed by that id:

```
row            descriptor                       renders as
"phase": "6"   vocabulary.phase[id="6"]         "Run checks"
"status": …    vocabulary.status[id=…]          label, help, icon, group, severity
"wait_reason"  vocabulary.wait[id=…]            label, help, icon, severity
"type": …      vocabulary.kind[id=…]            label, help, icon
"agent_contract" vocabulary.contract[id=…]      label, help, icon
sessions[].outcome vocabulary.attempt_outcome[id=…]  label, help, icon, severity (null: not recorded)
```

Token totals need no rendering rule of their own: a row's `tokens` is numbers only, and a phase's or the
run's `spend` adds a `unit`, a `sampled_at` stamp and `measures` that carry their own label, help and icon
like every other measure.

A subject on a row is rendered the same way: its `role` from `vocabulary.subject_role` and its
`status` from `vocabulary.verdict_status`.

The page has one of its own: `run_state` renders from `vocabulary.run_state` the same way, and is a
field of the page rather than of a row.

The same holds for a field's options: `{"type": "enum", "values_from": "skill"}` draws them from
`enums.skill`. Nothing is repeated on the row, which is what keeps a 500-row page inside the
response limit and leaves one place to change a wording.

## What a row does not carry

The addresses of the engine's own files. A job's result and error are written inside the run
folder, which no integrator can open, so the page does not publish their paths — `status` says
whether the work produced an answer, and the run's `/results` endpoint delivers what it produced.
An operator on the host reads the files through `dast workflow-job`.

## One of them is a run that is over

`moment.lifecycle` says which. What a finished run's queue offers, and what it still answers, is
[the work queue](../../../docs/architecture/work-queue.md)'s. In the example, look at `run_state`
and `mutations_frozen` on the page, at the empty `actions` on every row but the standing pause, at
the empty `run_actions` beside a complete `action_catalog` in the descriptor, and at
`refusals.run_is_over`.

## The examples are rendered for a caller holding everything

`queue:read`, `queue:control` and `run:annotate`. A caller granted less is served less: its
descriptor reports only the capabilities it holds, its `run_actions` carry only the controls those
cover, and its rows carry only the actions it may use. A `queue:read`-only caller sees rows with an
empty `actions` list — which is the correct rendering, not an error.

## What differs between the files, and what does not

The vocabulary, the action catalog, the mutation envelope and the client hints are the same in
every file: they describe the queue, not the target. `enums.scope`, `execution.session_capacity`,
the rows and the counts are the run's own. `enums.skill` is the check directory, so it is shared
today and would differ between deployments.

Adding a vocabulary value, an action, a field or an icon token is additive and needs no change on
your side. One can also be removed or renamed under the same `contract_version`: engine and consumer are
released together.
