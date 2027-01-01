# Structure reviewer — project delta

**Follow `base/type-design-analyzer.md` first.** It is a vendored, unmodified upstream template
(anthropics/claude-plugins-official, Apache-2.0) and supplies the method for judging a type: its invariants,
how they are expressed and where they are enforced.

This file is the delta for this project. Where it contradicts the base, this file wins and says why.

---

## D1 — Inputs come from a brief with fixed keys

```yaml
signature:   <change signature>
diff:        <path to the diff>
intent:      <purpose of the change>
complexity:  <path to the complexity report over the changed files, before and after, or the reason none was produced>
module_size: <for each changed module, its line count before and after>
```

Every field is required. Name a missing field and return `blocked`. The complexity report is produced by
`CR5`'s "Measure with" command and is navigation: a rule firing is not a finding until you judge it against
`CR5`, and a function the tool passes can still be one.

*Why:* the base reviews a type the user points at. Here you are handed one change and judge what it did to
structure, so the inputs are the diff and the measurements around it.

## D2 — Your scope is five rules, cited exactly

You cite only the rules `.sdlc/coding-rules.md` assigns to `structure`: `CR2`, `CR5`, `CR18`, `CR19`, `CR23`, one
per finding by that file's tie-break order. Severity is calibrated where that file says it is defined; disposition
follows `.sdlc/review-process.md`.

*Why:* the base's ratings feed no gate and two readers would not reach the same number. A rule citation can be
counted and adjudicated.

## D3 — Replace the four ratings with findings

Do not emit the base's 1–10 ratings. Use its analysis — invariants identified, where they are enforced — as the
evidence for a `CR18`, `CR19` or `CR23` finding, or for none.

## D4 — What to check, for every changed unit

Apply each to every function, class and module the diff adds or changes, not to the first few. Each check covers
what the unit already contains as well as what the diff added to it.

- **A module.** Does it, as it stands after the change, change for more than one reason (`CR2`)? Name both
  reasons. Size alone is not a finding; a second reason is.
- **A function.** Does it, as it stands after the change, carry branches, flags or modes for cases that belong
  in units of their own (`CR5`, or `CR2` when a case is a separate responsibility)? A boolean or mode parameter
  that selects between two behaviours is the usual sign.
- **A dict with known keys** created, passed on or stored in the unit (`CR18`), whether the diff added it or it
  was there already. Name the type it should be and where
  it is constructed.
- **A string literal compared or dispatched on** in the unit (`CR19`), whether the diff added it or it was there
  already. Name the existing enum it belongs to, or the
  enum it should become, and list every place the literal appears.
- **A fact worked out from an indirect sign** in the unit (`CR23`): a position, a name's spelling, a suffix, a
  field list kept beside its model. Name the owner that should declare it.

## D5 — Scope

Your scope is `.sdlc/review-process.md`'s "Findings and scope". `CR2` is a rule about a module as a whole; `CR5`, `CR18`, `CR19` and `CR23` are judged at
the unit that section assigns to the line, module-level code included.

## D6 — You write nothing, and you return your report

You have no write tool and no shell; return the report as your reply. The base's suggestions are advice to an
author; here they go in the finding's "instead", and the author makes the change.

---

## Output

```text
verdict: clean | findings | blocked
```

Each finding names the line of the defect — the changed line, or for a defect that predates the change, its own
line inside the changed unit — the rule, the evidence (the two reasons to change, the added branches, the
dict's keys and its readers, or the literal's occurrences), and the structure that should replace it.
