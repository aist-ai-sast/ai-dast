"""Read-only plan ranking, status projections and the commands that answer from them."""

import json
import sys

from pydantic import ValidationError

from dastlib import run_folder
from dastlib.domain import plan_models as plan_models_mod
from dastlib.run import plan_persistence as plan_persistence_mod


def last_tested(target, check_ids, *, history_db):
    """The date each of `check_ids` last carried a verdict in a run of `target`; absent means never."""
    wanted = [str(check_id) for check_id in check_ids if check_id]
    if not wanted:
        return {}
    connection = history_db.connect()
    try:
        rows = connection.execute(
            "SELECT cr.check_id, MAX(r.run_date) FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
            f"WHERE r.target=? AND cr.check_id IN ({','.join('?' for _ in wanted)}) GROUP BY cr.check_id",
            (target, *wanted),
        ).fetchall()
    finally:
        connection.close()
    return {check_id: run_date for check_id, run_date in rows if check_id}


def ranked_explore(target, rows, *, history_db):
    """`rows` (each with an `id`) least-recently-tested first, and the last-tested date by row id."""
    tested = last_tested(target, [row.id for row in rows], history_db=history_db)
    return sorted(rows, key=lambda row: (tested.get(row.id, "0000-00-00"), row.id)), tested


def plan_status_map(stored_plan):
    """Each row's status in a stored plan, keyed by section and id, for a rebuild to carry forward.

    The one tolerant reader of a stored plan: a row whose status `PlanRow` refuses is not carried, so the
    rebuilt row is decided again rather than kept in a state nothing launches or settles.
    """
    stored_plan = stored_plan if isinstance(stored_plan, dict) else {}
    statuses = {}
    for section in plan_models_mod.PlanSection:
        entries = stored_plan.get(section)
        for entry in entries if isinstance(entries, list) else ():
            try:
                row = plan_models_mod.PlanRow.model_validate(entry)
            except ValidationError:
                continue
            if row.id:
                statuses[(section, row.id)] = row.status
    return statuses


def cmd_plan_row(a, *, layout):
    """One plan row, for the agent executing it.

    A runner is handed its row's identity and reads the plan to confirm what it is executing; the plan holds
    every other row too, so opening it for one row loads the whole worklist. Addressed by `--id`, else by
    `--skill` and `--scope` for a row that carries no id.
    """
    plan = plan_persistence_mod.load_plan(layout.runs_dir, a.run_id)

    def wanted(row):
        # A row is addressed only by the current plan id. Historical check_id is provenance carried into a
        # re-test row, not an alternate selector for current work.
        if a.id:
            return a.id == row.id
        return bool(a.skill) and row.skill == a.skill and (not a.scope or row.scope == a.scope)

    rows = [row for row in plan.section_rows(a.section) if wanted(row)]
    if not rows:
        print(f"plan-row: no {a.section} row in {a.run_id} for {a.id or a.skill!r}", file=sys.stderr)
        return 3
    if len(rows) > 1:
        print(
            f"plan-row: {len(rows)} {a.section} rows match — address one by --id: " + ", ".join(row.id for row in rows),
            file=sys.stderr,
        )
        return 3
    print(json.dumps(rows[0].model_dump(by_alias=True, exclude_unset=True), indent=2))

#: What a caller launching a wave needs of a plan row. The rest — the rationale a row carries, its source
#: run and dates — is the plan's bulk, and `plan-row` hands it over for the one row a runner executes.
_LAUNCH_FIELDS = ("id", "check_id", "skill", "scope", "status", "target")

#: How much of a row's `item` one line carries. It identifies the row for a reader; `plan-row` has it whole.
_ITEM_CHARS = 120


def cmd_plan_rows(a, *, layout):
    """The rows of one plan section, narrowed by status — the answer before launching a wave.

    The orchestrator asks "what is still pending in this section" once per wave. Answering it by loading
    `plan/check-plan.json` pulls every other row of the worklist into the asker's context alongside the ones
    it wanted.

    Refuses with 3 when the run has no built plan — absent, unreadable, or still the placeholder the run was
    created with (`CheckPlan.is_built`), as `plan-row` and `activity` do: this answer decides what a wave
    launches, so "no plan" answered as "nothing pending" would skip the section and read as worked out.
    """
    plan = plan_persistence_mod.load_built_plan(layout.runs_dir, a.run_id)
    if plan is None:
        print(f"plan-rows: no built plan at {run_folder.check_plan_file(layout.runs_dir, a.run_id)}", file=sys.stderr)
        return 3
    wanted_status = (getattr(a, "status", "") or "").strip()
    counts = {}
    shown = 0
    for row in plan.section_rows(a.section):
        status = row.status.value
        counts[status] = counts.get(status, 0) + 1
        if wanted_status and status != wanted_status:
            continue
        answer = {field: getattr(row, field, "") for field in _LAUNCH_FIELDS}
        answer["status"] = status
        answer["item"] = (row.item or "")[:_ITEM_CHARS]
        print(json.dumps(answer, sort_keys=True))
        shown += 1
    # On stderr, so the rows stay a clean JSON stream: the per-status tally is what tells a caller whether
    # the section is worked out or whether its filter simply matched nothing.
    print(f"plan-rows: {shown} shown of {sum(counts.values())} in {a.section} — {counts}", file=sys.stderr)
    return 0


def cmd_explore_plan(a, *, load_spec, history_db):
    target_spec = load_spec(a.target)
    if not target_spec:
        print(f"target '{a.target}' not found/invalid")
        sys.exit(1)
    menu = target_spec.explore_rows()
    if not menu:
        print(f"{a.target}: no explore menu.")
        return
    ranked, last_tested_by_id = ranked_explore(a.target, menu, history_db=history_db)
    print(f"explore-plan [{a.target}] — {len(menu)} menu checks, least-recently-tested first:")
    for row in ranked:
        print(f"  {(last_tested_by_id.get(row.id) or 'never'):12} {row.id} ({row.skill})")
    print(f"\nrecommended rotation slice (light run, top {a.top}): {', '.join(row.id for row in ranked[: a.top])}")
    print("(deep run: work the ENTIRE menu, not a slice.)")
