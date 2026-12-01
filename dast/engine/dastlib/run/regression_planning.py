"""Regression work selection for a run plan."""

from __future__ import annotations

import datetime
import hashlib
import re
import typing

from dastlib.domain import (
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
)
from dastlib.domain.check_result_models import VerdictStatus
from dastlib.scenarios import base as scenarios_base

REGRESSION_ID_PREFIX = "REG-"


class _SelectedFinding(typing.NamedTuple):
    """One recorded confirmed finding this planner is deciding whether to re-test.

    `skill` and `repository` are what the registered work behind this finding's verdict read — the
    check, and the source checkout it bound. Both blank where that work does not resolve or names no
    check; the row still carries the finding, and `plan_state`'s settler decides what becomes of it.
    `unregistered` tells the two apart, so the row can say which happened.
    """

    check_id: str
    item: str
    run_id: str
    run_date: str
    recorded_on: str
    skill: str = ""
    repository: str = ""
    unregistered: bool = False


#: The marker a minted regression id carries before its digest, reserving that shape for the engine. Agents
#: record regression verdicts under ids of their own — `REG-ISSUE-24`, `REG-ISSUE-123456` — and a bare hex tail
#: would read a six-digit tracker number as minted, dropping a confirmed prior finding with no trace.
_MINTED_ID_MARKER = "gen"
REGRESSION_ID_DIGEST_LENGTH = 6


def _is_minted_regression_key(key):
    """Whether this key is one `_regression_row_id` produced, rather than one an agent chose."""
    head, _, tail = (key or "").rpartition("-")
    digest = tail.removeprefix(_MINTED_ID_MARKER)
    return (
        head.startswith(REGRESSION_ID_PREFIX)
        and tail.startswith(_MINTED_ID_MARKER)
        and len(digest) == REGRESSION_ID_DIGEST_LENGTH
        and all(character in "0123456789abcdef" for character in digest)
    )


def _is_regression_retest(check_id, _item):
    """Whether a recorded verdict is this set's own output rather than a finding owed a re-test.

    A tracker issue may legitimately use a human `REG-...` id, so only the engine-minted digest identifies
    a re-test. Item remains the finding identity and is never parsed as a derived-id fallback.
    """
    return _is_minted_regression_key(check_id)


def _regression_row_id(_check_id, item, recorded_target=""):
    """A row id that addresses one finding and only that one.

    The truncated slug carries a digest of the full key, derived from the finding rather than its position,
    so a re-ordered query cannot move an id between two findings whose slugs agree.
    """
    # Finding identity follows the verdict artifact: item is authoritative and the recorded asset only
    # separates the genuinely ambiguous case where the same item exists on more than one asset. check_id is
    # provenance and may legitimately change when the finding is re-recorded by different registered work.
    key = f"{recorded_target}\0{item}" if recorded_target else item
    digest = hashlib.sha1(key.encode()).hexdigest()[:REGRESSION_ID_DIGEST_LENGTH]
    slug = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")[:48] or "item"
    return f"{REGRESSION_ID_PREFIX}{slug}-{_MINTED_ID_MARKER}{digest}"


def _retested_row_id(check_id, _item):
    """The row a re-test verdict answers for, read back off how the re-test was recorded, or "".

    The inverse of `_regression_row_id` as far as one exists: a minted id cannot be reversed into its key,
    but a re-test carries that id verbatim as its mandatory `check_id`, and the plan addresses rows by
    exactly that id. Item remains opaque.
    """
    return check_id if _is_minted_regression_key(check_id) else ""


#: The pacing a target gets when it declares no `regression:` block of its own — the ONLY statement of these
#: numbers in the engine, read once by `cmd_plan_build`. A target that needs different values says so in its
#: spec, beside the `network_scope` tunables that pace the endpoint axis the same way.
#:
#: Why a rest at all: without one, every confirmed finding a target ever had is re-tested on every run,
#: including the ones settled the day before and the ones already found fixed. A nightly run learns nothing
#: new about a defect it settled yesterday, and the re-test costs a check-runner. Why a cap as well: the
#: cooldown alone turns "all of them, every night" into "all of them, one night in fourteen", which moves
#: the pile rather than spreading it.
REGRESSION_COOLDOWN_DAYS = 14
REGRESSION_MAX_ROWS_PER_RUN = 10


def _days_since(day, today):
    """Whole days from an ISO date to `today`, or `None` when the stored value is not a date."""
    try:
        return (today - datetime.date.fromisoformat(str(day)[:10])).days
    except (TypeError, ValueError):
        return None


def _scan_recorded_verdicts(rows):
    """One pass over the target's non-derived verdicts, newest first, answering three questions.

    Returns when each finding last reached a verdict of its own check — the query filters derived rows
    out — when each re-test row was last answered, and the confirmed findings owed a re-test. One pass
    because the three share the ordering, and which rows answer which question is decided here.
    """
    last_verdict = {}
    retest_dates = {}
    selected = []
    seen_keys = set()
    for check_id, item, run_id, run_date, recorded_on, status in rows:
        regression_key = (recorded_on or "", item or "")
        if not regression_key[1]:
            continue
        # A verdict this set itself produced is not a finding owed a re-test; reading it back would carry the
        # same prior finding again, under a prefix doubling once per run. Its DATE still counts, though, and
        # under the row it re-tested rather than under its own key: the mandatory check_id is that row id,
        # so taking only the skip leaves the original finding dated from its discovery forever — always past
        # the cooldown, and always first in the queue.
        if _is_regression_retest(check_id, item):
            row_id = _retested_row_id(check_id, item)
            if row_id and status not in check_result_models_mod.NON_VERDICT_STATUSES:
                retest_dates.setdefault(row_id, run_date)
            continue
        # Only a row that reached a VERDICT answers for the finding. `not-tested` makes no claim — a run
        # that declined to test a confirmed vulnerability has not answered it, and letting that refresh the
        # clock rests the finding for the whole cooldown while its rationale tells the operator it was
        # re-tested. That is Phase 5's "never silence" undone quietly.
        if status not in check_result_models_mod.NON_VERDICT_STATUSES:
            last_verdict.setdefault(regression_key, run_date)
        if status != VerdictStatus.VULN or regression_key in seen_keys:
            continue
        seen_keys.add(regression_key)
        selected.append(
            _SelectedFinding(
                check_id=check_id,
                item=item or "",
                run_id=run_id,
                run_date=run_date,
                recorded_on=recorded_on or "",
            )
        )
    return last_verdict, retest_dates, selected


def regression_items(
    target,
    *,
    history_db,
    work_of,
    performable,
    in_scope=(),
    assets_of=None,
    today=None,
    cooldown_days=REGRESSION_COOLDOWN_DAYS,
    max_rows=REGRESSION_MAX_ROWS_PER_RUN,
):
    """The prior findings this run re-tests, and the ones it settles without spending a check-runner.

    Three reasons settle a row instead of dispatching it, and each carries its own `rationale` so the run
    record says which one applied:

    - **outside this run's scope** — `in_scope` is the assets this run selected and `assets_of` is the
      scenario's answer to which asset each finding is on, called once with every finding in order. No
      `assets_of`, or an empty `in_scope`, settles nothing on scope: what a single-host target wants, and
      what a run that planned before selecting gets. The cooldown below still applies there — it asks when a
      finding was last answered, which has nothing to do with which assets a run selected.
    - **rested less than `cooldown_days`** — some run reached a verdict on it more recently than that. The
      date compared is the last verdict of ANY status, not the last `vuln`: a finding re-tested yesterday
      and found fixed has been answered just as much as one found still open.
    - **over `max_rows`** — due, but this run already took its share. Oldest verdict first, so the pile
      drains instead of rotating.

    A finding the scenario cannot place is still dispatched, so an unrecorded asset is re-tested rather than
    silently dropped — but it is subject to the cooldown like every other row, which is what stops an
    unplaceable finding from being re-tested every single night forever.

    `work_of` answers what each finding's own registered work read — its check and its source
    repository — called once with every `(run_id, check_id)` in order. A row carries both, because a
    plan row is handed to a runner as one methodology bound to one asset, and a source-reading check
    cannot bind a checkout on a target naming several without the repository. Where it answers
    nothing the row still carries the finding and says so in its rationale; the planner that settles
    unperformable rows is what decides what becomes of it. Required, with no default: a default blank
    answer would settle the whole regression section under a reason that blames the rows for what the
    caller did not supply.

    `performable` is the run's one answer to "can this row be performed at all", asked of the same
    owner the settler asks. A row it refuses is still planned and still visible, and takes no share:
    it will be settled, so nothing will ever record a verdict against it, so its age would otherwise
    grow forever and hold the same slot every night. Required for the same reason as `work_of`.
    """
    # Asked before connecting: sqlite3 CREATES the file it is given, so a fresh installation would be left
    # with an empty database by the act of asking it what regressed. `HistoryDatabase` carries both halves so
    # the question and the connection cannot name different stores.
    if not history_db.exists():
        return []
    today = today or datetime.date.today()
    db_connection = history_db.connect()
    rows = db_connection.execute(
        "SELECT cr.check_id, cr.item, cr.run_id, r.run_date, cr.target, cr.status "
        "FROM check_results cr JOIN runs r ON cr.run_id=r.run_id "
        "WHERE r.target=? "
        "AND cr.check_id IS NOT NULL AND cr.check_id!='' "
        # Every derived verdict, not production validation alone: a `FIX-COMMIT` row answers whether a
        # commit fixed a finding, so reading it back as a confirmed finding owes a re-test to a question
        # nobody asked.
        f"AND {check_result_models_mod.not_derived_verdict_sql('cr')} "
        "ORDER BY r.run_date DESC, cr.run_id DESC, cr.check_id, cr.item",
        (target,),
    ).fetchall()
    db_connection.close()
    scoped = {str(host).lower() for host in in_scope}
    last_verdict, retest_dates, selected = _scan_recorded_verdicts(rows)

    # What each finding's own registered work read, asked once for the whole set — the same shape as
    # the asset question below, and for the same reason: both read artifacts shared across findings.
    sources = work_of([(finding.run_id, finding.check_id) for finding in selected])
    selected = [
        finding._replace(unregistered=True) if source is None
        else finding._replace(skill=source.skill, repository=source.repository)
        for finding, source in zip(selected, sources, strict=True)
    ]

    findings = [
        scenarios_base.RecordedFinding(recorded_target=finding.recorded_on, check_id=finding.check_id)
        for finding in selected
    ]
    # Asked alongside the real findings: can this scenario place a host this run SELECTED? A selection is
    # drawn from the scenario's own pool, so a "no" means the pool it is answering from is not the one the
    # selection came from — it was not written yet, or it was rewritten between the two steps. That is the
    # only state in which an empty answer may not be read as "a host this run did not select".
    probe = [scenarios_base.RecordedFinding(recorded_target=host) for host in sorted(scoped)]
    answers = assets_of(findings + probe) if assets_of and scoped else ("",) * len(findings)
    placed, can_place = answers[: len(findings)], any(answers[len(findings) :])
    # Where the scenario cannot place a finding, the host it was RECORDED on still answers this planner's
    # narrower question. The two questions differ: the scenario is asked which of ITS assets a finding is on,
    # and answers "" for a host its currently-discovered pool no longer carries — which the audit reports, and
    # rightly, since a pool that lost a host it has findings on is worth a look. But for deciding what to
    # re-test, a host absent from the pool is simply a host this run did not select. Reading it as "unknown,
    # so it might be in scope" re-tests a host that no longer exists, on every run, forever.
    #
    # `""` means four different things to the scenario, and only one of them is "a host the pool lost". The
    # fallback therefore applies only when `can_place` above proved the scenario is answering from the pool
    # this run selected out of. A run whose pool is missing places nothing, and settling every prior finding
    # out of scope on that reading is the silent failure this whole change exists to remove.
    assets = tuple(
        asset
        or (
            finding.recorded_on
            if can_place and finding.recorded_on and finding.recorded_on.lower() != str(target).lower()
            else ""
        )
        for asset, finding in zip(placed, selected, strict=True)
    )

    rested = {}
    unperformable = set()
    for finding, asset in zip(selected, assets, strict=True):
        if asset and asset not in scoped:
            continue
        row_id = _regression_row_id(finding.check_id, finding.item, finding.recorded_on)
        if not performable(finding.skill, finding.repository):
            # Out of the running for a slot, not out of the plan: a row this run cannot perform is
            # settled and never reaches a runner, so no verdict is ever recorded against it, so its
            # age grows forever and oldest-first would hand it the same slot every night. Asked of
            # the one owner of that question rather than tested here, because "cannot be performed"
            # is more than a missing check — an unbindable checkout and an argument this run has no
            # value for settle a row just as permanently, and a second opinion here would spend the
            # share on rows the settler then closes.
            unperformable.add(row_id)
            continue
        # The later of the two, because either can be the last time anyone answered for this finding: a
        # verdict recorded under its own key, or a re-test recorded under the row id the plan minted for it.
        answered = max(
            filter(None, (last_verdict.get((finding.recorded_on, finding.item)), retest_dates.get(row_id))),
            default=None,
        )
        rested[row_id] = _days_since(answered, today)
    # Oldest verdict first, so a run takes the findings nobody has looked at longest. An unknown date sorts
    # first: a row whose history cannot be dated is one nothing proves was re-tested.
    due = [row_id for row_id, age in rested.items() if age is None or age >= cooldown_days]
    due.sort(key=lambda row_id: (rested[row_id] is not None, -(rested[row_id] or 0)))
    taken = set(due[:max_rows])

    planned = []
    for finding, asset in zip(selected, assets, strict=True):
        row_id = _regression_row_id(finding.check_id, finding.item, finding.recorded_on)
        age = rested.get(row_id)
        if asset and asset not in scoped:
            status, rationale = plan_models_mod.PlanRowStatus.OUT_OF_SCOPE, "asset is outside this run's selected scope"
        elif row_id in unperformable:
            # Still planned and still visible, so the settler names it and the audit counts it — it
            # simply took no slot. Which of the two reasons applies is worth saying: an author can act
            # on work that registers no check, and only the prior run explains a plan that is gone.
            status, rationale = plan_models_mod.PlanRowStatus.PENDING, (
                f"the plan of run {finding.run_id} no longer registers {finding.check_id}, "
                "so the check that found this cannot be named" if finding.unregistered else ""
            )
        elif row_id in taken:
            status, rationale = plan_models_mod.PlanRowStatus.PENDING, ""
        elif age is not None and age < cooldown_days:
            status, rationale = (
                plan_models_mod.PlanRowStatus.DEFERRED_ROTATION,
                (f"re-tested {age} day(s) ago; the regression cooldown is {cooldown_days}"),
            )
        else:
            status, rationale = (
                plan_models_mod.PlanRowStatus.DEFERRED_ROTATION,
                (f"due, but this run already took its {max_rows} oldest"),
            )
        planned.append(
            plan_models_mod.PlanRow(
                id=row_id,
                check_id=finding.check_id,
                item=finding.item,
                skill=finding.skill,
                repository=finding.repository,
                source_run=finding.run_id,
                source_date=finding.run_date,
                target=asset,
                rationale=rationale,
                status=status,
                origin=plan_models_mod.PlanRowOrigin.REGRESSION,
            )
        )
    return planned
