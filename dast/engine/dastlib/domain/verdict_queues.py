"""Queue-candidate projections shared by workflow and run services."""

from collections import defaultdict
from dataclasses import dataclass

from dastlib.domain.workflow_models import DerivedQueueName


@dataclass(frozen=True)
class VerdictCandidate:
    item: str
    target: str
    verdict_id: str


def queue_candidates(queue_name, results, *, production=None):
    """Return the distinct verdicts of a run that owe the named derived queue.

    A damaged row naming no check, or carrying no item, owes nothing.
    """
    return tuple(dict.fromkeys(
        VerdictCandidate(row.item, row.target, row.identity)
        for row in results.rows
        if owes_work(queue_name, results, row, production=production)
    ))


def _owes_verification(results, row, _production):
    """A confirmed finding is challenged independently, and so is any finding another verdict refutes."""
    return row.is_confirmed_finding or bool(results.refuted_by(row))


def _owes_production_validation(_results, row, production):
    """A confirmed finding, whoever reports it, unless production has no separate answer to give.

    A verdict on a production address already is the production verdict, and one whose component
    production does not carry has nothing there to validate (`ProductionSurface.owes_validation`).
    """
    return row.is_confirmed_finding and not (production and not production.owes_validation(row.target))


_QUEUE_RULES = {
    DerivedQueueName.VERIFY: _owes_verification,
    DerivedQueueName.PRODVAL: _owes_production_validation,
    DerivedQueueName.REPORT: lambda results, row, _production: results.owes_report(row),
}


def may_owe(queue_name, *, production):
    """Whether any verdict of a run with this production surface could owe the named queue work.

    An empty surface answers as it does for one verdict: the work is owed, and minting it says what is missing.
    """
    return queue_name != DerivedQueueName.PRODVAL or not production or production.may_owe_validation()


def owes_work(queue_name, results, row, *, production=None):
    """Whether one recorded verdict owes the named derived queue work."""
    return bool(str(row.check_id or "").strip() and row.item and _QUEUE_RULES[queue_name](results, row, production))


def related_subjects(queue_name, results, row):
    """What this queue's work on `row` takes from each other verdict, by that verdict's identity.

    A verification weighs the subjects of `row` the other verdict refutes. A report rests on that ruling too, and
    states the subjects the other verdict left to `row`, as confirmed as that verdict is and in its stead when
    nothing else of it is reported. Work raised for anything else is out of date.
    """
    if queue_name == DerivedQueueName.PRODVAL:
        return {}
    against = {other.identity for other in results.refuted_by(row)}
    related = defaultdict(list)
    for ceded in row.ceded:
        if ceded.refuted and ceded.owner_verdict_id in against:
            related[ceded.owner_verdict_id].append(ceded.subject)
    if queue_name == DerivedQueueName.REPORT:
        whole = {source.identity for source in results.written_up_in(row)}
        for source, subjects in results.received_from(row):
            extent = "whole" if source.identity in whole else "part"
            related[source.identity].extend([str(source.status), extent, *subjects])
    return dict(related)
