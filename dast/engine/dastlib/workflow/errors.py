"""Workflow failures exposed by the job-ledger API."""


class WorkflowRunNotFound(LookupError):
    """The requested run folder does not exist."""


class WorkflowRunInvalid(ValueError):
    """A required run artifact is present but is not complete JSON."""


class JobConflict(RuntimeError):
    """A compare-and-set precondition no longer matches durable ledger state."""


class JobRevisionConflict(JobConflict):
    """The command names a ledger revision that is no longer current.

    It carries the current one, so a caller is told what to decide against rather than left to read
    the queue and guess which of its own commands lost the race.
    """

    def __init__(self, message, *, current_revision):
        super().__init__(message)
        self.current_revision = current_revision


class HostRefusal(JobConflict):
    """The host could not do what the queue needs next, so an operator looks at the host, not at the engine."""


class RunIsTerminal(JobConflict):
    """The run has ended, so its queue takes no mutation but releasing a pause.

    Typed because this refusal is the one the queue page predicts, in `mutations_frozen`: whoever
    checks that the two agree has to tell it apart from the ordinary conflicts, and the only other
    way to do that is to match the message text.
    """


class JobInvalid(ValueError):
    """A job would violate lifecycle identity or result obligations."""


class JobFieldInvalid(JobInvalid):
    """One named input is what the refusal is about, and the admissible values are known.

    Typed rather than left for a caller to read out of the message: the gateway turns this into a
    refusal a form can point at, and recovering the field by matching text would break on rewording.
    """

    def __init__(self, message, *, field, allowed=()):
        super().__init__(message)
        self.field = field
        self.allowed = tuple(str(value) for value in allowed)


class JobOutsideEngagement(JobFieldInvalid):
    """The scope is well formed and this run may not reach it, so no rewording of the job would admit it."""


class JobBudgetExceeded(JobInvalid):
    """The work is retained but this run has no remaining check-population capacity."""


class JobNotFound(LookupError):
    """No job in this run has the requested stable id."""
