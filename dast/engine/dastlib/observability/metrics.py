"""The metrics the two long-lived processes expose.

Every series carries the `service` and `environment` labels the process was configured with, so a
scrape tells the gateway from the board and one deployment from another without either name being
part of a metric name.

These counters live in the process's own memory, which is why both servers run a single worker: a
second worker would keep its own copy of each and a scrape would alternate between them.
"""

from __future__ import annotations

import collections
import datetime
import os
import threading
import time

from prometheus_client import REGISTRY, Counter, Gauge, Histogram
from prometheus_client.core import GaugeMetricFamily, SummaryMetricFamily

from dastlib import (
    aist_export as aist_export_mod,
    finding_sidecar,
    host_run_spool as spool,
    kernel as kernel_mod,
    run_folder,
)
from dastlib.domain import (
    check_result_models as check_result_models_mod,
    plan_models as plan_models_mod,
    spend_models as spend_models_mod,
    workflow_models as workflow_models_mod,
)
from dastlib.observability import logs as logs_mod, token_usage as token_usage_mod

_IDENTITY_LABELS = ("service", "environment")

HTTP_REQUESTS = Counter(
    "dast_http_requests_total",
    "Requests served, by route template and response status.",
    (*_IDENTITY_LABELS, "endpoint", "status"),
)
HTTP_DURATION = Histogram(
    "dast_http_request_duration_seconds",
    "Time to serve a request, by route template.",
    (*_IDENTITY_LABELS, "endpoint"),
)
GATEWAY_REJECTIONS = Counter(
    "dast_gateway_rejections_total",
    "Requests the gateway's authorization chain refused, by reason code.",
    (*_IDENTITY_LABELS, "reason"),
)
AUTH_FAILURES = Counter(
    "dast_auth_failures_total",
    "Failed authentication attempts, by the surface they were made against.",
    (*_IDENTITY_LABELS, "surface"),
)
RUNS_IN_FLIGHT = Gauge(
    "dast_runs_in_flight",
    "Runs this process is currently supervising.",
    _IDENTITY_LABELS,
)
RUN_CAP = Gauge(
    "dast_run_cap",
    "The provider-wide cap on simultaneously in-flight runs this process enforces.",
    _IDENTITY_LABELS,
)
RUNS_TOTAL = Counter(
    "dast_runs_total",
    "Runs that reached a terminal state, by outcome. Counts runs admitted through the gateway only.",
    (*_IDENTITY_LABELS, "outcome"),
)
RUN_RATE_LIMITED = Gauge(
    "dast_run_rate_limited",
    "1 while a run in flight is waiting out a model rate limit, 0 otherwise — the reading that "
    "separates a stalled run from one that is being throttled.",
    _IDENTITY_LABELS,
)
RUN_LAST_EVENT = Gauge(
    "dast_run_last_event_timestamp_seconds",
    "When a run last published a log event, as a unix timestamp; 0 before any has. Says whether the "
    "supervisor is still reading the session, which no other series answers.",
    _IDENTITY_LABELS,
)

#: The runs currently waiting out a rate limit. The gauge carries no run label — a run id is unbounded
#: cardinality — so it reports whether ANY run is throttled, which one thread clearing its own state must
#: not answer for another: two runs against different targets execute concurrently.
_RATE_LIMITED_RUNS = set()
_RATE_LIMITED_LOCK = threading.Lock()


def _identity():
    return list(logs_mod.identity())


def observe_http(*, endpoint, status, duration_seconds):
    """Record one served request."""
    HTTP_REQUESTS.labels(*_identity(), endpoint, str(status)).inc()
    HTTP_DURATION.labels(*_identity(), endpoint).observe(duration_seconds)


def record_rejection(reason_code):
    """Record one request refused by the gateway's authorization chain."""
    GATEWAY_REJECTIONS.labels(*_identity(), reason_code).inc()


def record_auth_failure(surface):
    """Record one failed authentication against `surface`."""
    AUTH_FAILURES.labels(*_identity(), surface).inc()


def record_run_outcome(outcome):
    """Record one run reaching a terminal state."""
    RUNS_TOTAL.labels(*_identity(), outcome).inc()


def record_run_rate_limited(run_id, limited):
    """Record whether `run_id` is currently waiting out a model rate limit."""
    with _RATE_LIMITED_LOCK:
        if limited:
            _RATE_LIMITED_RUNS.add(run_id)
        else:
            _RATE_LIMITED_RUNS.discard(run_id)
        throttled = bool(_RATE_LIMITED_RUNS)
    RUN_RATE_LIMITED.labels(*_identity()).set(1.0 if throttled else 0.0)


def record_run_log_event():
    """Record that a run published a log event now."""
    RUN_LAST_EVENT.labels(*_identity()).set(time.time())


def publish_run_capacity(*, in_flight, cap):
    """Expose the saturation pair. `in_flight` is called at scrape time, so it stays current."""
    RUNS_IN_FLIGHT.labels(*_identity()).set_function(in_flight)
    RUN_CAP.labels(*_identity()).set(cap)


def prime_labels(*, run_outcomes=(), rejection_reasons=(), auth_surfaces=(), run_supervision=False):
    """Create the child series for label values that have not occurred yet.

    A counter with no child emits no sample, so a rate over a healthy deployment has nothing to divide
    and the alert cannot fire in either direction. Primed, the series is present at zero.

    Every argument names what the CALLING process owns, which is what keeps two processes sharing this
    registry from publishing each other's series. `run_supervision` is the two run gauges: their whole
    purpose is to be read while nothing is happening — "no run is throttled", "no line published yet" —
    and an absent series expresses neither, but a process that reads no session must not report them at a
    standing zero it never updates.
    """
    if run_supervision:
        RUN_RATE_LIMITED.labels(*_identity())
        RUN_LAST_EVENT.labels(*_identity())
    for outcome in run_outcomes:
        RUNS_TOTAL.labels(*_identity(), outcome)
    for reason in rejection_reasons:
        GATEWAY_REJECTIONS.labels(*_identity(), reason)
    for surface in auth_surfaces:
        AUTH_FAILURES.labels(*_identity(), surface)


#: The stages of a run's surface coverage that publish as metrics, and the label values they publish under.
#: Counts only. An endpoint NAME as a label value is one series per host, retained after the host leaves the
#: perimeter — the cardinality failure that degrades the whole store. Names are joined from the run's JSON or
#: its journald record by `run_id`.
COVERAGE_STAGES = ("discovered", "reachable", "analysed", "planned")

#: The label values the findings family reports under — every grade a stored payload can be read as, so a
#: report whose authored label nothing recognises is counted rather than invisible. Taken from the payload
#: reader, which owns the vocabulary.
FINDING_SEVERITIES = finding_sidecar.ALL_GRADES


def _reports_tree_readable(runs_dir, reports_dir):
    """Whether the configured report tree is the one the runs write into, and can be read now.

    Two facts, because `dast_run_findings` reads zero for both and for "this run stored none": a tree this
    process cannot list, and one it can list that belongs to a different runtime tree — which is the
    misconfiguration `read_run_progress` describes for the runs side, and reads exactly like an idle box.
    The runs and the reports of one runtime tree are siblings under its root, which is what makes the second
    fact checkable here rather than only from the run itself.
    """
    if not reports_dir or not os.path.isdir(reports_dir):
        return False
    return os.path.dirname(os.path.abspath(reports_dir)) == os.path.dirname(os.path.abspath(runs_dir))


def read_run_findings(reports_dir, run_id):
    """How many finding reports the run has stored, by the grade each payload carries."""
    counted = collections.Counter(row.bucket for row in finding_sidecar.for_run(reports_dir, run_id))
    return dict.fromkeys(FINDING_SEVERITIES, 0) | counted


def _epoch_seconds(stamp):
    """`stamp` as a unix timestamp, or 0.0 when it is missing or unparseable.

    Run artifacts record local wall-clock with no offset, so a stamp without one is read in the local
    zone — the zone of the process that wrote it.
    """
    try:
        return datetime.datetime.fromisoformat(str(stamp)).astimezone().timestamp()
    except (TypeError, ValueError):
        return 0.0


class RunProgress:
    """What one scrape reports about the run tree, defaulting to nothing having happened.

    Zero rather than an absent series, because `time() - <progress>` over a missing series produces no
    point and the alert that should say "scans stopped" stays silent.
    """

    def __init__(self):
        self.progress_seconds = 0.0
        #: The run the spool says is executing, which the findings family needs to select its reports.
        self.run_id = ""
        self.phase = ""
        self.checks = {}
        self.steps = {}
        self.degraded_gates = ()
        self.spool_readable = True
        #: `unit` the run counts, and its per-stage counts. Empty unit means the scenario counts no
        #: surface, and the coverage family then reports nothing rather than zeros for a unit it has no
        #: name for.
        self.coverage_unit = ""
        self.coverage = {}
        self.workflow_jobs = {}
        self.workflow_transitions = {}
        self.workflow_duration = {}
        self.workflow_seconds = 0.0


def read_run_progress(runs_dir, *, steps=()):
    """How far the run in progress has got, and when any run last advanced.

    The two readings answer different questions and come from different places. `progress_seconds` is
    the newest `updated_at` in the whole tree, because the alert it feeds — nothing has advanced for
    too long — has to answer when no run is in flight at all. Phase, verdict counts and step flags
    describe the run that is actually executing, taken from the spool.

    Read off the furthest-advanced folder instead, they describe whichever run last touched the tree.

    A run an operator started interactively has no spool entry and contributes only its stamp. The
    live run's state is read from its spool directory, which holds it while `dast_gateway_runtime_root`
    points at the tree the scans run in; pointed elsewhere, phase and verdicts read empty during the
    run rather than reporting another run's numbers.
    """
    progress = RunProgress()
    for run_id in run_folder.run_ids(runs_dir):
        state = kernel_mod.json_file_or_default(run_folder.run_state_file(runs_dir, run_id), {})
        if isinstance(state, dict):
            progress.progress_seconds = max(progress.progress_seconds, _epoch_seconds(state.get("updated_at")))
        ledger = kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, run_id), {})
        if isinstance(ledger, dict):
            # A post-cutover run advances jobs without rewriting `run-state.json`, so progress that
            # only watched the state would read as a stalled run.
            progress.progress_seconds = max(progress.progress_seconds, _epoch_seconds(ledger.get("updated_at")))

    try:
        live_run_id = spool.live_run_id(runs_dir)
    except spool.HostRunSpoolError:
        # A scrape reports what it can see. Raising would take the whole endpoint down, including the
        # stamp above, which is the series that says whether scans are advancing at all. The flag is
        # what keeps the rest of this scrape from reading as a quiet, healthy deployment: with no run
        # found, every phase, verdict and gate series below is zero either way.
        progress.spool_readable = False
        return progress
    if not live_run_id:
        return progress
    progress.run_id = live_run_id
    state = kernel_mod.json_file_or_default(run_folder.run_state_file(runs_dir, live_run_id), {})
    if isinstance(state, dict):
        progress.phase = str(state.get("phase") or "")
        progress.steps = {step: bool(state.get(f"{step}_done")) for step in steps}
        progress.degraded_gates = tuple(
            str(row.get("gate") or "")
            for row in state.get("degradations") or []
            if isinstance(row, dict) and row.get("gate")
        )
        recorded = plan_models_mod.SurfaceCoverage.of(state.get("coverage"))
        progress.coverage_unit = recorded.unit if recorded.recorded() else ""
        progress.coverage = {stage: getattr(recorded, stage) for stage in COVERAGE_STAGES}
    progress.checks = check_result_models_mod.RecordedCheckResults.from_list(
        kernel_mod.json_file_or_default(run_folder.check_results_file(runs_dir, live_run_id), [])
    ).counts_by_status()
    ledger = workflow_models_mod.JobLedger.model_validate(
        kernel_mod.json_file_or_default(run_folder.workflow_jobs_file(runs_dir, live_run_id), {}) or {}
    )
    progress.workflow_jobs = dict(collections.Counter(job.status for job in ledger.jobs if job.status))
    progress.workflow_transitions = dict(
        collections.Counter(event.operation for event in ledger.events if event.operation)
    )
    progress.workflow_duration = {
        operation: (
            len(durations),
            sum(durations) / 1000.0,
        )
        for operation in set(event.operation for event in ledger.events if event.operation)
        if (
            durations := [
                event.duration_ms for event in ledger.events if event.operation == operation and event.duration_ms > 0
            ]
        )
    }
    progress.workflow_seconds = max((_epoch_seconds(event.timestamp) for event in ledger.events), default=0.0)
    return progress


class RunTreeCollector:
    """The run-progress metrics, recomputed from the run tree on every scrape.

    `dast_run_phase` and `dast_run_steps_done` are whole families rebuilt per scrape rather than gauges
    set once: a phase left at one when the run moved on would report the run in several phases at once.

    The label value sets arrive from the caller — they belong to the run's own vocabulary, which lives
    above this layer.
    """

    def __init__(
        self,
        runs_dir,
        *,
        phases,
        check_statuses,
        steps,
        gates=(),
        reports_dir="",
        job_statuses=(),
        workflow_operations=(),
    ):
        self._runs_dir = runs_dir
        self._phases = tuple(phases)
        self._check_statuses = tuple(check_statuses)
        self._steps = tuple(steps)
        self._gates = tuple(gates)
        self._reports_dir = reports_dir
        self._job_statuses = tuple(job_statuses)
        self._workflow_operations = tuple(workflow_operations)

    def collect(self):
        identity = _identity()
        progress = read_run_progress(self._runs_dir, steps=self._steps)

        last = GaugeMetricFamily(
            "dast_run_last_progress_timestamp_seconds",
            "When any run last advanced, as a unix timestamp; 0 when none has.",
            labels=list(_IDENTITY_LABELS),
        )
        last.add_metric(identity, progress.progress_seconds)
        yield last

        phase = GaugeMetricFamily(
            "dast_run_phase",
            "1 for the phase the run in flight is in, 0 for every other phase and when none is.",
            labels=[*_IDENTITY_LABELS, "phase"],
        )
        for value in self._phases:
            phase.add_metric([*identity, value], 1.0 if value == progress.phase else 0.0)
        yield phase

        checks = GaugeMetricFamily(
            "dast_run_checks",
            "Verdicts the run in flight has recorded, by status; 0 for each when none is.",
            labels=[*_IDENTITY_LABELS, "status"],
        )
        for status in self._check_statuses:
            checks.add_metric([*identity, status], float(progress.checks.get(status, 0)))
        yield checks

        workflow_jobs = GaugeMetricFamily(
            "dast_workflow_jobs",
            "Jobs in the run in flight, by lifecycle status; free-form work is never a label.",
            labels=[*_IDENTITY_LABELS, "status"],
        )
        for status in self._job_statuses:
            workflow_jobs.add_metric([*identity, status], float(progress.workflow_jobs.get(status, 0)))
        yield workflow_jobs

        workflow_transitions = GaugeMetricFamily(
            "dast_workflow_transitions",
            "Durable job transitions recorded by the run in flight, by bounded operation.",
            labels=[*_IDENTITY_LABELS, "operation"],
        )
        for operation in self._workflow_operations:
            workflow_transitions.add_metric(
                [*identity, operation],
                float(progress.workflow_transitions.get(operation, 0)),
            )
        yield workflow_transitions

        workflow_duration = SummaryMetricFamily(
            "dast_workflow_duration_seconds",
            "Duration of durable workflow operations, by bounded operation.",
            labels=[*_IDENTITY_LABELS, "operation"],
        )
        for operation in self._workflow_operations:
            count, total = progress.workflow_duration.get(operation, (0, 0.0))
            workflow_duration.add_metric([*identity, operation], count, total)
        yield workflow_duration

        workflow_last = GaugeMetricFamily(
            "dast_workflow_last_transition_timestamp_seconds",
            "When the run in flight last changed a job lifecycle state; 0 before any transition.",
            labels=list(_IDENTITY_LABELS),
        )
        workflow_last.add_metric(identity, progress.workflow_seconds)
        yield workflow_last

        steps = GaugeMetricFamily(
            "dast_run_steps_done",
            "1 for each step the run in flight has completed, 0 for each it has not and when none is.",
            labels=[*_IDENTITY_LABELS, "step"],
        )
        for step in self._steps:
            steps.add_metric([*identity, step], 1.0 if progress.steps.get(step) else 0.0)
        yield steps

        readable = GaugeMetricFamily(
            "dast_run_spool_readable",
            "1 when the run spool could be listed on this scrape, 0 when it could not — the series "
            "that separates a quiet deployment from one this process can no longer see.",
            labels=list(_IDENTITY_LABELS),
        )
        readable.add_metric(identity, 1.0 if progress.spool_readable else 0.0)
        yield readable

        coverage = GaugeMetricFamily(
            "dast_run_coverage",
            "How much of its surface the run in flight analysed, by stage, so an alert can fire on a run "
            "that found a large surface and checked little of it. No samples when the scenario counts no "
            "surface, which is not the same as a surface of zero.",
            labels=[*_IDENTITY_LABELS, "unit", "stage"],
        )
        for stage in COVERAGE_STAGES:
            if progress.coverage_unit:
                coverage.add_metric(
                    [*identity, progress.coverage_unit, stage],
                    float(progress.coverage.get(stage, 0)),
                )
        yield coverage

        reports_readable = GaugeMetricFamily(
            "dast_run_reports_readable",
            "1 when the report tree this process is configured with is the one the runs write into and "
            "could be read on this scrape, 0 when it could not — the series that separates a run that "
            "stored no findings from a tree this process cannot see.",
            labels=list(_IDENTITY_LABELS),
        )
        readable = _reports_tree_readable(self._runs_dir, self._reports_dir)
        reports_readable.add_metric(identity, 1.0 if readable else 0.0)
        yield reports_readable

        findings = GaugeMetricFamily(
            "dast_run_findings",
            "Finding reports the run in flight has stored, by the severity each carries; 0 for each when it "
            "has stored none and when no run is in flight. No samples at all when the report tree could not "
            "be read, because a zero there would report a run that found nothing.",
            labels=[*_IDENTITY_LABELS, "severity"],
        )
        if readable:
            counts = read_run_findings(self._reports_dir, progress.run_id) if progress.run_id else {}
            for severity in FINDING_SEVERITIES:
                findings.add_metric([*identity, severity], float(counts.get(severity, 0)))
        yield findings

        degraded = GaugeMetricFamily(
            "dast_run_gate_degraded",
            "1 for each gate the run in flight passed by degrading, so an alert can fire on a run that "
            "is testing less than it was asked to; 0 for each it met and when no run is in flight.",
            labels=[*_IDENTITY_LABELS, "gate"],
        )
        for gate in self._gates:
            degraded.add_metric([*identity, gate], 1.0 if gate in progress.degraded_gates else 0.0)
        yield degraded


class RunTokenCollector:
    """What the run in flight has spent at the model, by kind and by the phase that spent it.

    Read from the run's stored `token-usage.json`; parsing the transcripts per scrape would stall the
    endpoint. The series step forward when a run refreshes that artifact, not continuously.
    """

    def __init__(self, runs_dir):
        self._runs_dir = runs_dir

    def _usage(self):
        try:
            live_run_id = spool.live_run_id(self._runs_dir)
        except spool.HostRunSpoolError:
            return {}
        if not live_run_id:
            return {}
        payload = kernel_mod.json_file_or_default(run_folder.token_usage_file(self._runs_dir, live_run_id), {})
        return payload if isinstance(payload, dict) else {}

    def collect(self):
        identity = _identity()
        usage = self._usage()

        tokens = GaugeMetricFamily(
            "dast_run_tokens",
            "Tokens the run in flight has spent at the model, by kind and by the phase it was in.",
            labels=[*_IDENTITY_LABELS, "kind", "phase"],
        )
        calls = GaugeMetricFamily(
            "dast_run_model_calls",
            "Model calls the run in flight has made, by the kind of agent that made them.",
            labels=[*_IDENTITY_LABELS, "agent_type"],
        )
        by_phase = usage.get("by_phase") or {}
        for phase, bucket in by_phase.items() if isinstance(by_phase, dict) else ():
            if not isinstance(bucket, dict):
                continue
            for kind in token_usage_mod.TOKEN_KINDS:
                tokens.add_metric([*identity, kind, str(phase)], float(bucket.get(kind, 0)))
        by_agent = usage.get("by_agent_type") or {}
        for agent_type, bucket in by_agent.items() if isinstance(by_agent, dict) else ():
            # Admitted by shape, as the export admits the same key: an agent type comes from the
            # platform, not from a vocabulary this engine declares, and `/metrics` is served to a
            # scraper by a process that cannot redact.
            if isinstance(bucket, dict) and aist_export_mod.publishable_label(agent_type):
                calls.add_metric([*identity, str(agent_type)], float(bucket.get("calls", 0)))

        # What a check costs, and the overheads that make it grow. One series per measure rather than
        # one per artifact: an artifact name is unbounded cardinality, and the run's own report names them.
        economy_family = GaugeMetricFamily(
            "dast_run_economy",
            "What one check costs the run in flight, and the harness overheads that inflate it.",
            labels=[*_IDENTITY_LABELS, "measure"],
        )
        economy = spend_models_mod.RunEconomy.model_validate(usage.get("economy"))
        if economy.measured():
            for measure in spend_models_mod.PUBLISHED_MEASURES:
                economy_family.add_metric([*identity, measure], float(getattr(economy, measure)))
        yield tokens
        yield calls
        # Emitted with no series when the spend is unknown, as the audit line and the export publish
        # nothing then: `tokens_per_check 0` is what a run that cost nothing would report, and a dashboard
        # alerting on it cannot tell that from a transcript this run could not read.
        yield economy_family


class CredentialStateCollector:
    """The two credential gauges, read from the state files the credential process writes.

    One file per profile, each replaced by a rename, so a scrape reads either the previous refresh or
    the whole new one. A missing or half-written file contributes no sample rather than a zero, which
    would make a profile that never refreshed look expired.
    """

    def __init__(self, state_dir):
        self._state_dir = state_dir

    def collect(self):
        identity = _identity()
        expiry = GaugeMetricFamily(
            "dast_aws_credential_expiry_timestamp_seconds",
            "When the profile's current AWS session expires, as a unix timestamp.",
            labels=[*_IDENTITY_LABELS, "profile"],
        )
        refreshed = GaugeMetricFamily(
            "dast_aws_credential_last_refresh_timestamp_seconds",
            "When the profile's AWS session was last refreshed, as a unix timestamp.",
            labels=[*_IDENTITY_LABELS, "profile"],
        )
        for profile, state in sorted(self._read_states().items()):
            for family, field in ((expiry, "expires_at"), (refreshed, "refreshed_at")):
                stamp = _epoch_seconds(state.get(field))
                if stamp:
                    family.add_metric([*identity, profile], stamp)
        yield expiry
        yield refreshed

    def _read_states(self):
        states = {}
        try:
            names = sorted(os.listdir(self._state_dir))
        except OSError:
            return states
        for name in names:
            if not name.endswith(".json"):
                continue
            state = kernel_mod.json_file_or_default(os.path.join(self._state_dir, name), None)
            if isinstance(state, dict) and state.get("profile"):
                states[str(state["profile"])] = state
        return states


def register(collector):
    """Add `collector` to the registry this process is scraped from."""
    REGISTRY.register(collector)
