"""Configure one process's structured logging.

Every record passes through the credential redactor before it is formatted and carries whether that
redaction was possible, so an unscrubbed log is visible rather than assumed clean.
"""

from __future__ import annotations

import copy
import logging
import logging.config
import logging.handlers
import os

import structlog

from dastlib import secret_scrub as secret_scrub_mod

#: Where a process sends its records. `journal` writes to the syslog socket journald owns; `stream`
#: writes to stderr, for a container whose stream Docker's journald driver collects; `null` discards.
#:
#: `null` is the default because the CLI shares stdout and stderr with the agent driving it: the
#: activity hook joins both streams of every command into the run's evidence, so a record written
#: there reaches a verdict and a published report.
TARGETS = ("journal", "stream", "null")
DEFAULT_TARGET = "null"

#: Set by `configure()`; `metrics` labels every series with the same pair.
_IDENTITY = ("", "")

#: The only importable objects a logging configuration may name. A configuration naming one is code
#: executed out of a settings file, so every key `dictConfig` resolves a dotted path from is checked
#: against this list: `"()"` and `class` at any depth, and any value carrying the `ext://` prefix.
#: At any depth rather than at the positions `dictConfig` uses today, because a check keyed on
#: positions misses one the moment the standard library resolves a name somewhere else — a formatter's
#: own `class` is such a position, and enumerating them left it out.
ALLOWED_IMPORTABLE_NAMES = frozenset({
    "dastlib.observability.json_formatter",
    "logging.handlers.SysLogHandler",
    "logging.StreamHandler",
    "logging.NullHandler",
    "sys.stderr",
})

#: What a clone with no organisation config logs with: the same formatter, the same redaction, and the
#: discarding target. The organisation's own copy of this block replaces it whole.
BUILTIN_CONFIG = {
    "version": 1,
    "formatters": {"json": {"()": "dastlib.observability.json_formatter"}},
    "handlers": {
        "journal": {"class": "logging.handlers.SysLogHandler", "address": "/dev/log", "formatter": "json"},
        "stream": {"class": "logging.StreamHandler", "stream": "ext://sys.stderr", "formatter": "json"},
        "null": {"class": "logging.NullHandler"},
    },
    "root": {"level": "INFO", "handlers": []},
}


class LoggingConfigRejected(Exception):
    """The logging configuration this process was given cannot be applied as written."""


def _shared_fields():
    """The fields every record carries, however it was emitted."""
    return [
        structlog.contextvars.merge_contextvars,
        _add_identity,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]


def _add_identity(logger, method_name, event_dict):
    """Stamp which process and which deployment emitted this record.

    A processor rather than bound context: a thread starts with an empty context, and the gateway does
    a run's work in threads — so bound identity would be missing from exactly those records.
    """
    event_dict["service"], event_dict["environment"] = _IDENTITY
    return event_dict


def json_formatter():
    """The formatter every handler uses: a structlog event dictionary rendered as one JSON object.

    A factory rather than formatter arguments in the settings file, because a processor chain is a list
    of callables and `dictConfig` resolves a dotted path to a class, never to an instance of it.

    `foreign_pre_chain` gives a record from a library the same level, timestamp and bound context as an
    event this package emits. `ExtraAdder` is restricted to `redaction` because the unrestricted form
    also copies the logger object structlog attaches to its own records.
    """
    return structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=_shared_fields(),
        processors=[
            structlog.stdlib.ExtraAdder(allow=["redaction"]),
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )


class _RedactingFilter(logging.Filter):
    """Strip our own credentials from a record and state on it whether that was possible.

    Attached to the handler rather than declared in the settings file: the redactor needs the
    credentials store and the token database, and a filter `dictConfig` instantiates receives no
    arguments — a redactor built without the store skips the exact-value comparison altogether.

    The event's fields are walked, not only its message: an event carries its values in a mapping, and
    redacting `str()` of that mapping would leave a credential in a field.
    """

    def __init__(self, redactor):
        super().__init__()
        self._redactor = redactor

    def filter(self, record):
        record.redaction = self._redactor.status
        if isinstance(record.msg, dict):
            record.msg = self._redactor.payload(record.msg)
        else:
            record.msg = self._redactor(record.getMessage())
            record.args = ()
        return True


#: The keys `dictConfig` resolves as a dotted path to an object it then calls.
_IMPORTING_KEYS = ("()", "class")


def _named_objects(node):
    """Every importable object `node` names, at any depth: an `_IMPORTING_KEYS` value or an `ext://`."""
    if isinstance(node, str):
        return [node[len("ext://"):]] if node.startswith("ext://") else []
    if isinstance(node, dict):
        found = [str(node[key]) for key in _IMPORTING_KEYS if isinstance(node.get(key), str)]
        for value in node.values():
            found.extend(_named_objects(value))
        return found
    if isinstance(node, (list, tuple)):
        found = []
        for value in node:
            found.extend(_named_objects(value))
        return found
    return []


def _reject_unlisted_importables(config):
    """Refuse a configuration naming an importable object `ALLOWED_IMPORTABLE_NAMES` omits."""
    unlisted = sorted(set(_named_objects(config)) - ALLOWED_IMPORTABLE_NAMES)
    if unlisted:
        raise LoggingConfigRejected(
            "the logging configuration names importable objects that are not allowed: " + ", ".join(unlisted)
        )


def _credential_store_is_present(project_root):
    """Whether a credentials store is declared and its file is there to be read.

    This is what separates a broken redactor from an absent one. A clone that declares no store has
    none by design, and the network-facing gateway reads the shared organisation file while
    deliberately not carrying the store — neither is a fault. A store that is present and still
    unreadable is. Asked of the redactor's own resolver, so the two cannot disagree about which file.
    """
    path = secret_scrub_mod.credential_store_path(project_root)
    return bool(path) and os.path.exists(path)


def _resolve_target(env, block):
    target = str(env.get("DAST_LOG_TARGET") or block.get("target") or DEFAULT_TARGET).strip()
    if target not in TARGETS:
        raise LoggingConfigRejected(f"DAST_LOG_TARGET is {target!r}; it must be one of {', '.join(TARGETS)}")
    return target


def configure(*, service, env, layout, org):
    """Apply this process's logging configuration and return the redaction status it runs with.

    `service` is the journal identifier the process is found under (`journalctl -t <service>`). `env`
    decides the target and the level, `layout` locates the credentials store and the token database,
    and `org` carries the organisation's own configuration. Repeatable: a second call reconfigures onto
    the same state.
    """
    block = dict((org or {}).get("logging") or {})
    target = _resolve_target(env, block)
    config = copy.deepcopy(block.get("config") or BUILTIN_CONFIG)
    _reject_unlisted_importables(config)

    handlers = config.get("handlers") or {}
    if target not in handlers:
        raise LoggingConfigRejected(f"the logging configuration declares no {target!r} handler")
    # Only the selected handler is instantiated: `dictConfig` builds every handler it is given, and
    # `SysLogHandler` opens `/dev/log` when built, so a container without that socket could not be
    # configured at all while the journal handler stayed in the mapping.
    config["handlers"] = {target: handlers[target]}
    root = dict(config.get("root") or {})
    root["handlers"] = [target]
    if env.get("DAST_LOG_LEVEL"):
        root["level"] = str(env["DAST_LOG_LEVEL"]).strip().upper()
    config["root"] = root
    # A logger obtained before this call — the host runner's module-level one — keeps working.
    config["disable_existing_loggers"] = False
    logging.config.dictConfig(config)

    redactor = secret_scrub_mod.project_redactor(layout.project_root, layout.database_path)
    if redactor.status != secret_scrub_mod.RedactionStatus.APPLIED and _credential_store_is_present(
        layout.project_root
    ):
        raise LoggingConfigRejected(
            "the credentials store is present and could not be read, so records cannot be scrubbed"
        )
    for handler in logging.getLogger().handlers:
        # `SysLogHandler` sends no identifier of its own, and journald reads one from the message's
        # `tag[pid]:` prefix — without it `journalctl -t <service>` matches nothing.
        if isinstance(handler, logging.handlers.SysLogHandler):
            handler.ident = f"{service}[{os.getpid()}]: "
        handler.addFilter(_RedactingFilter(redactor))

    global _IDENTITY
    _IDENTITY = (service, str(env.get("DAST_ENVIRONMENT") or ""))
    structlog.configure(
        processors=[*_shared_fields(), structlog.stdlib.ProcessorFormatter.wrap_for_formatter],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        # Uncached, so a process that reconfigures does not keep emitting through the first configuration.
        cache_logger_on_first_use=False,
    )
    return redactor.status


def identity():
    """The `(service, environment)` pair this process labels its logs and metrics with."""
    return _IDENTITY


def get_logger():
    """The logger every event in this process is emitted through."""
    return structlog.get_logger()


def bind_run(run_id):
    """Attach `run_id` to every event this unit of work emits.

    Called at the start of each unit of work rather than once per process: context variables are not
    inherited by a thread started later, and the gateway does a run's work in exactly such threads.
    """
    structlog.contextvars.bind_contextvars(run_id=str(run_id or ""))
