"""Parse shell display text for report activity rows."""

import shlex
from enum import StrEnum
from pathlib import PurePosixPath


class EngineSubcommand(StrEnum):
    """The `dast` subcommands named outside the CLI registry: those a logged command line is read for, and
    those the host runner invokes. The registry declares each under this name, so a renamed subcommand
    stops matching here rather than silently going unread or uninvoked."""

    CHECK = "check"
    AUDIT = "audit"
    STATE_SET = "state-set"
    GATE_DEGRADED = "gate-degraded"
    RECORD_COVERAGE = "record-coverage"
    SNAPSHOT = "snapshot"
    PLAN_BUILD = "plan-build"
    SET_ANALYSIS = "set-analysis"
    EXPORT_FINDINGS = "export-findings"
    SYNC = "sync"
    WORKFLOW_NEXT = "workflow-next"
    WORKFLOW_OPERATION = "workflow-operation"
    WORKFLOW_FINALIZE = "workflow-finalize"
    WORKFLOW_TERMINAL_ISSUE = "workflow-terminal-issue"
    WORKFLOW_REPAIR_COMMIT = "workflow-repair-commit"
    WORKFLOW_REPAIR_DIAGNOSE = "workflow-repair-diagnose"
    WORKFLOW_JOB = "workflow-job"
    CHECK_LIBRARY = "check-library"


def is_engine_executable(value: str) -> bool:
    """Recognize current entry points and installation-prefixed legacy DAST commands in activity."""
    name = PurePosixPath(value).name.removesuffix(".py")
    return name in {"dast", "dast_engine"} or name.endswith("_dast")


def _command_arguments(command):
    # Newline is a separator here, so a `\`-continuation must be joined before lexing: posix shlex eats the
    # backslash and the bare newline left behind would cut a wrapped `dast check` before its `--item`.
    # The join is unquoted and approximate: it rewrites a backslash-newline inside a single-quoted value, which
    # the shell keeps, and joins with a space where the shell joins with nothing. Both mangle an argument rather
    # than invent one, so such a row goes unattributed by this path instead of matching the wrong verdict.
    # A line whose quoting never closes is read again with quoting off: its words still name the subcommand,
    # and its quoted arguments keep their quote characters, so they match no verdict either.
    for quoting in (True, False):
        lexer = shlex.shlex(command.replace("\\\n", " "), posix=True, punctuation_chars=";&|\n")
        lexer.whitespace = " \t\r"
        lexer.whitespace_split = True
        lexer.commenters = ""
        if not quoting:
            lexer.quotes = lexer.escape = ""
        try:
            return list(lexer)
        except ValueError:
            continue
    return []


def _command_segments(arguments):
    segments = []
    current = []
    for argument in arguments:
        if argument and all(character in ";&|\n" for character in argument):
            if current:
                segments.append(current)
                current = []
            continue
        current.append(argument)
    if current:
        segments.append(current)
    return segments


def _engine_in_segment(arguments):
    index = 0
    while index < len(arguments):
        name, separator, _value = arguments[index].partition("=")
        if not separator or not name.isidentifier():
            break
        index += 1
    if index >= len(arguments):
        return "", []
    executable = PurePosixPath(arguments[index]).name.removesuffix(".py")
    if executable in {"python", "python3"}:
        index += 1
        if index >= len(arguments):
            return "", []
        executable = PurePosixPath(arguments[index]).name.removesuffix(".py")
    if not is_engine_executable(executable) or index + 1 >= len(arguments):
        return "", []
    return arguments[index + 1], arguments[index + 2 :]


def engine_invocations(command):
    """Every engine subcommand one logged command line invokes, as `(subcommand, arguments)`, in order.

    Every one, because a session routinely chains them (`dast check … && dast state-set …`), and a reader
    taking only the first misses the rest.
    """
    invocations = []
    for segment in _command_segments(_command_arguments(command or "")):
        subcommand, arguments = _engine_in_segment(segment)
        if subcommand:
            invocations.append((subcommand, arguments))
    return invocations

_VERB = {
    "curl": "HTTP request",
    "dig": "DNS lookup",
    "host": "DNS lookup",
    "nslookup": "DNS lookup",
    "git": "git",
    "grep": "source search",
    "rg": "source search",
    "sed": "read source",
    "awk": "read source",
    "find": "file search",
    "cat": "read file",
    "head": "read file",
    "tail": "read file",
    "python3": "script",
    "python": "script",
    "aws": "AWS query",
    "openssl": "TLS probe",
    "nc": "port probe",
    "jq": "parse JSON",
    "ls": "list files",
}


_COMMAND_BOUNDARIES = {";", "&&", "||", "\n"}


def _protect_attached_redirections(command_text):
    """Replace attached redirects with words so shlex cannot separate their syntax."""
    protected = {}
    placeholder_prefix = "__DAST_REDIRECT_"
    while placeholder_prefix in command_text:
        placeholder_prefix = "_" + placeholder_prefix
    output = []
    index = 0
    quote = ""
    while index < len(command_text):
        character = command_text[index]
        if quote:
            output.append(character)
            if character == quote:
                quote = ""
            elif character == "\\" and quote == '"' and index + 1 < len(command_text):
                index += 1
                output.append(command_text[index])
            index += 1
            continue
        if character in {"'", '"'}:
            quote = character
            output.append(character)
            index += 1
            continue
        if character == "\\" and index + 1 < len(command_text):
            output.extend(command_text[index : index + 2])
            index += 2
            continue

        redirect_start = index
        operator_start = index
        at_word_boundary = index == 0 or command_text[index - 1].isspace() or command_text[index - 1] in ";&|\n"
        if character.isdigit() and at_word_boundary:
            while operator_start < len(command_text) and command_text[operator_start].isdigit():
                operator_start += 1
        ampersand_redirect = (
            operator_start + 1 < len(command_text)
            and command_text[operator_start] == "&"
            and command_text[operator_start + 1] == ">"
        )
        if operator_start >= len(command_text) or (command_text[operator_start] not in "<>" and not ampersand_redirect):
            output.append(character)
            index += 1
            continue

        end = operator_start + (2 if ampersand_redirect else 1)
        while end < len(command_text) and command_text[end] in "<>&|":
            end += 1
        if end < len(command_text) and not command_text[end].isspace() and command_text[end] not in ";&|<>\n'\"":
            while end < len(command_text) and not command_text[end].isspace() and command_text[end] not in ";&|<>\n":
                end += 1
        raw = command_text[redirect_start:end]
        placeholder = f"{placeholder_prefix}{len(protected)}__"
        protected[placeholder] = raw
        output.extend((" ", placeholder, " "))
        index = end
    return "".join(output), protected


def _shell_parts(command_text):
    command_text, protected = _protect_attached_redirections(command_text)
    lexer = shlex.shlex(command_text, posix=False, punctuation_chars=";&|<>\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    parts = []
    current = []
    for token in lexer:
        token = protected.get(token, token)
        token_without_newlines = token.strip("\n")
        if token_without_newlines in _COMMAND_BOUNDARIES or not token_without_newlines:
            parts.append(current)
            parts.append(token_without_newlines or "\n")
            current = []
            continue
        current.append(token_without_newlines)
    parts.append(current)
    return parts


def _fallback_step_label(clean_command):
    command_name = (clean_command.split() or [""])[0].split("/")[-1]
    return _VERB.get(command_name, "probe")


def _echo_label(command):
    if not command or command[0] != "echo":
        return ""
    if any("<" in token or ">" in token or all(character in ";&|" for character in token) for token in command[1:]):
        return ""
    try:
        words = shlex.split(" ".join(command[1:]))
    except ValueError:
        return ""
    return " ".join(words).strip("= ")


def _without_banner(parts, index):
    """Remove an echo segment only across unconditional boundaries."""
    before = parts[index - 1] if index > 0 else None
    after = parts[index + 1] if index + 1 < len(parts) else None
    unconditional = {";", "\n"}
    if before is None and after in unconditional:
        return parts[:index] + parts[index + 2 :]
    if after is None and before in unconditional:
        return parts[: index - 1] + parts[index + 1 :]
    if before in unconditional and after in unconditional:
        return parts[:index] + parts[index + 2 :]
    return parts


def _render_shell_parts(parts):
    rendered = " ".join(token for part in parts for token in (part if isinstance(part, list) else [part]))
    return rendered.replace(" \n ", "\n").replace("\n ", "\n").replace(" \n", "\n").strip()


def describe_step(command_text):
    """Return a label and command with banner-only echo statements removed."""
    command_text = command_text or ""
    try:
        parts = _shell_parts(command_text)
    except ValueError:
        return _fallback_step_label(command_text), command_text
    labels = [_echo_label(part) for part in parts if isinstance(part, list)]
    label = next((candidate for candidate in labels if candidate), "")
    clean_parts = parts
    removed_banner = False
    index = 0
    while index < len(clean_parts):
        part = clean_parts[index]
        if isinstance(part, list) and _echo_label(part):
            without_banner = _without_banner(clean_parts, index)
            if without_banner is not clean_parts:
                clean_parts = without_banner
                removed_banner = True
                index = max(0, index - 2)
                continue
        index += 1
    if not removed_banner:
        return label or _fallback_step_label(command_text), command_text
    clean_command = _render_shell_parts(clean_parts)
    return label, (clean_command or command_text)
