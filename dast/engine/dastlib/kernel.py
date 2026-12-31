"""Foundation helpers that resolve no project location or organisation setting."""

from __future__ import annotations

import datetime
import difflib
import fcntl
import hashlib
import json
import os
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager


# ---------------------------------------------------------------------------
# When it is
# ---------------------------------------------------------------------------
def now_iso():
    return datetime.datetime.now().isoformat(timespec="seconds")


def utc_iso(timestamp: float) -> str:
    """A stored epoch time in UTC, with its offset."""
    return datetime.datetime.fromtimestamp(timestamp, datetime.UTC).isoformat()


def now_utc_z():
    """The instant in UTC, `Z`-suffixed — the spelling every stored timestamp uses.

    Distinct from `now_iso`, which is local and unsuffixed, and the two are not interchangeable: this one
    is what goes into the triage board's rows and a resolved stand's `resolved_at`, so a reader comparing
    two of them is comparing one clock.
    """
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def today():
    return datetime.date.today().isoformat()


def quarter(d):
    return (d.month - 1) // 3 + 1


# ---------------------------------------------------------------------------
# Running a command, reading a file
# ---------------------------------------------------------------------------
#: The wall-clock cap for a collection step whose duration follows the size of its input: it cuts a
#: hung connection loose, never budgets the work, because such work outgrows any tuned figure and a
#: cap that fires on it throws away a result that was arriving. A step whose duration does not follow
#: its input — a single request for one value — states its own, shorter cap.
HANG_BACKSTOP_SECONDS = 24 * 60 * 60


def sh(cmd, cwd=None, timeout=HANG_BACKSTOP_SECONDS):
    """Run `cmd` and return its stdout, or `""` on any failure.

    The empty string on failure is what every caller expects and what makes this usable for the probes the
    engine runs constantly — a missing tool, a non-zero exit and a timeout are all "no answer" to them. It is
    NOT usable where a failure must be distinguished from an empty answer; a caller needing that runs
    `subprocess` itself and checks the code, which is what the deployment refusals do.
    """
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


def read_text(path):
    """A file's whole text, or `""` when it is not there or not readable."""
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except Exception:
        return ""


def jsonl_rows(path):
    """Each non-empty line of a JSONL file as `(row, line)`, where `row` is `None` when the line is
    not a JSON object.

    Every non-empty line is answered for, which is what lets a caller tell corruption from absence:
    what an unreadable line means is the caller's, a truncated tail to skip for a trail still being
    appended to and corruption for a file that must be complete. Raises `OSError` when the file
    cannot be opened, so "no such file" cannot read as "no such row".
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped)
            except ValueError:
                yield None, stripped
                continue
            yield (row if isinstance(row, dict) else None), stripped


def readable_jsonl_rows(path):
    """Every JSON row in `path`, skipping any line the writer left truncated.

    An absent or unreadable artifact yields nothing: these are observability reads, and a missing
    transcript means no spend to attribute rather than a run that cannot be measured.
    """
    try:
        for row, _line in jsonl_rows(path):
            if row is not None:
                yield row
    except OSError:
        return


def json_if_present(path, default):
    """A JSON file's content, `default` when it is not there — and a refusal when it is there and
    unreadable.

    The distinction `json_file_or_default` deliberately does not make: a caller that attests to
    something, or decides whether to perform an irreversible stage, must not read a truncated file as
    "this run has nothing". Raises `ValueError` so the caller names what the file was.
    """
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read complete JSON from {path}: {error}") from error


def json_file_or_default(path, default):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except Exception:
        return default


def jload(path, default=None):
    return json_file_or_default(path, {} if default is None else default)


def text_diff(before, after, *, before_name, after_name):
    """What changed between two texts, as one unified diff."""
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True), fromfile=before_name, tofile=after_name))


def jdump(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(obj, handle, indent=2)


def atomic_write(path, text, *, mode=0o666, durable=False):
    """Write `text` to `path` so a reader sees either the old file or the whole new one.

    The board and the report tree are read by a browser and by the triage server while the engine is
    writing them, so a partially-written file is a page that renders wrong rather than a write that
    fails. Fsync before the rename, because `os.replace` is atomic against a concurrent reader and not
    against a power loss with the data still in the page cache.
    """
    path = os.fspath(path)
    directory = os.path.dirname(path) or "."
    tmp = os.path.join(directory, f".{os.path.basename(path)}.{uuid.uuid4().hex}.tmp")
    descriptor = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        if durable:
            parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def atomic_jdump(path, obj, *, sort_keys=False, ensure_ascii=True, mode=0o666, durable=False):
    """Serialize `obj` and replace `path` with it atomically, in one spelling.

    `jdump` writes in place and is what an artifact nobody reads concurrently uses; this is for the
    files a reader holds open while the engine rewrites them. Seven callers wrote the pair out by
    hand, so the indent, the trailing newline and the fsync were each a local decision — and a file
    written one way here and another way there is a reader that cannot be told which it will get.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=sort_keys, ensure_ascii=ensure_ascii) + "\n",
                 mode=mode, durable=durable)


def store_redacted_json(path, payload, redactor):
    """Replace `path` with `payload` as `redactor` leaves it."""
    atomic_jdump(path, redactor.payload(payload), ensure_ascii=False)


@contextmanager
def locked_json(path: str) -> Iterator[dict]:
    """A JSON object to change in place: read under its lock and stored on leaving, unless the block raised.

    Raises `ValueError` for a file that cannot be read, as `json_if_present` does.
    """
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Locked beside the file, which is replaced whole: a write that fails leaves the earlier content standing.
    with open(f"{path}.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        payload = json_if_present(path, {})
        yield payload
        atomic_jdump(path, payload)


# ---------------------------------------------------------------------------
# Ordering a list of values
# ---------------------------------------------------------------------------
def canonical_json(value):
    """A JSON-shaped value as one stable text, independent of key order and whitespace.

    `ensure_ascii` off, so the same text reads and digests the same whether or not it was written
    as escapes.
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_digest(value):
    """A stable `sha256:<hex>` over a JSON-shaped value.

    What a new caller needing a digest of structured data uses, so two of them agree. It is not the
    only spelling in the tree: `registry.target_catalog` keeps its own, whose `ensure_ascii` default
    is load-bearing for the `capability_revision` integrators already hold.
    """
    return "sha256:" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def named_with_remainder(values, limit, *, separator=", "):
    """The first `limit` values joined, with the rest counted — the shape an operator-facing line
    takes when the list can be long enough to bury the sentence around it.

    One owner because three lines used to spell it three ways, and an operator reading the audit,
    `dast sync`'s readiness rows and `reindex`'s refusal should meet one idea, not three.
    """
    values = list(values)
    named = separator.join(values[:limit])
    remaining = len(values) - limit
    return f"{named}{separator}and {remaining} more" if remaining > 0 else named


def engine_note(text):
    """`text` marked as the engine's own words inside published text.

    Guillemets, from one place: a reader who learns the mark on a redacted credential reads it the same
    way on an emoji the report assembler removed and on evidence a page could not open, and a second
    spelling of the convention teaches none of that.
    """
    return f"«{text}»"


def dedup_keep_order(items):
    """The distinct values of `items` in first-seen order, blanks and `None` dropped.

    Order is the property callers depend on: a run's verify, prodval and report queues are worked in the
    order they were queued, so a set would silently reshuffle what an agent does next.
    """
    deduplicated_items = []
    seen_items = set()
    for item in items:
        if item is None:
            continue
        normalized_item = str(item).strip()
        if not normalized_item or normalized_item in seen_items:
            continue
        seen_items.add(normalized_item)
        deduplicated_items.append(normalized_item)
    return deduplicated_items


# ---------------------------------------------------------------------------
# Bounding a free-form value for publication
# ---------------------------------------------------------------------------
def one_line(value, limit):
    """`value` as one line of at most `limit` characters, ellipsis-marked where it was cut.

    One owner, because a published bound that each publisher spells for itself is one that can disagree
    with the length its own caller then re-cuts to.
    """
    collapsed = " ".join(str(value or "").split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1].rstrip() + "…"
