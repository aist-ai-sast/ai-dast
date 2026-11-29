#!/usr/bin/env python3
"""The review gate. Blocks a session from ending while a routed source change has no review record.

This is the review layer's only session-stop gate. It carries no review logic of its own:
routing comes from `.sdlc/architecture/scope.yaml`, the single authority, and the verdict comes from
a record under `.sdlc/work/records/`.

Three conditions must ALL hold before it blocks:
  1. the change touches a path that scope.yaml routes to a part with reviewers;
  2. no DAST run is executing — neither one published to the host spool nor one an interactive
     session armed and has not finished auditing;
  3. it is invoked on session stop — never per tool call, never per subagent.

Wired as a `Stop` hook. Exit 2 blocks the stop and shows stderr to the agent.
Exit 0 lets the session end.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import grp
import hashlib
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

try:
    import yaml
except ImportError as _exc:  # handled in main() via fail_closed, not at import time
    yaml = None
    _YAML_IMPORT_ERROR: ImportError | None = _exc
else:
    _YAML_IMPORT_ERROR = None

# A dependent repository links this script but owns its routing and review records.
ROOT = Path(__file__).absolute().parent.parent
ENGINE_ROOT = Path(__file__).resolve().parent.parent
SCOPE = ROOT / ".sdlc" / "architecture" / "scope.yaml"

# Transient: a record is keyed to the content of an uncommitted change, so it stops meaning
# anything once that change is committed. Git-ignored.
RECORDS = ROOT / ".sdlc" / "work" / "records"

RUNTIME_DIR = ROOT / "dast" / "runtime"


class SpoolUnreadable(RuntimeError):
    """The spool exists but cannot be listed, so whether a scan is executing is unknown.

    Carries the directory that failed, so the refusal diagnoses the path that actually raised rather
    than deriving a second one that has to be kept equal to it.
    """

    def __init__(self, message: str, directory: Path):
        super().__init__(message)
        self.directory = directory


def stale_group_set(directory: Path) -> str:
    """The refusal's second sentence when this session, not this account, is what lacks the access.

    Supplementary groups are fixed when a session is created, so a grant added to the owning group
    afterwards never reaches a process already running under it. Both states raise the same
    `PermissionError` and are repaired differently — one by granting access, the other by restarting
    the session — so the message has to say which. Answers "" when the account itself is not a
    member, which is the case the caller's own sentence already covers.
    """
    try:
        owning_group = grp.getgrgid(directory.stat().st_gid)
        # The process's own account, not the environment's: `getpass.getuser()` answers from `LOGNAME`
        # and friends, so under a launch that keeps the operator's environment while running as another
        # uid it names an account whose membership says nothing about the process whose `os.getgroups()`
        # is compared below — and a restart then repairs nothing.
        account = pwd.getpwuid(os.getuid())
    except (OSError, KeyError):
        return ""
    # Membership is asked of the account and of the process over the same two routes, primary and
    # supplementary, because a difference between the two is the whole finding here. `gr_mem` lists
    # supplementary members only, so an account whose PRIMARY group owns the directory reads as a
    # non-member unless `pw_gid` is consulted; and `os.getgroups()` is not specified to include the
    # effective gid, so a process in that same position reads as lacking a group it holds.
    account_granted = account.pw_name in owning_group.gr_mem or account.pw_gid == owning_group.gr_gid
    process_holds = owning_group.gr_gid in os.getgroups() or owning_group.gr_gid == os.getgid()
    if process_holds or not account_granted:
        return ""
    return (
        f"This account is a member of {owning_group.gr_name} and this session's process is not, so "
        "the grant post-dates the session. Restart the session — the tmux server, where one is in "
        "use — rather than changing the directory."
    )


def refuse_for_unreadable_spool(exc: SpoolUnreadable) -> None:
    """Block, naming the directory and the fix.

    Asked only when the gate is otherwise about to block, so this costs a session nothing it was
    going to keep: the run that must not be interrupted has already been answered for, and a change
    with a concluded review record has already passed. What standing down here would cost instead is
    every review in this tree, silently and for as long as the permission holds — a Stop hook that
    exits 0 does not show its stderr.
    """
    print(
        f"[review-gate] {exc}\n"
        "Whether a scan is executing cannot be determined, so the gate refuses rather than guessing. "
        + (
            stale_group_set(exc.directory)
            or "The account running this session needs read access to that directory."
        ),
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


def armed_run(session_id: str = "") -> str:
    """The run THIS session armed, or "". Reads the session-scoped pointer and no more.

    Separate from the spool because it answers for the work whose interruption costs the most — this
    session's own — and must not depend on a directory this session may not be able to read.

    Guarded on the SANITIZED id, not on the raw payload string: `read_for_session` re-sanitizes and,
    for a value that is not a plain token, reads the global pointer instead — the one nothing clears,
    which stands this gate down permanently from the first `snapshot` a host ever takes.
    """
    sys.path.insert(0, str(ENGINE_ROOT / "dast" / "engine"))
    from dastlib import current_run

    resolved_session = current_run.session_id(session_id)
    armed = current_run.read_for_session(str(RUNTIME_DIR), resolved_session) if resolved_session else None
    return f"this session armed run {armed}" if armed else ""


def executing_run(session_id: str = "") -> str:
    """The run that makes this gate stand down, or "" when none is executing.

    Neither arm is the global `.current_run` pointer: nothing clears that file, so its existence stands
    the gate down permanently from the first `snapshot` a host ever takes.

    A gateway run is live from publication to the spool, well before it records a run of its own. The
    spool read here is this working tree's, which is the spool while `dast_gateway_runtime_root` points
    at it; pointed elsewhere, only the session arm answers.

    An interactive run has no spool entry, so it is identified by the session-scoped pointer `snapshot`
    writes — this gate fires on a session's stop, and the run it must not interrupt is the one THIS
    session armed. `session_id` comes from the hook payload, the channel the other hooks here use.
    """
    sys.path.insert(0, str(ENGINE_ROOT / "dast" / "engine"))
    from dastlib import host_run_spool as spool

    if armed := armed_run(session_id):
        return armed
    runs_dir = RUNTIME_DIR / "runs"
    try:
        published = spool.live_run_id(str(runs_dir))
    except spool.HostRunSpoolError as exc:
        raise SpoolUnreadable(str(exc), runs_dir) from exc
    return f"a scan is executing (run {published})" if published else ""


def stand_down(reason: str) -> None:
    """Let the session end, but say why on stderr so a stale condition is visible rather than
    silent. A gate that goes quiet without a trace is indistinguishable from a broken gate."""
    print(f"[review-gate] stood down: {reason}", file=sys.stderr)
    raise SystemExit(0)


@dataclasses.dataclass(frozen=True)
class Rule:
    """One routing rule from scope.yaml.

    `criticality` decides what a reviewer is told about the stake: the security and regression rubrics
    both take it as a required brief field, so it travels with the routing rather than being looked up
    again by whoever writes the brief.
    """

    part: str
    paths: tuple[str, ...]
    reviewers: tuple[str, ...]
    criticality: tuple[str, ...]
    note: str


def _load_scope() -> dict:
    """`scope.yaml` parsed. One reader, because the file is the authority and two readers of it can disagree
    about whether PyYAML is importable before either says anything useful."""
    if yaml is None:
        raise RuntimeError("PyYAML is not importable") from _YAML_IMPORT_ERROR
    return yaml.safe_load(SCOPE.read_text(encoding="utf-8")) or {}


def load_rules() -> list[Rule]:
    """The routing rules in declaration order.

    Order is load-bearing: `route` takes the first match, so a specific rule must precede any
    broader one that would also match. Reordering the file changes routing.
    """
    spec = _load_scope()
    rules = [
        Rule(
            part=rule["part"],
            paths=tuple(rule.get("paths", ())),
            reviewers=tuple(rule.get("reviewers", ())),
            criticality=tuple(rule.get("criticality", ())),
            note=str(rule.get("note", "")),
        )
        for rule in spec.get("rules", [])
    ]
    if not rules:
        raise ValueError("scope.yaml parsed but declares no rules")
    return rules


def load_criticality_vocabulary() -> tuple[str, ...]:
    """The closed set of criticality values, as `scope.yaml` declares it.

    Read from its own key rather than collected from the rules, so retagging the last part that carries a
    value does not retire the value. Every copy of the vocabulary is compared against this.
    """
    vocabulary = tuple(_load_scope().get("criticality_vocabulary", ()))
    if not vocabulary:
        raise ValueError("scope.yaml declares no criticality_vocabulary")
    return vocabulary


def route(path: str, rules: list[Rule]) -> Rule | None:
    for rule in rules:
        for g in rule.paths:
            hit = path.startswith(g[:-2]) if g.endswith("/**") else fnmatch.fnmatch(path, g)
            if hit:
                return rule
    return None


def changed_paths() -> list[str]:
    """Every path the working tree differs from the index or HEAD on, plus untracked files.

    Porcelain v1 reports `XY path`, where X is the index status and Y the working-tree status, and
    an untracked path as `??`. `--untracked-files=all` is required, not merely preferred: without
    it git collapses an untracked directory into a single entry, `signature` would hash a
    directory rather than file contents, and edits inside that directory would stop changing the
    signature while the gate went on looking healthy. A directory entry therefore fails the run
    rather than being silently accepted.
    """
    out = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=all"],
        capture_output=True, text=True, check=False,
    ).stdout
    paths = []
    for line in out.splitlines():
        if len(line) < 4:
            continue
        status, p = line[:2], line[3:].strip()
        if status == "!!":                      # ignored; only appears with --ignored
            continue
        if " -> " in p:                         # rename or copy: take the destination
            p = p.split(" -> ", 1)[1]
        p = p.strip('"')
        if p.endswith("/"):
            raise RuntimeError(
                f"git reported a directory entry ({p!r}); --untracked-files=all did not take "
                "effect, so a content signature cannot be computed"
            )
        paths.append(p)
    return paths


def signature(paths: list[str]) -> str:
    """Identity of this exact change: path plus content hash, so any further edit invalidates a
    review that was recorded against the earlier content."""
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.encode())
        f = ROOT / p
        if f.is_symlink():
            h.update(b"symlink:" + os.readlink(f).encode())
        elif f.is_dir():
            indexed = subprocess.run(
                ["git", "-C", str(ROOT), "ls-files", "--stage", "--", p],
                capture_output=True, text=True, check=True,
            ).stdout
            if not indexed.startswith("160000 "):
                raise RuntimeError(f"cannot sign directory {p!r}: expected a submodule gitlink")
            h.update(indexed.encode())
            # An uninitialized submodule has only the pin recorded in the parent's index.
            if (f / ".git").exists():
                dirty = subprocess.run(
                    ["git", "-C", str(f), "status", "--porcelain", "--untracked-files=all"],
                    capture_output=True, text=True, check=True,
                ).stdout
                if dirty:
                    raise RuntimeError(f"review and commit changes in submodule {p!r} before its parent")
                h.update(subprocess.run(
                    ["git", "-C", str(f), "rev-parse", "HEAD"],
                    capture_output=True, check=True,
                ).stdout)
        else:
            h.update(hashlib.sha256(f.read_bytes()).digest() if f.is_file() else b"-absent-")
    return h.hexdigest()[:12]


def find_record(sig: str) -> Path | None:
    if not RECORDS.is_dir():
        return None
    needle = f"covers_signature: {sig}"
    for r in sorted(RECORDS.glob("*.md")):
        if needle in r.read_text(encoding="utf-8", errors="replace"):
            return r
    return None


def record_verdict(record: Path) -> str | None:
    """The record's `verdict`, or None when it cannot be read.

    YAML parsing accepts inline comments such as `verdict: in-review  # waiting on security`
    without confusing the comment with the machine-consumed verdict.
    """
    text = record.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff")
    if not text.startswith("---"):
        return None
    _, _, rest = text.partition("---")
    front, sep, _ = rest.partition("\n---")
    if not sep:
        return None
    try:
        parsed = yaml.safe_load(front)
    except yaml.YAMLError:
        return None
    if not isinstance(parsed, dict) or "verdict" not in parsed:
        return None
    return str(parsed["verdict"]).strip()


def grace_key(paths: list[str]) -> str:
    """Identity of the *change*, not of its content: the routed path set.

    The signature moves on any content edit. Keying grace on the path set prevents edits to
    the same routed files from repeatedly granting a fresh turn.
    """
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.encode())
        h.update(b"\0")
    return h.hexdigest()[:12]


def grace_marker(key: str) -> Path:
    return RECORDS.parent / "stood-down" / key


def claim_grace(key: str) -> bool:
    """Take the one turn of grace for this change, or report that it is already spent.

    Created with `O_CREAT | O_EXCL` so two sessions ending on the same change cannot both take it.
    """
    marker = grace_marker(key)
    marker.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.close(os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
    except FileExistsError:
        return False
    return True


def stand_down_if_a_scan_is_executing(session_id: str) -> None:
    """Asked only where the gate would otherwise block, which is what makes the spool read optional.

    Read before the routing and the record instead, an unreadable spool would refuse a session whose
    change is already reviewed — a state it could never leave, since the record it needs is one it is
    being blocked from writing.
    """
    try:
        executing = executing_run(session_id)
    except SpoolUnreadable as exc:
        refuse_for_unreadable_spool(exc)
    if executing:
        stand_down(f"{executing}; the gate never costs anything during a run")


def main() -> None:
    # The payload carries which session is stopping, which is what says whether that session has a run
    # in flight. Unparseable input answers "no session" rather than blocking: the spool check below
    # does not depend on it.
    try:
        session_id = str((json.loads(sys.stdin.read()) or {}).get("session_id") or "")
    except (ValueError, AttributeError):
        session_id = ""
    if not SCOPE.is_file():
        stand_down("scope.yaml missing — nothing to route against")
    if armed := armed_run(session_id):
        stand_down(f"{armed}; the gate never costs anything during a run")

    rules = load_rules()
    routed: dict[str, list[str]] = {}
    rule_for: dict[str, Rule] = {}
    reviewers: set[str] = set()
    for p in changed_paths():
        hit = route(p, rules)
        if hit is None or not hit.reviewers:
            continue                      # unrouted, or a part with no reviewer (data, wordlists)
        routed.setdefault(hit.part, []).append(p)
        # The whole rule, not a second dict keyed by part: two dicts that must be written together are
        # two chances to write one of them.
        rule_for[hit.part] = hit
        reviewers.update(hit.reviewers)

    if not routed:
        raise SystemExit(0)

    flat = [p for ps in routed.values() for p in ps]
    sig = signature(flat)

    record = find_record(sig)
    if record is not None:
        verdict = record_verdict(record)
        key = grace_key(flat)
        if verdict is None:
            # Not "concluded". A record whose verdict cannot be read is a record that says nothing, and
            # this file's own stance is that a gate passing when it is broken is indistinguishable from no
            # gate. Blocking rather than standing down, because the fix is one line in the record.
            stand_down_if_a_scan_is_executing(session_id)
            print(
                f"{record.relative_to(ROOT)} has no readable `verdict` in its front matter.\n"
                "The gate cannot tell a concluded review from a missing one, so it refuses rather than "
                "guessing. Add the field, or fix the front matter.",
                file=sys.stderr,
            )
            raise SystemExit(2)
        if verdict != "in-review":
            grace_marker(key).unlink(missing_ok=True)   # the review concluded; the next one starts fresh
            raise SystemExit(0)
        if claim_grace(key):
            stand_down(f"review outstanding for {sig}; the one turn of grace for this change is now spent")
        stand_down_if_a_scan_is_executing(session_id)
        print(
            f"The review of this change was already outstanding for a turn and still is.\n"
            f"Record: {record.relative_to(ROOT)}\n"
            "`verdict: in-review` carries a turn boundary, not a habit. Either the reviewers have "
            "returned, in which case record their outcome — or they have not, in which case the record's "
            "verdict becomes `blocked` and the question goes to the operator, not to this gate.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    stand_down_if_a_scan_is_executing(session_id)
    lines = [
        f"Review required before this session ends. Change signature: {sig}",
        "",
        "Changed, by part:",
    ]
    for part in sorted(routed):
        # No stand-in token for an untagged part: inventing one would put a value in the reviewer's
        # `criticality` field that its own rubric does not define. An untagged part is a scope.yaml
        # defect, and `.sdlc/test_gate.py` is what catches it.
        tags = ", ".join(rule_for[part].criticality)
        lines.append(f"  {part} [{tags}]: " + ", ".join(sorted(routed[part])))
    lines += [
        "",
        f"Reviewers this change needs: {', '.join(sorted(reviewers))}",
        "",
        f"Run each of them, then write the outcome to .sdlc/work/records/{sig}.md with",
        f"`covers_signature: {sig}` in its front matter. Format: .sdlc/review-process.md.",
        "Every finding is fixed, or carries a `rejected` or `escalated` disposition and a written ruling",
        "in the same record. A finding that disappears without one is the failure this gate exists to prevent.",
    ]
    print("\n".join(lines), file=sys.stderr)
    raise SystemExit(2)


def fail_closed(exc: BaseException) -> None:
    """Block when routing cannot be determined, naming the cause and the two ways out.

    Blocking is the safe direction here: a gate that passes when it is broken is
    indistinguishable from no gate at all, and the failure would be invisible.
    """
    print(
        f"[review-gate] cannot run: {type(exc).__name__}: {exc}\n"
        "Blocking rather than passing, because a gate that fails open silently is the same as no "
        "gate.\n"
        "If PyYAML is missing:  python3 -m pip install 'PyYAML>=6,<7'\n"
        "To disable the gate deliberately: remove the Stop hook from .claude/settings.json.",
        file=sys.stderr,
    )
    raise SystemExit(2)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        fail_closed(exc)
