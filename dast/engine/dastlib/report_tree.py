"""Canonical paths for the published report tree."""

from __future__ import annotations

import hashlib
import os
import re

from dastlib import kernel as kernel_mod

#: The bundle directory every run's rendered report lives under, relative to the tree's root.
RUN_BUNDLES = "_runs"

#: What the base name of an inconclusive finding's report ends with, which is what tells one from a
#: curated finding's report in a program directory.
INCONCLUSIVE_SUFFIX = "_inconclusive"


def tree_file(reports_dir, *parts):
    """The address of `parts` inside the report tree."""
    return os.path.join(reports_dir, *parts)


def hub_index(reports_dir):
    """The reports hub — the tree's entry page, listing every run and every published finding."""
    return tree_file(reports_dir, "index.html")


def board_page(reports_dir):
    """The static triage board, rebuilt from the database on every report and relink."""
    return tree_file(reports_dir, "triage.html")


def board_export(reports_dir):
    """The board's dispositions as data, for `triage export` and `triage import`."""
    return tree_file(reports_dir, "triage.json")


def run_bundle_dir(reports_dir, run_id):
    """One run's whole rendered bundle: its report, its payload, its evidence and its archive."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id)


def run_index(reports_dir, run_id):
    """The run's report — the self-contained page a reader opens for the run."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id, "index.html")


def run_payload(reports_dir, run_id):
    """The run report's data, written beside the page so the board can read it without scraping."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id, "run.json")


def run_activity_log(reports_dir, run_id):
    """The run's command trail, copied out of the run folder so the bundle stands alone."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id, "activity.jsonl")


def run_evidence_dir(reports_dir, run_id):
    """The run's captured command output, copied into the bundle for the same reason."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id, "evidence")


def run_archive(reports_dir, run_id):
    """The run's offline zip — the bundle plus every finding report it links to."""
    return tree_file(reports_dir, RUN_BUNDLES, run_id, f"{run_id}.zip")


def program_dir(reports_dir, program):
    """Where one program's curated finding reports live."""
    return tree_file(reports_dir, program)


def finding_report(reports_dir, program, base_name):
    """The rendered report for one curated or inconclusive finding."""
    return tree_file(reports_dir, program, f"{base_name}.html")


def finding_sidecar(reports_dir, program, base_name):
    """The payload that report was authored from, which the board reads instead of scraping."""
    return tree_file(reports_dir, program, f"{base_name}.json")


def remove_finding(reports_dir, program, base_name):
    """Take one finding's report and its payload out of the tree; the payload first, which readers go by."""
    for path in (finding_sidecar(reports_dir, program, base_name), finding_report(reports_dir, program, base_name)):
        if os.path.exists(path):
            os.remove(path)


def report_slug(label):
    """`label` as the filesystem-safe word a report name carries: lower-case, dash-separated and bounded.

    Only slugging: it never extracts or infers finding data from the label.
    """
    return re.sub(r"[^a-z0-9]+", "-", str(label or "").lower()).strip("-")[:60]


def finding_base_prefix(run_id, label):
    """What every base name `finding_base_name` derives from `label` in this run begins with."""
    return f"{run_id}_{report_slug(label)}"


def finding_base_name(run_id, *, source_item="", title="", target="", asset="", source_verdict_id=""):
    """The deterministic address shared by primary finding publication and its consumers.

    Assigned result identities disambiguate equal labels.
    """
    key = source_item or title or target or "finding"
    exact_asset = str(asset or "").strip()
    asset_suffix = f"-{hashlib.sha256(exact_asset.encode()).hexdigest()[:10]}" if exact_asset else ""
    identity_suffix = f"-{hashlib.sha256(source_verdict_id.encode()).hexdigest()[:16]}" if source_verdict_id else ""
    return f"{finding_base_prefix(run_id, key)}{asset_suffix}{identity_suffix}"


def sidecar_base_name(run_id, finding):
    """`finding_base_name` for a finding object, read off the five fields that name it.

    The one derivation for every side — the publisher, the repair matcher, the destinations a repair is
    authorized against. Passed field by field instead, two argument lists name two files, and a repair
    is pointed at one nobody wrote.
    """
    return finding_base_name(
        run_id,
        source_item=str(finding.source_item or ""),
        title=str(finding.title or ""),
        target=str(finding.target or ""),
        asset=str(finding.asset or ""),
        source_verdict_id=str(finding.source_verdict_id or ""),
    )


def directory_names(reports_dir):
    """Every directory at the tree's root, sorted — the programs plus the tree's own `_runs`.

    What a sweep over the whole tree walks. `program_names` is the narrower question and the two are
    kept apart deliberately: a sweep that skipped `_runs` would leave whatever it is cleaning behind
    there, and a program listing that included it would offer the run bundles as a program.
    """
    if not os.path.isdir(reports_dir):
        return []
    return sorted(
        name for name in os.listdir(reports_dir)
        if os.path.isdir(tree_file(reports_dir, name))
    )


def program_names(reports_dir):
    """The program directories a finding report can live in.

    Every directory at the tree's root except the ones that are the tree's own structure: `_runs`
    holds the run bundles and `evidence` is a copy inside them.
    """
    return [
        name for name in directory_names(reports_dir)
        if not name.startswith("_") and name != "evidence"
    ]


def run_finding_sidecars(reports_dir, run_id):
    """Every finding payload one run stored, across the programs, sorted — curated and inconclusive both.

    A finding's base name begins with its run id (`authored_artifact_store._finding_output_components`),
    which is what makes one run's reports selectable without an index.
    """
    found = []
    for program in program_names(reports_dir):
        directory = program_dir(reports_dir, program)
        try:
            names = os.listdir(directory)
        except OSError:
            continue
        found.extend(
            os.path.join(directory, name) for name in names
            if name.startswith(f"{run_id}_") and name.endswith(".json")
        )
    return sorted(found)


def program_report_names(reports_dir, program):
    """Every rendered report filename under one program, sorted; empty when the program has none."""
    directory = program_dir(reports_dir, program)
    if not os.path.isdir(directory):
        return []
    return sorted(name for name in os.listdir(directory) if name.endswith(".html"))


def bundle_href_to_tree_path(reports_dir, href):
    """The tree address a run bundle's `../../<program>/<file>` link points at, or `''`.

    A bundle page sits two levels down (`_runs/<run_id>/`), so a link out of it to a finding report is
    relative by that much. The archive resolves those links back to real files, and doing the arithmetic
    at the caller is how one side of the pair comes to disagree with the other.
    """
    prefix = "../../"
    if not href.startswith(prefix):
        return ""
    return tree_file(reports_dir, href[len(prefix):])


def write(path, text):
    """Write one rendered artifact into the tree, creating its directory.

    Atomic (`kernel.atomic_write`), because the triage server serves this tree while the engine renders
    into it: without the rename a reader gets a truncated page and no error anywhere.
    """
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    kernel_mod.atomic_write(path, text)
