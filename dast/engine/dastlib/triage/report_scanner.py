"""Finding-report discovery, metadata extraction, and clustering."""

from __future__ import annotations

import datetime
import html as html_mod
import json
import os
import re
from dataclasses import dataclass
from html.parser import HTMLParser

from bs4 import BeautifulSoup

from dastlib import finding_sidecar, report_tree

GRADED_SEVERITIES = tuple(grade for grade in finding_sidecar.GRADES if grade != "Info")

_SEV_RE = re.compile(r"(?<![a-zA-Z])(" + "|".join(GRADED_SEVERITIES) + r")(?![a-zA-Z])", re.I)
_STOP = {"the", "a", "an", "to", "of", "in", "on", "via", "and", "for", "with", "is", "at", "by", "from"}
# Security-report jargon common enough to recur across UNRELATED findings — left in norm_title(),
# a coincidental overlap like {"server","controlled"} can make title clustering treat distinct
# bugs as one finding. These words stay searchable in each finding's own report text —
# excluding them here only affects whether two DIFFERENT titles get treated as the SAME finding.
_JARGON_STOP = {
    "server",
    "client",
    "controlled",
    "control",
    "root",
    "legacy",
    "file",
    "files",
    "access",
    "config",
    "configuration",
    "based",
    "default",
    "user",
    "users",
    "system",
    "systems",
    "data",
    "request",
    "requests",
    "response",
    "check",
    "checks",
    "code",
    "source",
    "review",
    "path",
    "key",
    "keys",
    "value",
    "values",
    "not",
    "does",
    "confirmed",
    "candidate",
    "possible",
    "potential",
    "issue",
    "using",
    "into",
    "across",
}
_RUNJSON_CACHE = {}


@dataclass(frozen=True)
class ScannedFindingReport:
    program: str
    severity: str
    title: str
    relative_path: str
    filename: str
    normalized_title: str
    source_item: str = ""
    source_verdict_id: str = ""
    finding_key: str = ""
    # The normalised title this row would have had before the sidecar became the authority. Carried
    # only so `triage_refresh` can move a human disposition from the uid it was filed under to the one
    # the sidecar produces; empty when the two agree, so the migration is a no-op for most rows.
    legacy_normalized_title: str = ""


@dataclass
class FindingReportCluster:
    program: str
    normalized_title: str
    reports: list[ScannedFindingReport]
    representative_report: ScannedFindingReport

    @property
    def identity_key(self):
        return self.representative_report.finding_key or self.normalized_title

    def legacy_normalized_titles(self):
        """Normalised titles this cluster would have been keyed under before the sidecar became the
        authority. Empty for a cluster whose key did not move."""
        return list(dict.fromkeys(
            title for row in self.reports
            for title in (row.legacy_normalized_title, row.normalized_title if row.finding_key else "") if title
        ))


def sev_of(fn):
    m = _SEV_RE.search(fn)
    return m.group(1).title() if m else ""


def norm_title(s):
    # NOTE: this feeds finding_uid = sha1(program + ":" + normalized_title) — changing this
    # function's output retroactively reshuffles every existing finding_uid, which silently
    # orphans human triage dispositions (status/dup_of/jira/note) keyed by the old uid. Any
    # additional filtering for MATCHING purposes (see `significant_overlap`) must be applied to a
    # copy of the tokens at comparison time, never folded back into this function.
    s = (s or "").lower()
    s = re.sub(r"\b(critical|high|medium|low)\b", " ", s)
    s = re.sub(r"cvss[0-9.x]+", " ", s)
    s = re.sub(r"\b\d{4}-\d{2}-\d{2}\S*", " ", s)
    s = re.sub(r"[^a-z0-9]+", " ", s)
    return " ".join(w for w in s.split() if len(w) > 2 and w not in _STOP)


def _read_report_excerpt(path):
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            return handle.read(8000)
    except Exception:
        return ""


class _HeadingTextParser(HTMLParser):
    """Collect one heading while retaining its original entity spelling."""

    _VOID_ELEMENTS = {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "source",
        "track",
        "wbr",
    }

    def __init__(self, heading):
        super().__init__(convert_charrefs=False)
        self.heading = heading
        self.depth = 0
        self.complete = False
        self.parts = []

    def handle_starttag(self, tag, attrs):
        del attrs
        if self.complete:
            return
        if self.depth:
            if tag.casefold() not in self._VOID_ELEMENTS:
                self.depth += 1
        elif tag.casefold() == self.heading:
            self.depth = 1

    def handle_endtag(self, tag):
        del tag
        if not self.depth:
            return
        self.depth -= 1
        if not self.depth:
            self.complete = True

    def handle_data(self, data):
        if self.depth:
            self.parts.append(data)

    def handle_entityref(self, name):
        if self.depth:
            self.parts.append(f"&{name};")

    def handle_charref(self, name):
        if self.depth:
            self.parts.append(f"&#{name};")


def _extract_report_title(report_excerpt):
    for name in ("h1", "h2", "title"):
        parser = _HeadingTextParser(name)
        parser.feed(report_excerpt)
        if not parser.complete:
            continue
        candidate_title = " ".join("".join(parser.parts).split())
        for index, character in enumerate(candidate_title):
            if character not in {"—", "–", "-"}:
                continue
            suffix = "".join(char for char in candidate_title[index + 1 :].casefold() if char.isalnum())
            if suffix.startswith(("mockup", "dastengine")) or suffix.endswith(
                ("dast", "dastengine", "dasttriage", "dastreport")
            ):
                candidate_title = candidate_title[:index].rstrip()
                break
        is_tool_title = candidate_title.lower().rsplit("-", 1)[-1] == "dast triage"
        if candidate_title and candidate_title.lower() != "report" and not is_tool_title:
            return candidate_title[:140]
    return ""


def _fallback_report_title(filename):
    cleaned_filename = os.path.splitext(filename)[0]
    parts = cleaned_filename.split("_")
    if len(parts) >= 4 and parts[1].title() in GRADED_SEVERITIES and parts[2].lower().startswith("cvss"):
        cleaned_filename = "_".join(parts[3:])
    else:
        try:
            datetime.date.fromisoformat(parts[0][:10])
        except (ValueError, IndexError):
            pass
        else:
            if len(parts) >= 4:
                cleaned_filename = "_".join(parts[3:])
    return (cleaned_filename.replace("-", " ").replace("_", " ").strip()[:140]) or filename


def _severity_from_report_excerpt(report_excerpt):
    plain_text = BeautifulSoup(report_excerpt, "html.parser").get_text(" ", strip=True)
    words = [word.strip(".,:;()[]").lower() for word in plain_text.split()]
    severities = {severity.lower(): severity for severity in GRADED_SEVERITIES}

    def cvss_gap_word(word):
        return bool(word) and all(character.isdigit() or character in "./" for character in word)

    for index, word in enumerate(words):
        if not word.startswith("cvss"):
            continue
        following = index + 1
        while following < len(words) and cvss_gap_word(words[following]):
            following += 1
        if following < len(words) and words[following] in severities:
            return severities[words[following]]
        preceding = index - 1
        while preceding >= 0 and cvss_gap_word(words[preceding]):
            preceding -= 1
        if preceding >= 0 and words[preceding] in severities:
            return severities[words[preceding]]
    return ""


def report_meta(path, fn):
    """Title and severity recovered from the RENDERED report — the fallback, not the authority.

    Used only for a report with no readable sidecar beside it. Both values are inferred: the title by
    matching a heading and the severity by finding a word near "cvss", and the title is truncated at 140
    characters of *escaped* HTML, so where the cut lands depends on how many characters the title needed
    escaping. `read_finding_sidecar` is what a report written by this engine is read through.
    """
    report_excerpt = _read_report_excerpt(path)
    title = _extract_report_title(report_excerpt) or _fallback_report_title(fn)
    return html_mod.unescape(title), _severity_from_report_excerpt(report_excerpt)


def sidecar_path_for(report_path):
    """The curated finding stored beside a rendered report.

    One statement of the convention, because `run_insights` derives the same address to answer which report
    a verdict was written up from. The writer produces `<base>.json` and `<base>.html` together
    (`findings/authored_artifact_store._finding_output_components`), so renaming that pairing has one
    place to edit rather than two spellings in two packages.
    """
    return os.path.splitext(report_path)[0] + ".json"


def read_finding_sidecar(sidecar_path):
    """The finding stored beside a rendered report, or `None` when there is none to read.

    Decoded by `finding_sidecar`, which owns the payload's two shapes and the grade vocabulary, so the
    board, the integrator's run log and `/metrics` cannot report different grades for one report.

    `None` when the sidecar is absent or unreadable, which is a real case — reports predating the sidecar
    have none — and the caller falls back to `report_meta` for those. One bad artifact degrades its own
    row: a raise would abort the whole board rebuild and take the disposition carry with it.
    """
    if not os.path.isfile(sidecar_path):
        return None
    stored = finding_sidecar.read(sidecar_path)
    if not stored.readable:
        print(f"triage: {sidecar_path} is unreadable; falling back to the rendered report")
        return None
    return stored


def board_severity(stored):
    """The grade the board ranks a stored finding by, or "" for none.

    The board ranks on `GRADED_SEVERITIES`, so a grade outside that set — `Info`, an unrecognised label,
    an absent one — is blank here, which already means ungraded, rather than ranking with the blanks while
    displaying as a grade.
    """
    return stored.grade if stored is not None and stored.grade in GRADED_SEVERITIES else ""


def ignored_report(filename):
    """Return whether a rendered report-tree file is not a finding."""
    return _ignored_report(filename)


def _ignored_report(filename):
    lowered_filename = filename.lower()
    return (
        filename.startswith("_auto_")
        or "manual testing" in lowered_filename
        or filename in ("index.html", "triage.html")
        or "verdict-evidence" in lowered_filename
        or "coverage-report" in lowered_filename
        or "environment issues" in lowered_filename
        or "skill improvement" in lowered_filename
    )


def _scanned_finding_report(reports_dir, root_path, filename, carry_pending=True):
    relative_path = os.path.relpath(os.path.join(root_path, filename), reports_dir)
    path_parts = relative_path.split(os.sep)
    program = "/".join(path_parts[:-1]) if len(path_parts) > 1 else "misc"
    sidecar_path = sidecar_path_for(os.path.join(root_path, filename))
    stored = read_finding_sidecar(sidecar_path)
    scraped_title, scraped_severity = report_meta(os.path.join(root_path, filename), filename)

    title = (stored.title if stored else "") or scraped_title
    # The filename still contributes a severity for a report with no sidecar, where it is the only
    # graded value there is. It does not override one the writer stated.
    severity = board_severity(stored) or sev_of(filename) or scraped_severity

    normalized_title = norm_title(title)
    # Legacy keys are needed only while the one-shot carry remains open.
    legacy_normalized_title = norm_title(scraped_title) if carry_pending else ""
    return ScannedFindingReport(
        program=program,
        severity=severity,
        title=title,
        relative_path=relative_path,
        filename=filename,
        normalized_title=normalized_title,
        source_item=stored.source_item if stored else "",
        source_verdict_id=stored.source_verdict_id if stored else "",
        finding_key=stored.finding_key if stored else "",
        legacy_normalized_title=(legacy_normalized_title if legacy_normalized_title != normalized_title else ""),
    )


def scan_finding_reports(reports_dir, carry_pending=True):
    report_rows = []
    if not os.path.isdir(reports_dir):
        return report_rows
    for root_path, directory_names, filenames in os.walk(reports_dir):
        path_segments = root_path.split(os.sep)
        if "_runs" in path_segments or "evidence" in path_segments or "_state" in path_segments:
            directory_names[:] = []
            continue
        for filename in sorted(filenames):
            if not filename.endswith(".html"):
                continue
            if _ignored_report(filename):
                continue
            report_rows.append(_scanned_finding_report(reports_dir, root_path, filename, carry_pending=carry_pending))
    return report_rows


def significant_overlap(tokens_a, tokens_b):
    """Two normalized titles are "the same finding" only if their shared tokens are both an
    absolute floor (>=2 — a single shared word is never enough) AND a real fraction of the
    SHORTER title's own vocabulary (>=50%) — not just 2 generic words out of a long, otherwise
    unrelated title. Guards `_cluster_verdict_and_runs` and `merge_dated_report_clusters` against
    treating unrelated bugs as duplicates purely because they share common security jargon
    ("server", "root", "legacy", ...). _JARGON_STOP is stripped HERE, from local copies, not in
    norm_title() — norm_title's output feeds finding_uid, and filtering there would silently
    reshuffle every existing finding_uid and orphan human triage dispositions keyed by the old one."""
    tokens_a = tokens_a - _JARGON_STOP
    tokens_b = tokens_b - _JARGON_STOP
    if not tokens_a or not tokens_b:
        return False
    overlap = len(tokens_a & tokens_b)
    if overlap < 2:
        return False
    return overlap >= 0.5 * min(len(tokens_a), len(tokens_b))


def _dated_report_filename(filename):
    return bool(re.match(r"\d{4}-\d{2}-\d{2}", filename))


def cluster_report_rows(report_rows):
    grouped_reports = {}
    for report_row in report_rows:
        group_key = (report_row.program, report_row.finding_key or report_row.normalized_title or report_row.filename)
        grouped_reports.setdefault(group_key, []).append(report_row)
    clusters = []
    for (program, _identity), grouped_items in grouped_reports.items():
        grouped_items.sort(key=lambda row: (1 if _dated_report_filename(row.filename) else 0, len(row.filename)))
        clusters.append(
            FindingReportCluster(
                program=program,
                normalized_title=grouped_items[0].normalized_title,
                reports=grouped_items,
                representative_report=grouped_items[0],
            )
        )
    return clusters


def merge_dated_report_clusters(clusters):
    canonical_clusters = [
        cluster for cluster in clusters if not _dated_report_filename(cluster.representative_report.filename)
    ]
    merged_clusters = list(clusters)
    for cluster in list(merged_clusters):
        if cluster.representative_report.finding_key or not _dated_report_filename(
            cluster.representative_report.filename
        ):
            continue
        cluster_title_tokens = set(cluster.normalized_title.split())
        candidate_clusters = []
        for canonical_cluster in canonical_clusters:
            if canonical_cluster.representative_report.finding_key:
                continue
            if canonical_cluster.program != cluster.program or canonical_cluster is cluster:
                continue
            canonical_tokens = set(canonical_cluster.normalized_title.split())
            if significant_overlap(cluster_title_tokens, canonical_tokens):
                candidate_clusters.append((len(cluster_title_tokens & canonical_tokens), canonical_cluster))
        if not candidate_clusters:
            continue
        best_cluster = max(candidate_clusters, key=lambda row: row[0])[1]
        best_cluster.reports.extend(cluster.reports)
        merged_clusters.remove(cluster)
    return merged_clusters


def load_run_payload(reports_dir, run_id):
    """Read one published run payload, cached within its report tree."""
    key = (str(reports_dir), run_id)
    if key in _RUNJSON_CACHE:
        return _RUNJSON_CACHE[key]
    try:
        with open(report_tree.run_payload(reports_dir, run_id), encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception:
        data = {}
    _RUNJSON_CACHE[key] = data
    return data
