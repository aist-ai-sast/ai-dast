"""Build portable offline report archives."""

from __future__ import annotations

import os
import zipfile

from dastlib import report_tree, templating as templating_mod


def _finding_targets(reports_dir, run_data):
    """Dedup (tree-relative path, title) for every finding report this run links to."""
    seen = {}
    for finding in (run_data.get("status") or {}).get("findings") or []:
        tree_path = report_tree.bundle_href_to_tree_path(reports_dir, finding.get("href") or "")
        if not tree_path:
            continue
        relative_path = os.path.relpath(tree_path, reports_dir)
        seen.setdefault(relative_path, finding.get("title") or relative_path)
    return sorted(seen.items())


def _archive_index_html(templates_dir, run_id, run_data, finding_targets):
    stand = run_data.get("stand")
    meta_bits = [
        bit
        for bit in (run_data.get("type") or "", (f"stand {stand}" if stand else ""), run_data.get("date") or "")
        if bit
    ]
    return templating_mod.render(
        templates_dir,
        "archive-index.html.j2",
        run_id=run_id,
        meta_bits=meta_bits,
        finding_targets=finding_targets,
        css=templating_mod.asset(templates_dir, "report.css"),
    )


def build_run_archive(run_id, run_data, *, layout):
    """(Re)build the run's `<run_id>.zip` from the already-written run bundle. Call this
    after the bundle's index.html/run.json/evidence are on disk. Returns the archive path,
    or '' if the bundle doesn't exist / the archive couldn't be written."""
    reports_dir = layout.reports_dir
    bundle_dir = report_tree.run_bundle_dir(reports_dir, run_id)
    if not os.path.isdir(bundle_dir):
        return ""
    archive_path = report_tree.run_archive(reports_dir, run_id)
    archive_name = os.path.basename(archive_path)
    tmp_path = archive_path + ".tmp"
    finding_targets = _finding_targets(reports_dir, run_data)
    try:
        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for root, _dirs, files in os.walk(bundle_dir):
                for filename in files:
                    if filename in (archive_name, tmp_path.rsplit(os.sep, 1)[-1]):
                        continue
                    full_path = os.path.join(root, filename)
                    arcname = "/".join(
                        (report_tree.RUN_BUNDLES, run_id,
                         os.path.relpath(full_path, bundle_dir).replace(os.sep, "/"))
                    )
                    zip_file.write(full_path, arcname)
            for relative_path, _title in finding_targets:
                full_path = report_tree.tree_file(reports_dir, relative_path)
                if os.path.isfile(full_path):
                    zip_file.write(full_path, relative_path.replace(os.sep, "/"))
            zip_file.writestr(
                "index.html",
                _archive_index_html(layout.report_templates_dir, run_id, run_data, finding_targets),
            )
        os.replace(tmp_path, archive_path)
    except OSError:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        return ""
    return archive_path
