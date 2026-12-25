"""Deleting what a build left behind, as the unprivileged account the host worker runs as."""

import os
import subprocess
import sys

UNPRIVILEGED = 65534

BUILD_AND_DELETE = """
import tempfile
from pathlib import Path
from dastlib.shared_files import remove_tree

with tempfile.TemporaryDirectory() as parent:
    kept = Path(parent, "kept")
    kept.mkdir()
    tree = Path(parent, "work")
    cache = tree / "module" / "cache"
    cache.mkdir(parents=True)
    (cache / "module.go").write_text("package module")
    (cache / "link").symlink_to(kept)
    kept.chmod(0o500)
    for directory in (cache, cache.parent, tree):
        directory.chmod(0o500)
    remove_tree(tree)
    assert not tree.exists()
    assert kept.stat().st_mode & 0o777 == 0o500, "a linked directory is not part of the tree"
"""


def test_a_build_tree_without_write_permission_is_deleted():
    # Root ignores the permissions this is about, and the suite's container runs as root.
    account = {"user": UNPRIVILEGED, "group": UNPRIVILEGED, "extra_groups": []} if os.geteuid() == 0 else {}
    done = subprocess.run([sys.executable, "-c", BUILD_AND_DELETE], capture_output=True, text=True, check=False,
                          env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path), "PYTHONDONTWRITEBYTECODE": "1"},
                          cwd="/", **account)
    assert done.returncode == 0, done.stderr
