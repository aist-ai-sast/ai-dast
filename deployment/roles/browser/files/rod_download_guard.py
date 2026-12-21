"""Make <home>/.cache/rod/browser a root:root 0555 directory without following any link below <home>.

Runs as root inside the tools user's tree. Each component under <home> is opened with O_NOFOLLOW relative
to its parent's descriptor, and ownership and mode are set through the directory's own descriptor, so a
link planted anywhere below <home> makes this fail rather than redirect root's chown or chmod. The
directory must be empty: rod would otherwise find a browser in it.

Prints "changed" or "unchanged"; exits non-zero, naming the path, on a link, a non-directory or content.
"""

import os
import stat
import sys

_NOFOLLOW_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_child(parent_fd: int, name: str, path: str) -> int:
    try:
        return os.open(name, _NOFOLLOW_DIR, dir_fd=parent_fd)
    except OSError as exc:
        sys.exit(f"refusing {path}: {exc.strerror} (a link, or not a directory)")


def main(home: str) -> None:
    changed = False
    # The home itself comes from the inventory, not from the tools user, so it may be resolved normally.
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
    path = home
    for name in (".cache", "rod"):
        path = os.path.join(path, name)
        child = _open_child(fd, name, path)
        os.close(fd)
        fd = child
    path = os.path.join(path, "browser")
    try:
        # 0700 until the chown below, so the tools user cannot write into it in between.
        os.mkdir("browser", 0o700, dir_fd=fd)
        changed = True
    except FileExistsError:
        pass
    browser = _open_child(fd, "browser", path)
    if os.listdir(browser):
        sys.exit(f"refusing {path}: not empty")
    info = os.fstat(browser)
    if (info.st_uid, info.st_gid) != (0, 0):
        os.fchown(browser, 0, 0)
        changed = True
    if stat.S_IMODE(info.st_mode) != 0o555:
        os.fchmod(browser, 0o555)
        changed = True
    print("changed" if changed else "unchanged")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: rod_download_guard.py <tools home>")
    main(sys.argv[1])
