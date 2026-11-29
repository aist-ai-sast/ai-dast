"""Keep task authority alive during all research work, including resource extraction and builds."""

import threading
from contextlib import contextmanager


@contextmanager
def maintained_authority(refresh, *, interval):
    stopped = threading.Event()
    failures = []

    def check():
        if failures:
            raise failures[0]
        refresh()

    def maintain():
        while not stopped.wait(interval):
            try:
                refresh()
            except Exception as error:  # noqa: BLE001 — report authority loss to the owning operation
                failures.append(error)
                return

    check()
    thread = threading.Thread(target=maintain, name="onboarding-authority", daemon=True)
    thread.start()
    try:
        yield check
    finally:
        stopped.set()
        thread.join()
