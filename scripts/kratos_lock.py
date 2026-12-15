#!/usr/bin/env python3
"""kratos_lock -- portable advisory file lock for append-and-rebuild state writes.

Concurrent subagents (pentest-recon, pentest-web, pentest-ad, pentest-cloud) append to the same
`findings.md` and rebuild `findings.json`. The lock is a sibling `<file>.lock` created atomically
with O_CREAT|O_EXCL, held across id-allocation + append + state rebuild, and removed in `finally`.
A stale lock older than STALE_S is reclaimed so a crashed process cannot wedge the engagement.
"""
import contextlib
import os
import time
from pathlib import Path

STALE_S = 120.0


@contextlib.contextmanager
def file_lock(target, timeout: float = 30.0, stale_s: float = STALE_S):
    """Exclusive lock around `target` (creates `<name>.lock` next to it)."""
    target = Path(target)
    lock = target.with_name(target.name + ".lock")
    deadline = time.time() + timeout
    fd = None
    while True:
        try:
            fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            try:
                os.write(fd, f"{os.getpid()} {time.time():.3f}\n".encode("ascii"))
            finally:
                os.close(fd)
            break
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > stale_s:
                    lock.unlink()
                    continue
            except OSError:
                pass
            if time.time() >= deadline:
                raise TimeoutError(f"could not acquire lock {lock} within {timeout}s")
            time.sleep(0.05)
    try:
        yield
    finally:
        try:
            lock.unlink()
        except OSError:
            pass
