"""Operation Living Seat: separately authorized, local, GET-only qualification."""
import argparse
import getpass
import json
import multiprocessing
import os
from pathlib import Path
import sys
import time
import warnings

from xi_first_contact import ReadOnlyHTTPS, require as contact_require, LIMIT
from xi_first_presence import Observer, require, MAX_POLLS, validate

SESSION_SECONDS = 300
INTERVAL = 5


class LiveReader:
    """Only the fixed First Contact transport is admitted; no dynamic routes."""
    def __init__(self, key):
        self.transport = ReadOnlyHTTPS(key)

    def get(self, after, limit):
        page = self.transport.get(after)
        validate(page, after)
        require(len(page["messages"]) <= LIMIT)
        return page


class LiveObserver(Observer):
    def __init__(self, db, reader, pause_file):
        require(type(reader) is LiveReader)
        self._initialize(db, reader, pause_file, "LIVE_TLS_UNTRUSTED_EXTERNAL_DATA")


def run_session(observer, deadline, clock=time.monotonic, sleep=time.sleep):
    completed = 0
    reason = "poll_limit"
    for i in range(MAX_POLLS):
        if observer.paused():
            reason = "paused"
            break
        if clock() >= deadline:
            reason = "deadline"
            break
        observer.poll_once()
        completed += 1
        if i + 1 == MAX_POLLS:
            break
        until = min(deadline, clock() + INTERVAL)
        while clock() < until and not observer.paused():
            sleep(min(0.25, max(0, until-clock())))
    return {"schema": "PhiXi.LivingSeat.Qualification.v1",
            "completed_polls": completed, "stop_reason": reason,
            "posting_authority": False, "private_content_in_report": False,
            "stable_author_identity_verified": False}


def local_directory():
    # Windows only; use the current user's local profile, not a checkout.
    require(os.name == "nt")
    root = Path(os.environ["LOCALAPPDATA"])
    require(root.is_absolute() and root.drive and not str(root).startswith("\\\\"))
    directory = root / "Phi369" / "XiLivingSeat"
    for part in (root, root / "Phi369", directory):
        if part.exists():
            require(part.is_dir() and not part.is_symlink()
                    and not (part.stat().st_file_attributes & 0x400))
        else:
            part.mkdir()
    for name in ("observer.sqlite", "observer.sqlite-wal", "observer.sqlite-shm", "session.lock"):
        p = directory / name
        if p.exists() or p.is_symlink():
            require(p.is_file() and not p.is_symlink()
                    and not (p.stat().st_file_attributes & 0x400))
    return directory


def worker(key, directory, deadline):
    observer = None
    try:
        directory = Path(directory)
        observer = LiveObserver(directory / "observer.sqlite", LiveReader(key),
                                directory / "PAUSED")
        del key
        print(json.dumps(run_session(observer, deadline)), flush=True)
    except Exception:
        print("Living Seat refused or stopped; no private details printed.", file=sys.stderr, flush=True)
        raise SystemExit(1) from None
    finally:
        if observer is not None:
            observer.close()


def supervise(key, directory, seconds=SESSION_SECONDS):
    require(type(seconds) is int and 1 <= seconds <= SESSION_SECONDS)
    deadline = time.monotonic() + seconds
    ctx = multiprocessing.get_context("spawn")
    child = ctx.Process(target=worker, args=(key, str(directory), deadline), daemon=True)
    try:
        child.start()
        while child.is_alive():
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (Path(directory) / "PAUSED").exists():
                print("Living Seat paused or deadline reached; worker stopped.", file=sys.stderr)
                return 1
            child.join(min(0.25, remaining))
        return 0 if child.exitcode == 0 else 1
    finally:
        if child.pid is not None:
            if child.is_alive():
                child.kill()
            child.join()
            child.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-read", action="store_true")
    parser.add_argument("--old-key-revoked", action="store_true")
    parser.add_argument("--authorize-local-retention", action="store_true")
    args = parser.parse_args(argv)
    try:
        contact_require(args.live_read and args.old_key_revoked and args.authorize_local_retention)
        contact_require(sys.stdin.isatty())
        directory = local_directory()
        require(not (directory / "PAUSED").exists())
        import msvcrt
        with (directory / "session.lock").open("a+b") as lock:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                key = getpass.getpass("Replacement Phi seat key (masked): ")
            return supervise(key, directory)
    except (Exception, KeyboardInterrupt):
        print("Living Seat refused or stopped; no private details printed.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
