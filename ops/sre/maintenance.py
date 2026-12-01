"""Scheduled operator actions. One invocation takes at most one purge batch or emits one receipt."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid


@contextlib.contextmanager
def checkpoint_lock(directory):
    # Lock is released by the OS even if the process is killed.
    with (directory / ".checkpoint.lock").open("a+b") as lock:
        if sys.platform == "win32":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def anchor_head(directory):
    receipts = sorted(directory.glob("*.receipt"))
    for index, receipt in enumerate(receipts, 1):
        if receipt.name != f"{index:020d}.receipt" or receipt.is_symlink() or not receipt.is_file():
            raise ValueError("Invalid external anchor history")
    return len(receipts), receipts[-1] if receipts else None


def checkpoint(args):
    anchor = args.anchor_directory
    primary = anchor or args.output
    with checkpoint_lock(primary):
        if anchor:
            sequence, head = anchor_head(anchor)
            if args.genesis != (head is None):
                raise ValueError("Genesis is restricted to an empty anchor")
            previous = str(head) if head else "genesis"
        else:
            if args.genesis and any(primary.glob("*.receipt")):
                raise ValueError("Genesis is restricted to an empty directory")
            previous = args.previous
        candidate = primary / (str(uuid.uuid4()) + ".pending")
        try:
            subprocess.run(["java", "-cp", args.classpath, str(args.source), args.journal,
                            str(args.ring), args.kid, str(args.key), previous, str(candidate)],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=120)
            if not candidate.exists():
                return "not_due"
            if candidate.is_symlink() or not candidate.is_file():
                raise ValueError("Invalid checkpoint export")
            if anchor:
                # Publish atomically without replacing a receipt, even if a second writer
                # skipped the lock. The candidate and receipt are on the same filesystem.
                with candidate.open("r+b") as written:
                    os.fsync(written.fileno())
                os.link(candidate, anchor / f"{sequence + 1:020d}.receipt")
            else:
                candidate.rename(candidate.with_suffix(".receipt"))
            return "exported"
        finally:
            candidate.unlink(missing_ok=True)


def purge(args):
    # Credentials are managed by libpq outside the repository, never in argv.
    result = subprocess.run(
        ["psql", "-X", "-w", "-h", args.host, "-p", str(args.port), "-d", args.database,
         "-U", "tt_migrator", "-v", "ON_ERROR_STOP=1", "-At",
         "-c", "SET statement_timeout='5s'; SET lock_timeout='2s'; SELECT tt.purge_interactions();"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        check=True, timeout=10, text=True)
    lines = result.stdout.strip().splitlines()
    count = int(lines[-1])
    if not 0 <= count <= 100:
        raise ValueError()
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    anchor = subs.add_parser("checkpoint")
    anchor.add_argument("--classpath", required=True)
    anchor.add_argument("--source", type=Path, required=True)
    anchor.add_argument("--journal", required=True)
    anchor.add_argument("--ring", type=Path, required=True)
    anchor.add_argument("--kid", required=True)
    anchor.add_argument("--key", type=Path, required=True)
    previous = anchor.add_mutually_exclusive_group()
    previous.add_argument("--previous", type=Path)
    previous.add_argument("--genesis", action="store_true")
    destination = anchor.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path)
    destination.add_argument("--anchor-directory", type=Path)
    cleanup = subs.add_parser("purge")
    cleanup.add_argument("--host", required=True, choices=["127.0.0.1", "::1", "localhost"])
    cleanup.add_argument("--port", required=True, type=int)
    cleanup.add_argument("--database", required=True, choices=["tupletrace", "tupletrace_test"])
    args = parser.parse_args()
    try:
        if args.action == "checkpoint":
            if args.anchor_directory and args.previous:
                raise ValueError("Use the head of the external anchor")
            if args.output and not (args.genesis or args.previous):
                raise ValueError("A previous trusted receipt is required")
            args.previous = "genesis" if args.genesis else (
                str(args.previous.resolve(strict=True)) if args.previous else None)
            result = checkpoint(args)
        else:
            result = purge(args)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        print(json.dumps({"action": args.action, "ok": False}), file=sys.stderr)
        return 1
    print(json.dumps({"action": args.action, "ok": True, "result": result}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
