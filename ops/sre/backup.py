"""Create an exclusive PostgreSQL archive or restore to a separately provisioned lab."""
import argparse
import os
import stat
import json
from pathlib import Path
import re
import subprocess
import sys


def run(program, port, database, *arguments, **kwargs):
    return subprocess.run([program, "-h", "127.0.0.1", "-p", str(port), "-d", database,
                           "-U", "tt_migrator", "-w", *arguments],
                          stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          check=True, timeout=1800, **kwargs)


def validate_archive(archive):
    # Read the entire custom archive, including compressed data; send no SQL to a database
    # and do not create a plaintext SQL file.
    subprocess.run(["pg_restore", "--exit-on-error", "--file", os.devnull, str(archive)],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=1800)


def dump(port, archive):
    # pg_dump custom format is compressed, not encrypted. The destination protects the bytes.
    output = archive.open("xb")
    try:
        with output:
            run("pg_dump", port, "tupletrace", "--format=custom", "--schema=tt", stdout=output)
        validate_archive(archive)
    except BaseException:
        archive.unlink()
        raise


def assert_dump_storage(archive):
    parent = archive.parent
    if not archive.is_absolute() or not parent.is_dir() or parent.resolve(strict=True) != parent:
        raise ValueError()
    attributes = parent.stat()
    if sys.platform == "win32":
        if not attributes.st_file_attributes & stat.FILE_ATTRIBUTE_ENCRYPTED:
            raise ValueError()
    elif stat.S_IMODE(attributes.st_mode) != 0o700 or attributes.st_uid != os.getuid():
        raise ValueError()


def restore(port, database, archive):
    if port in {5432, 55432, 55433} or not re.fullmatch(r"tupletrace_restore_[a-z0-9]{12,32}", database):
        raise ValueError()
    # The lab must use a separate cluster. Require an empty freshly bootstrapped tt schema.
    result = run("psql", port, database, "-X", "-At", "-v", "ON_ERROR_STOP=1", "-c",
                 "SELECT current_database(), current_setting('server_version_num')::int / 10000,"
                 " current_schema() IS NOT NULL, "
                 "NOT EXISTS (SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace"
                 " WHERE n.nspname='tt'), EXISTS (SELECT FROM pg_namespace WHERE nspname='tt');",
                 stdout=subprocess.PIPE, text=True)
    if result.stdout.strip() != f"{database}|17|t|t|t":
        raise ValueError()
    # Bootstrap already owns schema tt and provides required extensions/roles.
    # Filter only the duplicate CREATE SCHEMA entry; no clean, owner change or role remapping.
    listing = subprocess.run(["pg_restore", "--list", str(archive)], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True, check=True, timeout=60).stdout
    entries = listing.splitlines()
    schema = re.compile(r"^\d+; \d+ \d+ SCHEMA - tt tt_migrator$")
    if sum(bool(schema.fullmatch(line)) for line in entries) != 1:
        raise ValueError()
    import tempfile
    with tempfile.TemporaryDirectory(prefix="tt-restore-") as scratch:
        manifest = Path(scratch) / "restore.list"
        manifest.write_text("\n".join(line for line in entries if not schema.fullmatch(line)) + "\n",
                            encoding="utf-8")
        run("pg_restore", port, database, "--single-transaction", "--exit-on-error",
            "--use-list", str(manifest), str(archive), stdout=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["dump", "restore"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--database")
    args = parser.parse_args()
    try:
        if args.action == "dump":
            if args.port != 5432 or args.database is not None:
                raise ValueError()
            assert_dump_storage(args.archive)
            dump(args.port, args.archive)
        else:
            restore(args.port, args.database or "", args.archive)
    except (OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"action": args.action, "ok": False}), file=sys.stderr)
        return 1
    print(json.dumps({"action": args.action, "ok": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
