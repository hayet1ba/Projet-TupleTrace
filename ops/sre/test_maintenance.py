import argparse
from pathlib import Path
import subprocess
import os
import tempfile
import unittest
from unittest.mock import patch

import backup
import maintenance


class MaintenanceTests(unittest.TestCase):
    @patch("maintenance.subprocess.run")
    def test_purge_refuses_result_over_the_sql_batch_bound(self, run):
        args = argparse.Namespace(host="127.0.0.1", port=5432, database="tupletrace")
        run.return_value.stdout = "SET\nSET\n100\n"
        self.assertEqual(100, maintenance.purge(args))
        self.assertTrue(run.call_args.kwargs["check"])
        run.return_value.stdout = "101\n"
        with self.assertRaises(ValueError):
            maintenance.purge(args)

    @patch("maintenance.subprocess.run")
    def test_failed_anchor_never_publishes_a_receipt(self, run):
        def fail(command, **kwargs):
            Path(command[-1]).write_text("partial", encoding="ascii")
            raise subprocess.CalledProcessError(1, command)

        run.side_effect = fail
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            args = argparse.Namespace(output=path, anchor_directory=None, genesis=True, classpath="cp",
                                      source=path, journal="id", ring=path, kid="kid",
                                      key=path, previous="genesis")
            with self.assertRaises(subprocess.CalledProcessError):
                maintenance.checkpoint(args)
            self.assertEqual([".checkpoint.lock"], sorted(p.name for p in path.iterdir()))

    @patch("backup.run")
    def test_restore_refuses_existing_environment_ports_and_names(self, run):
        for port, database in [(5432, "tupletrace_restore_0123456789ab"),
                               (55432, "tupletrace_restore_0123456789ab"),
                               (55433, "tupletrace_restore_0123456789ab"),
                               (55434, "tupletrace")]:
            with self.assertRaises(ValueError):
                backup.restore(port, database, Path("fixture.dump"))
        run.assert_not_called()

    @patch("backup.run")
    def test_failed_dump_preserves_existing_archive(self, run):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "archive.dump"
            archive.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                backup.dump(5432, archive)
            self.assertEqual(b"existing", archive.read_bytes())
        run.assert_not_called()


    @patch("backup.validate_archive")
    @patch("backup.run")
    def test_failed_archive_validation_removes_only_the_new_archive(self, run, validate):
        validate.side_effect = subprocess.CalledProcessError(1, ["pg_restore"])
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "archive.dump"
            neighbor = Path(directory) / "existing.dump"
            neighbor.write_bytes(b"old")
            with self.assertRaises(subprocess.CalledProcessError):
                backup.dump(5432, archive)
            self.assertFalse(archive.exists())
            self.assertEqual(b"old", neighbor.read_bytes())

    @patch("backup.run")
    def test_restore_refuses_nonempty_schema_before_attempting_restore(self, run):
        run.return_value.stdout = "tupletrace_restore_0123456789ab|17|t|f|t"
        with self.assertRaises(ValueError):
            backup.restore(55434, "tupletrace_restore_0123456789ab", Path("fixture.dump"))
        self.assertEqual("psql", run.call_args.args[0])

    @patch("maintenance.subprocess.run")
    def test_anchor_uses_latest_receipt_and_never_overwrites_a_competing_publication(self, run):
        with tempfile.TemporaryDirectory() as directory:
            anchor = Path(directory)
            first = anchor / "00000000000000000001.receipt"
            second = anchor / "00000000000000000002.receipt"
            first.write_text("first", encoding="ascii")

            def compete(command, **kwargs):
                self.assertEqual(str(first), command[-2])
                Path(command[-1]).write_text("candidate", encoding="ascii")
                second.write_text("winner", encoding="ascii")

            run.side_effect = compete
            args = argparse.Namespace(anchor_directory=anchor, output=None, genesis=False,
                classpath="cp", source=anchor, journal="id", ring=anchor, kid="kid", key=anchor, previous=None)
            with self.assertRaises(FileExistsError):
                maintenance.checkpoint(args)
            self.assertEqual("winner", second.read_text(encoding="ascii"))
            self.assertEqual([], list(anchor.glob("*.pending")))

    def test_anchor_lock_refuses_a_second_writer_and_missing_receipt_is_detected(self):
        with tempfile.TemporaryDirectory() as directory:
            anchor = Path(directory)
            with maintenance.checkpoint_lock(anchor):
                with self.assertRaises(OSError), maintenance.checkpoint_lock(anchor):
                    self.fail("Concurrent writer acquired lock")
            (anchor / "00000000000000000002.receipt").touch()
            with self.assertRaises(ValueError):
                maintenance.anchor_head(anchor)
