"""Tests isolés du cloisonnement des processus et du journal opérateur."""
import io
import json
import os
import subprocess
import unittest
import uuid
from contextlib import redirect_stderr
from unittest.mock import patch

import manage


class OperatorTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {
            "TT_KEYSTORE_PASSWORD": "test-key-only",
            "TT_MIGRATION_PASSWORD": "test-db-only",
            "TT_APP_PASSWORD": "test-runtime-only",
            "PGPASSWORD": "test-previous",
            "PGSSLMODE": "verify-full",
            "PGP_PRIVATE_KEY": "unrelated",
            "JAVA_TOOL_OPTIONS": "unrelated",
            "PATH": "fixture",
        }, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

    def test_keytool_only_receives_its_credential(self):
        self.assertEqual(manage.child_environment(database=False),
                         {"PATH": "fixture", "TT_KEYSTORE_PASSWORD": "test-key-only"})

    def test_psql_keeps_tls_and_only_receives_migration_password(self):
        self.assertEqual(manage.child_environment(database=True),
                         {"PATH": "fixture", "PGSSLMODE": "verify-full", "PGPASSWORD": "test-db-only"})

    def test_missing_credentials_stop_before_launch(self):
        for database, name in [(True, "TT_MIGRATION_PASSWORD"), (False, "TT_KEYSTORE_PASSWORD")]:
            del os.environ[name]
            with self.assertRaises(KeyError):
                manage.child_environment(database=database)
            os.environ[name] = " "
            with self.assertRaises(ValueError):
                manage.child_environment(database=database)

    def test_operator_events_correlate_without_disclosing_credentials(self):
        kid = uuid.uuid4()
        for outcome in ("confirmed", "unconfirmed"):
            log = io.StringIO()
            with patch.object(subprocess, "run") as run, redirect_stderr(log):
                if outcome == "unconfirmed":
                    run.side_effect = subprocess.CalledProcessError(1, "psql")
                    with self.assertRaises(subprocess.CalledProcessError):
                        manage.database_call("revoke", "SELECT 1", kid=kid)
                else:
                    manage.database_call("revoke", "SELECT 1", kid=kid)
            events = [json.loads(line) for line in log.getvalue().splitlines()]
            self.assertEqual(["requested", outcome], [event["outcome"] for event in events])
            for event in events:
                self.assertEqual(str(kid), event["kid"])
                self.assertEqual("tupletrace-keys-" + event["correlation"], run.call_args.kwargs["env"]["PGAPPNAME"])
            for value in ("test-key-only", "test-db-only", "test-runtime-only"):
                self.assertNotIn(value, log.getvalue() + repr(run.call_args.args))
