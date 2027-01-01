"""Exercise the documented inventory query without PostgreSQL or dataset files."""
from pathlib import Path
import re
import sqlite3
import unittest
from uuid import UUID


class InventoryTests(unittest.TestCase):
    def setUp(self):
        guide = Path(__file__).resolve().parents[1] / "datasets" / "README.md"
        section = guide.read_text(encoding="utf-8").split("## Inventaire en lecture seule", 1)[1]
        query = section.split("```sql\n", 1)[1].split("```", 1)[0]
        example = "VALUES ('00000000-0000-0000-0000-000000000000.ttseg', FALSE)"
        self.assertIn(example, query)
        self.query = query.replace(example, "SELECT nom, reconcilie FROM fixture")
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.create_function("regexp_like", 2, lambda name, pattern: bool(re.fullmatch(pattern, name)))
        self.db.executescript("""
            ATTACH DATABASE ':memory:' AS tt;
            CREATE TABLE tt.dataset_version(storage_ref TEXT, kind TEXT);
            CREATE TABLE tt.distribution(id INTEGER, state TEXT);
            CREATE TABLE tt.distribution_copy(storage_ref TEXT, distribution_id INTEGER);
            CREATE TABLE fixture(nom TEXT, reconcilie BOOLEAN);
        """)
        self.name = f"{UUID(int=1)}.ttseg"

    def classify(self, name, reconciled=False):
        self.db.execute("INSERT INTO fixture VALUES (?, ?)", (name, reconciled))
        self.db.execute("PRAGMA query_only = ON")
        return self.db.execute(self.query).fetchall()

    def test_c2_t01_original(self):
        self.db.execute("INSERT INTO tt.dataset_version VALUES (?, 'ORIGINAL')", (self.name,))
        self.assertEqual(self.classify(self.name), [(self.name, "ORIGINAL")])

    def test_c2_t02_protected(self):
        self.db.execute("INSERT INTO tt.dataset_version VALUES (?, 'PROTECTED')", (self.name,))
        self.assertEqual(self.classify(self.name), [(self.name, "PROTECTED")])

    def test_c2_t03_distributed(self):
        self.db.execute("INSERT INTO tt.distribution VALUES (1, 'VALIDATED')")
        self.db.execute("INSERT INTO tt.distribution_copy VALUES (?, 1)", (self.name,))
        self.assertEqual(self.classify(self.name, True), [(self.name, "COPY")])

    def test_c2_t04_revoked(self):
        self.db.execute("INSERT INTO tt.distribution VALUES (1, 'REVOKED')")
        self.db.execute("INSERT INTO tt.distribution_copy VALUES (?, 1)", (self.name,))
        self.assertEqual(self.classify(self.name, True), [(self.name, "COPY")])

    def test_c2_t05_recent_temporary(self):
        temp = f".import-{UUID(int=2)}.tmp"
        self.assertEqual(self.classify(temp), [(temp, "TEMPORAIRE")])

    def test_c2_t06_unknown_outcome(self):
        self.assertEqual(self.classify(self.name), [(self.name, "A_CONSERVER")])

    def test_c2_t07_confirmed_orphan(self):
        self.assertEqual(self.classify(self.name, True), [(self.name, "ORPHELIN")])

    def test_c2_t08_unavailable_database(self):
        self.db.execute("DETACH DATABASE tt")
        with self.assertRaises(sqlite3.OperationalError):
            self.classify(self.name, True)

    def test_unexpected_name_and_missing_copy(self):
        self.db.execute("INSERT INTO tt.distribution_copy VALUES (?, 1)", (self.name,))
        self.assertCountEqual(self.classify("unknown.ttseg", True),
                              [("unknown.ttseg", "A_CONSERVER"), (self.name, "MANQUANT")])
