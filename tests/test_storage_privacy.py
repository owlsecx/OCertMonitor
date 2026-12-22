"""Run with python -m unittest discover -s tests. No application imports."""
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class LocalStorageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        home = patch.object(Path, "home", return_value=self.root)
        home.start()
        self.addCleanup(home.stop)
        code = Path(__file__).resolve().parents[1] / "ocertmonitor" / "protected_json.py"
        storage = runpy.run_path(str(code))
        self.read = storage["read_private"]
        self.write = storage["write_private"]
        self.path = self.root / "settings.json"
        self.key = self.root / ".local/share/owlsec-private/ocertmonitor.key"
        self.data = {"private": {"text": "dummy-sensitive-value"}, "count": 2}

    def test_legacy_roundtrip(self):
        self.path.write_text(json.dumps(self.data), encoding="utf-8")
        self.assertEqual(self.read(self.path), self.data)
        self.write(self.path, self.data)
        self.assertNotIn("dummy-sensitive-value", self.path.read_text())
        self.assertEqual(self.read(self.path), self.data)
        for file in (self.path, self.key):
            self.assertEqual(file.stat().st_mode & 0o077, 0)

    def test_missing_key(self):
        self.write(self.path, self.data)
        old = self.path.read_bytes()
        self.key.unlink()
        with self.assertRaises(OSError):
            self.write(self.path, {})
        self.assertFalse(self.key.exists())
        self.assertEqual(self.path.read_bytes(), old)

    def test_corrupt_ciphertext(self):
        self.write(self.path, self.data)
        obj = json.loads(self.path.read_text())
        obj["_owl_ciphertext"] = "invalid"
        self.path.write_text(json.dumps(obj))
        with self.assertRaises(OSError):
            self.read(self.path)
        with self.assertRaises(OSError):
            self.write(self.path, {})
