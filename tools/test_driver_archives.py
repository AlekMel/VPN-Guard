"""An archive is usable only under its exact lock name and checksum."""
# SPDX-License-Identifier: GPL-3.0-only
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from driver_archives import inspect_archives, registry_pins


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.name = "sample-1.0.0.crate"
        self.path = self.root / self.name
        self.pins = {self.name: sha256(b"fixture").hexdigest()}

    def test_exact_bytes(self):
        self.path.write_bytes(b"fixture")
        self.assertEqual(inspect_archives(self.root, self.pins), {})
        self.path.write_bytes(b"changed")
        self.assertEqual(inspect_archives(self.root, self.pins), {self.name: "checksum"})

    def test_no_fallback_to_other_version_or_nested_path(self):
        (self.root / "sample-2.0.0.crate").write_bytes(b"fixture")
        (self.root / "nested").mkdir()
        (self.root / "nested" / self.name).write_bytes(b"fixture")
        self.assertEqual(inspect_archives(self.root, self.pins), {self.name: "missing"})

    def test_directory_is_not_an_archive(self):
        self.path.mkdir()
        self.assertEqual(inspect_archives(self.root, self.pins), {self.name: "unsafe"})

    def test_substituted_lock_rejected_before_parsing(self):
        with self.assertRaisesRegex(ValueError, "unexpected driver lock"):
            registry_pins(b"malformed")

    def test_pinned_inventory(self):
        lock = Path(__file__).resolve().parents[1] / "third_party/portmaster/windows_kext/driver/Cargo.lock"
        if not lock.is_file():
            self.skipTest("local starter snapshot required")
        pins = registry_pins(lock.read_bytes())
        self.assertEqual(len(pins), 31)
        self.assertIn("num-derive-0.4.2.crate", pins)
        self.assertNotIn("windows-sys-0.52.0.crate", pins)
        self.assertEqual(len(inspect_archives(self.root, pins)), 31)


if __name__ == "__main__":
    unittest.main()
