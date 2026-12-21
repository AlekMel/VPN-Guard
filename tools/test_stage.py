"""Verify exact pre-build contents without running Cargo or reading user settings."""
# SPDX-License-Identifier: GPL-3.0-only
import hashlib
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from stage import baseline, check_parents, local_mode, main, prepare, verify_stage


class StageTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.paths = ["LICENSE", "windows_kext/driver/Cargo.lock",
                      "windows_kext/driver/.cargo/config.toml"]
        self.pins = {}
        for name in self.paths:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            self.pins[name] = hashlib.sha256(name.encode()).hexdigest()

    def test_external_build_settings(self):
        for name in (".cargo/config", ".cargo/config.toml", "Cargo.toml",
                     "Directory.Build.props", "Directory.Build.targets",
                     "Directory.Solution.props", "Directory.Solution.targets",
                     "Directory.Build.rsp"):
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
                with self.assertRaises(ValueError):
                    check_parents([self.root])
                path.unlink()
        check_parents([self.root])

    def test_ancestor_read_error(self):
        with patch.object(Path, "lstat", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                check_parents([self.root])

    def test_unsafe_external_cargo_dir(self):
        (self.root / ".cargo").write_bytes(b"not a directory")
        with self.assertRaises(ValueError):
            check_parents([self.root])

    def test_cli_rejects_grandparent_before_leaving_fixture(self):
        dest = self.root / "media" / "copy"
        dest.mkdir(parents=True)
        for name in self.paths:
            path = dest / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
        (self.root / "Directory.Build.props").write_bytes(b"fixture")
        with patch("stage.baseline", return_value=self.pins), patch(
                "sys.argv", ["stage.py", "--verify", "--check-parents", str(dest)]):
            with self.assertRaisesRegex(ValueError, "external build input"):
                main()
        self.assertEqual(verify_stage(dest, self.pins), 3)

    def test_published_inventory(self):
        pins = baseline()
        self.assertEqual(len(pins), 92)
        self.assertTrue(set(self.paths) <= pins.keys())
        self.assertIn("windows_kext/kextinterface/version.txt", pins)
        self.assertNotIn("windows_kext/c_helper/x64/c_helper.lib", pins)

    def test_clean_copy(self):
        self.assertEqual(verify_stage(self.root, self.pins), 3)

    def test_existing_directory_untouched(self):
        with self.assertRaises((FileExistsError, ValueError)):
            prepare(self.root, self.pins)
        self.assertEqual(verify_stage(self.root, self.pins), 3)

    def test_reparse_or_offline_before_open(self):
        for flag in (stat.FILE_ATTRIBUTE_REPARSE_POINT, stat.FILE_ATTRIBUTE_OFFLINE):
            info = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=flag)
            with patch.object(Path, "lstat", return_value=info), self.assertRaises(ValueError):
                local_mode(self.root / "LICENSE")

    def test_manifest_substitution(self):
        with patch.object(Path, "read_bytes", return_value=b'{"files":[]}'):
            with self.assertRaisesRegex(ValueError, "unexpected source manifest"):
                baseline()

    def test_missing_and_modified(self):
        for name in self.paths:
            with self.subTest(name=name):
                path = self.root / name
                path.unlink()
                with self.assertRaises(ValueError):
                    verify_stage(self.root, self.pins)
                path.write_bytes(b"x" * len(name))
                with self.assertRaises(ValueError):
                    verify_stage(self.root, self.pins)
                path.write_bytes(name.encode())

    def test_untracked_inputs(self):
        for name in ("windows_kext/c_helper/x64/c_helper.lib",
                     "windows_kext/driver/.cargo/config", "Directory.Build.props"):
            with self.subTest(name=name):
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"fixture")
                with self.assertRaises(ValueError):
                    verify_stage(self.root, self.pins)
                path.unlink()

    def test_link_in_place_of_file(self):
        path = self.root / "LICENSE"
        path.unlink()
        try:
            path.symlink_to(self.root / self.paths[1])
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.pins["LICENSE"] = self.pins[self.paths[1]]
        with self.assertRaises(ValueError):
            verify_stage(self.root, self.pins)


if __name__ == "__main__":
    unittest.main()
