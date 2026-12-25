# SPDX-License-Identifier: GPL-3.0-only
"""Cross-language compatibility with the native WinPE source, on Windows."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

if sys.platform == "win32":
    import dns_signed as d


@unittest.skipUnless(sys.platform == "win32", "requires Windows CNG")
class Native(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(dir=".")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name).resolve()
        source = Path(__file__).resolve().with_name("dns_source.rs")
        cls.exe = cls.root / "source.exe"
        tests = cls.root / "vectors.exe"
        common = ["rustc", "--edition", "2024", "-D", "warnings", str(source)]
        subprocess.run([*common, "-C", "target-feature=+crt-static", "-o", cls.exe], check=True)
        subprocess.run([*common, "--test", "-o", tests], check=True)
        text = subprocess.check_output(
            [tests, "--exact", "tests::vectors", "--nocapture"], text=True, timeout=15)
        cls.pins = [line.split()[1] for line in text.splitlines() if line.startswith("PIN ")]
        cls.data = {}
        for line in text.splitlines():
            if line.startswith("VECTOR "):
                _, role, raw = line.split()
                cls.data[role] = bytes.fromhex(raw)

    def test_interop(self):
        state = self.root / "state.json"
        out = self.root / "reports"
        out.mkdir()
        self.assertEqual(len(set(self.pins)), 3)
        self.assertEqual(set(self.data), set(d.ROLES))
        with patch.object(d.secrets, "token_hex", return_value="ab"*16), patch.object(d, "now", return_value=1000):
            d.initialize(state, 401, "169.254.79.46", self.pins)
        for role, data in self.data.items():
            (out / (role + ".sig")).write_bytes(data)
        with patch.object(d, "now", return_value=2000):
            self.assertEqual(d.review(state, out), "CORRELATED_ONLY")
            with self.assertRaisesRegex(ValueError, "REPLAY"):
                d.review(state, out)

    def test_owner_role_and_nonce(self):
        for role, token, pin in [("alt", "ab"*16, self.pins[0]),
                                 ("vg", "ab"*16, self.pins[1]),
                                 ("vg", "cd"*16, self.pins[0])]:
            with self.assertRaisesRegex(ValueError, "VerifySignature"):
                d.inspect_report(self.data["vg"], role, token, 401, "169.254.79.46", pin, 1000, 2000)

    def test_components_and_interlock(self):
        subprocess.run([self.exe, "check"], check=True, timeout=10)
        # No marker or lab networking in this temporary directory.
        for role in ["vg", "guest", "alt", "other"]:
            proc = subprocess.run([self.exe, role, self.root, "401", "169.254.79.46"],
                                  input=b"", capture_output=True, timeout=10)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"")


if __name__ == "__main__":
    unittest.main()
