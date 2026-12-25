# SPDX-License-Identifier: GPL-3.0-only
import io
import os
import tempfile
from types import SimpleNamespace
import struct
import unittest
from unittest.mock import patch
import vpn_components as v


class Components(unittest.TestCase):
    def test_scope_before_io(self):
        for path in (r"C:\Users\someone\bin", r"\\server\share", r"C:\Program Files\..\Users",
                     r"C:\Program Files\AppData\vpn", r"C:\ProgramData\x:stream",
                     r"D:\Tools", r"C:\Private", r"\\?\C:\Users\bin"):
            self.assertFalse(v.in_scope(path))
        self.assertTrue(v.in_scope(r"C:\Program Files\v2rayN\bin"))

    def test_unsafe_names_never_reach_filesystem(self):
        with patch.object(v.os, "lstat", side_effect=AssertionError):
            for path in (r"C:\Users\someone\xray.exe", r"\\server\share\sing-box.exe",
                         r"C:\vg-lab\client\settings.json", r"C:\Program Files\xray.exe:stream"):
                self.assertIsNone(v.inspect(path))

    def test_profile_path_is_stricter_than_inventory(self):
        for path in (r"C:\vg-lab\client\sing-box.exe", r"C:\Program Files (x86)\xray.exe",
                     r"C:\Program Files\x!\xray.exe", r"C:\Program Files\x\wintun.dll"):
            self.assertFalse(v.profile_path(path))
        self.assertTrue(v.profile_path(r"C:\Program Files\v2rayN\bin\xray.exe"))

    def test_certificate_table_is_not_trust(self):
        b = bytearray(512)
        b[:2] = b"MZ"
        struct.pack_into("<I", b, 60, 128)
        b[128:132] = b"PE\0\0"
        struct.pack_into("<H", b, 132, 0x8664)
        struct.pack_into("<H", b, 148, 240)
        struct.pack_into("<H", b, 152, 0x20b)
        struct.pack_into("<I", b, 152+108, 16)
        self.assertEqual(v.pe(io.BytesIO(b), len(b)), ("x64", False))
        struct.pack_into("<II", b, 152+144, 480, 32)
        self.assertEqual(v.pe(io.BytesIO(b), len(b)), ("x64", True))
        with self.assertRaises(ValueError):
            v.pe(io.BytesIO(b), 495)

    def test_borrowed_handle_may_move(self):
        def simulate_provider(path, stream):
            os.lseek(stream.fileno(), 9000, os.SEEK_SET)
            return "CACHE_OK"

        data = b"fixture" * 2048
        with tempfile.TemporaryFile(dir=".") as f:
            f.write(data)
            f.flush()
            meta = SimpleNamespace(st_file_attributes=0, **{
                k: getattr(os.fstat(f.fileno()), k)
                for k in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_mode")})
            real_open = open
            def fixture_open(path, mode, buffering=-1):
                return real_open(os.dup(f.fileno()), mode, buffering=buffering)
            def fixture_pe(stream, size):
                stream.seek(0)
                stream.read(10)
                return "x64", True
            with (patch.object(v.os, "lstat", return_value=meta),
                  patch("builtins.open", fixture_open),
                  patch.object(v, "version", return_value=None),
                  patch.object(v, "pe", fixture_pe),
                  patch.object(v, "offline", simulate_provider),
                  patch.object(v, "VG94_DLL", v.hashlib.sha256(data).hexdigest())):
                self.assertTrue(v.inspect(v.LAB + r"\wintun.dll")["vg94_dll_match"])

    def test_role_is_not_authorization(self):
        def row(name, **changes):
            return dict(dict(name=name, path_ok=True, size_ok=True,
                             trust="CACHE_OK", machine="x64", embedded=True), **changes)
        for core in [row("sing-box.exe", embedded=False), row("xray.exe", trust="UNKNOWN"),
                     row("xray.exe", path_ok=False), row("wintun.dll"), row("xray.exe", size_ok=False)]:
            self.assertIn("NO_CORE_CANDIDATE", v.blockers([row("v2rayN.exe"), core]))
        self.assertIn("NO_CONTROLLER", v.blockers([row("xray.exe")]))
        self.assertIn("LIVE_EVIDENCE_REQUIRED", v.blockers([row("v2rayN.exe"),row("xray.exe")]))


if __name__ == "__main__":
    unittest.main()
