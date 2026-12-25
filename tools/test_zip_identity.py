# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import io
import struct
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

import zip_identity as zi


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Comparison(unittest.TestCase):
    member = "bin/xray.exe"
    data = b"fixture only" * 100

    def archive(self, *others, data=None, method=zipfile.ZIP_DEFLATED):
        buf = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(buf, "w", method) as z:
            warnings.simplefilter("ignore", UserWarning)
            for name in (self.member, *others):
                z.writestr(name, self.data if data is None else data)
        return buf.getvalue()

    def compare(self, blob, local=None, pin=None, **change):
        record = dict(url="fixture", release="1.0", size=len(blob), sha256=sha(blob),
                      member=self.member, length=len(self.data), image=sha(self.data),
                      role="carrier_candidate", version=None, version_source="unknown")
        record.update(change)
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            archive = Path(tmp, "input.zip")
            image = Path(tmp, "renamed.exe")
            archive.write_bytes(blob)
            image.write_bytes(self.data if local is None else local)
            with patch.object(zi, "inventory", return_value=[record]):
                return zi.check(archive, image, self.member, pin or sha(blob))

    def test_exact_bytes_do_not_authenticate_publisher(self):
        for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
            result = self.compare(self.archive(method=method))
            self.assertTrue(result["bytes_equal"])
            self.assertFalse(result["publisher_verified"])
            self.assertFalse(result["release_signature_verified"])
            self.assertIsNone(result["version"])
            self.assertEqual(result["local_name"], "renamed.exe")
            self.assertEqual(result["local_sha256"], sha(self.data))

    def test_substitutions(self):
        blob = self.archive()
        for change in (dict(pin="0"*64), dict(pin="invalid"), dict(image="f"*64),
                       dict(member="xray.exe"), dict(size=len(blob)+1)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.compare(blob, **change)
        with self.assertRaises(ValueError):
            self.compare(blob+b"x", pin=sha(blob))
        for local in (b"other", self.data[:-1]+b"!", self.data+b"x"):
            self.assertFalse(self.compare(blob, local)["bytes_equal"])

    def test_duplicate_and_ambiguous_names(self):
        for name in (self.member, "BIN/XRAY.EXE", "other/xray.exe", "bin/../xray.exe",
                     "bin//xray.exe", "bin/./Xray.exe", "bin/xray.exe.", "bin/xray.exe ",
                     "bin/xray.exe:alt", "bin\\xray.exe", "/root", "C:/bad", "bin", "NUL.txt"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.compare(self.archive(name))
        link = zipfile.ZipInfo("link")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        with self.assertRaises(ValueError):
            self.compare(self.archive(link))

    def test_limit_and_forged_lengths(self):
        with patch.object(zi, "MAX_IMAGE", len(self.data)-1), self.assertRaises(ValueError):
            self.compare(self.archive())
        with patch.object(zi, "MAX_ENTRIES", 1), self.assertRaises(ValueError):
            self.compare(self.archive("second"))
        blob = bytearray(self.archive(data=self.data+b"extra"))
        cd = blob.index(b"PK\x01\x02")
        for pos, crc in [(22,14), (cd+24,cd+16)]:
            struct.pack_into("<I",blob,pos,len(self.data))
            struct.pack_into("<I",blob,crc,zipfile.crc32(self.data))
        with self.assertRaises(ValueError):
            self.compare(blob)

    def test_local_header_disagrees(self):
        for pos in (8, 14, 18, 22, 30):
            data = bytearray(self.archive())
            data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises((ValueError, zipfile.BadZipFile)):
                self.compare(data)

    def test_multi_chunk_streams_and_corruption(self):
        self.data = bytes(range(256)) * 2048
        for method in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED):
            blob = self.archive(method=method)
            self.assertTrue(self.compare(blob)["bytes_equal"])
        changed = bytearray(blob)
        changed[100] ^= 1
        with self.assertRaisesRegex(ValueError, "BAD_MEMBER"):
            self.compare(changed)
        mismatch = self.compare(blob, b"tampered")
        self.assertEqual(mismatch["role"], "unknown")
        self.assertIsNone(mismatch["version"])

    def test_unsupported_and_truncated(self):
        with self.assertRaises(ValueError):
            self.compare(self.archive()[:-5])
        with self.assertRaisesRegex(ValueError, "UNSUPPORTED_COMPRESSION"):
            self.compare(self.archive(method=zipfile.ZIP_BZIP2))
        with patch.object(zi, "MAX_ZIP", 60), self.assertRaises(ValueError):
            self.compare(self.archive())

    def test_audit_versions(self):
        rows = zi.inventory()
        self.assertEqual(len(rows), 7)
        for row in rows:
            if row["member"].endswith("xray.exe") and "2dust" in row["url"]:
                self.assertIsNone(row["version"])
            if row["member"].endswith("sing-box.exe"):
                self.assertEqual(row["version"], "1.14.3")
        with self.assertRaises(ValueError):
            zi.check(Path("not-a-zip"),Path("bad.exe"),"other.exe","g"*64)


if __name__ == "__main__":
    unittest.main()
