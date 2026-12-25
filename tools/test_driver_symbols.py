# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic x64 native PE and MSF7. No driver, debugger or PDB on disk."""
from struct import pack, pack_into
import unittest

import driver_symbols as ds


def pair():
    guid = bytes(range(16))
    sys = bytearray(1024)
    sys[:2] = b"MZ"
    pack_into("<I", sys, 60, 128)
    pack_into("<4sHHI8xHH", sys, 128, b"PE\0\0", 0x8664, 1, 123, 240, 34)
    pack_into("<H", sys, 152, 0x20b)
    pack_into("<I", sys, 168, 4096)
    pack_into("<IIIH", sys, 208, 8192, 512, 42, 1)
    pack_into("<I", sys, 260, 16)
    pack_into("<II", sys, 312, 4096, 28)
    pack_into("<IIII12xI", sys, 400, 512, 4096, 512, 512, 0x60000020)
    cv = b"RSDS" + guid + pack("<I", 1) + b"hidden/path.pdb\0"
    pack_into("<IIII", sys, 524, 2, len(cv), 4128, 544)
    sys[544:544+len(cv)] = cv
    pdb = bytearray(9 * 512)
    pdb[:32] = ds.MSF
    pack_into("<6I", pdb, 32, 512, 1, 9, 44, 0, 3)
    pack_into("<I", pdb, 1536, 4)
    names = [b"DriverEntry", b"proof_worker6worker", b"image_verify10image_hash"]
    symbols = bytearray()
    pack_into("<II", pdb, 4096, 16, 12)
    for i, name in enumerate(names):
        pack_into("<I", pdb, 4096+44+4*i, len(symbols))
        record = pack("<HIIH", 0x110e, 2, i+1, 1) + name + b"\0"
        record += bytes(-(len(record)+2) % 4)
        symbols += pack("<H", len(record)) + record
    pack_into("<11I", pdb, 2048, 6, 0, 28, 0, 64, len(symbols), 56, 7, 5, 6, 8)
    pack_into("<III16s", pdb, 3584, 20000404, 123, 1, guid)
    pack_into("<III", pdb, 2560, 0xffffffff, 19990903, 1)
    pack_into("<H", pdb, 2576, 5)
    pack_into("<H", pdb, 2580, 4)
    pack_into("<H", pdb, 2618, 0x8664)
    pdb[3072:3072+len(symbols)] = symbols
    return sys, pdb


class Symbols(unittest.TestCase):
    def test_force_integrity_is_not_a_signature(self):
        sys, pdb = pair()
        self.assertFalse(ds.inspect(sys, pdb)["force_integrity"])
        sys = bytearray(sys)
        pack_into("<H", sys, 152 + 70, 0x0180)
        result = ds.inspect(bytes(sys), pdb)
        self.assertTrue(result["force_integrity"])
        self.assertFalse(result["certificate_table"])

    def test_pair_is_not_lab_acceptance(self):
        result = ds.inspect(*pair())
        self.assertEqual(result["pair"], "MATCH")
        self.assertEqual(result["t30"], "BLOCKED_ENV")
        self.assertEqual(result["dump"], "UNVERIFIED")
        self.assertNotIn("hidden", str(result))
        self.assertEqual(result["build"], "NOT_SUPPLIED")
        self.assertFalse(ds.diagnostic_inputs(result))
        self.assertEqual(result["symbol_rvas"]["proof_worker::worker"], 4098)

    def test_mismatch_and_corruption(self):
        for which, offset, value in [
            (0, 132, 0), (0, 220, 3), (0, 313, 0), (0, 536, 0),
            (0, 544, 0), (0, 548, 1), (0, 564, 2),
            (1, 32, 1), (1, 1536, 255), (1, 2076, 5), (1, 2080, 9),
            (1, 3596, 1), (1, 3592, 2), (1, 2568, 2), (1, 2618, 0),
            (1, 3072, 0), (1, 3086, 0), (1, 4140, 1), (1, 4144, 0),
        ]:
            with self.subTest(which=which, offset=offset):
                files = pair()
                files[which][offset] = value
                with self.assertRaises(ValueError):
                    ds.inspect(*files)

    def test_truncated(self):
        for i in range(2):
            for size in (0, 31, 63, 512, -1):
                files = list(pair())
                files[i] = files[i][:size]
                with self.assertRaises(ValueError):
                    ds.inspect(*files)

    def test_dump_and_build_are_independent(self):
        files = pair()
        report = ds.inspect(*files)
        record = {key: "x" for key in ds.VERSIONS}
        record["target"] = "x86_64-pc-windows-msvc"
        record.update({key: "a"*64 for key in ds.HASHES})
        for key in ("sys_sha256", "pdb_sha256"):
            record[key] = report[key]
        verified = ds.inspect(*files, record, report["id"])
        self.assertTrue(ds.diagnostic_inputs(verified))
        self.assertEqual(verified["t30"], "BLOCKED_ENV")
        self.assertFalse(ds.diagnostic_inputs(ds.inspect(*files, record)))
        self.assertFalse(ds.diagnostic_inputs(ds.inspect(*files, dump_id=report["id"])))
        self.assertFalse(ds.diagnostic_inputs(dict(verified, stripped=True)))
        with self.assertRaises(ValueError):
            ds.inspect(*files, dict(record, target="x86"))
        with self.assertRaises(ValueError):
            ds.inspect(*files, record, report["id"]+"1")
        record["sys_sha256"] = "b"*64
        with self.assertRaises(ValueError):
            ds.inspect(*files, record)
        with self.assertRaises(ValueError):
            ds.inspect(*files, {})

    def test_missing_worker_is_limited(self):
        sys, pdb = pair()
        pdb[pdb.index(b"proof_worker")] = 65
        self.assertEqual(ds.inspect(sys, pdb)["diagnostic"], "LIMITED")

    def test_decoy_and_ambiguous_codeview(self):
        sys, pdb = pair()
        # A detached RSDS marker is insufficient without a directory entry.
        pack_into("<I", sys, 524, 0)
        with self.assertRaisesRegex(ValueError, "AMBIGUOUS_CODEVIEW"):
            ds.inspect(sys, pdb)
        sys, pdb = pair()
        sys[600:640] = sys[544:584]
        pack_into("<II", sys, 532, 4184, 600)
        sys[540:568] = sys[512:540]
        pack_into("<I", sys, 316, 56)
        with self.assertRaisesRegex(ValueError, "AMBIGUOUS_CODEVIEW"):
            ds.inspect(sys, pdb)

    def test_duplicate_fields_rejected(self):
        with self.assertRaises(ValueError):
            ds.unique_fields([("sys_sha256", "a"), ("sys_sha256", "b")])


if __name__ == "__main__":
    unittest.main()
