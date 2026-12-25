# SPDX-License-Identifier: GPL-3.0-only
import copy
import unittest

import vgp2_roles as roles


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.audit, self.catalogs = copy.deepcopy(roles.snapshot())

    def check(self):
        return roles.review(self.audit, self.catalogs)

    def test_roles(self):
        result = self.check()
        self.assertFalse(result["admission"])
        for item in result["candidates"]:
            self.assertIn("NO_EMBEDDED", item["if_enrolled"])
            self.assertNotIn("app", item["roles"])
            if item["member"].endswith("v2rayN.exe"):
                self.assertEqual(item["roles"], [])
        self.assertEqual(len(result["candidates"]), 7)
        self.assertEqual(result["app"], "SEPARATE_EXE_REQUIRED")

    def test_snapshot_mismatch(self):
        for key, value in (("embedded", True), ("trust", "CACHE_OK"),
                           ("member", "wintun.dll"), ("size", 1), ("sha256", "0"*64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.setUp()
                self.audit[0]["files"][0][key] = value
                self.check()

    def test_catalog_or_duplicate(self):
        self.catalogs[0]["catalogs"] = ["unverified.cat"]
        with self.assertRaises(ValueError):
            self.check()
        self.setUp()
        self.audit.append(self.audit[0])
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_and_duplicate_member(self):
        files = self.audit[0]["files"]
        files.append(files[0])
        with self.assertRaises(ValueError):
            self.check()
        files.clear()
        with self.assertRaises(ValueError):
            self.check()

    def test_topologies(self):
        rows = self.check()["candidates"]
        self.assertEqual(sum("SIZE_LIMIT" in row["if_enrolled"] for row in rows), 1)
        for row in rows:
            if row["member"].endswith("xray.exe"):
                self.assertEqual(row["roles"], [
                    "single.carrier", "single.creator", "pair.carrier"])
            elif row["member"].endswith("sing-box.exe"):
                self.assertEqual(row["roles"], ["pair.creator"])
            else:
                self.assertTrue(row["member"].endswith("v2rayN.exe"))

    def test_size(self):
        self.assertNotIn("SIZE_LIMIT", roles.blockers(2**27))
        self.assertIn("SIZE_LIMIT", roles.blockers(2**27 + 1))


if __name__ == "__main__":
    unittest.main()
