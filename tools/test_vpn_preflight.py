# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic files only. No VM, network or system calls to configure the lab."""
import json
from pathlib import Path
import tempfile
import unittest

from baseline import EXPECTED
from reports import checksum
from vpn_preflight import check_series


class Preflight(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.series = self.root / "trial"
        self.series.mkdir()
        self.plan = dict(run_id="trial", windows_build="fixture", configuration="fixture",
                         topology="two-uplink", build_sha256="a"*64, policy_sha256="b"*64,
                         components={k: "fixture" for k in ("guard", "v2rayN", "core", "tun", "browser")},
                         evidence={})
        self.controls = dict(run_id='trial')
        for family in ("ipv4", "ipv6"):
            self.controls[family] = [
                dict(mode=m, observer=o, marker=f"{family}-{m}-{o}", seen=True, complete=True,
                     drops=0, unknown=0, **(dict(resolver=m, answer=m) if o == "dns" else {}))
                for m, o in sorted(EXPECTED)]
        for label in ("isolation", "restore", "console", "calibration", "physical", "before_boot"):
            path = self.series / (label + ".txt")
            path.write_text(label, encoding="utf-8")
            self.plan["evidence"][label] = dict(file=path.name, sha256=checksum(path))

    def result(self):
        calibration = self.series / "calibration.txt"
        calibration.write_text(json.dumps(self.controls), encoding="utf-8")
        if isinstance(self.plan, dict) and isinstance(self.plan.get("evidence"), dict):
            self.plan["evidence"]["calibration"]["sha256"] = checksum(calibration)
        (self.series / "preflight.json").write_text(json.dumps(self.plan), encoding="utf-8")
        return check_series(self.root, "trial")

    def test_review_only_and_physical_limit(self):
        self.assertEqual(self.result(), [])
        for label in ("physical", "before_boot"):
            item = self.plan["evidence"].pop(label)
            self.assertEqual(self.result(), ["T14/" + label])
            self.plan["evidence"][label] = item

    def test_each_control_and_observer_loss(self):
        for family in ("ipv4", "ipv6"):
            rows = self.controls[family]
            for i in range(len(rows)):
                row = rows.pop(i)
                self.assertTrue(self.result())
                rows.insert(i, row)
            for value in (1, False, None):
                rows[0]["drops"] = value
                self.assertTrue(self.result())
            rows[0]["drops"] = 0

    def test_dns_paths_and_answers_must_be_distinguishable(self):
        for family in ("ipv4", "ipv6"):
            rows = self.controls[family]
            a, b = [r for r in rows if r["observer"] == "dns"]
            for field in ("resolver", "answer"):
                old = b[field]
                b[field] = a[field]
                self.assertTrue(self.result())
                b[field] = old

    def test_no_reused_marker_or_series(self):
        controls = self.controls
        controls["ipv6"][0]["marker"] = controls["ipv4"][0]["marker"]
        self.assertTrue(self.result())
        self.plan["run_id"] = "other"
        controls["ipv6"][0]["marker"] = "unique"
        self.assertTrue(self.result())

    def test_missing_modified_or_escaping_evidence(self):
        path = self.series / "restore.txt"
        path.write_text("changed", encoding="utf-8")
        self.assertTrue(self.result())
        path.unlink()
        self.assertTrue(self.result())
        for name in ("../outside", "//host/share", "C:/outside", "preflight.json"):
            self.plan["evidence"]["restore"]["file"] = name
            self.assertTrue(self.result())

    def test_calibration_bound_to_series_and_hash(self):
        self.controls["run_id"] = "other"
        self.assertIn("calibration/run_id", self.result())
        self.controls["run_id"] = "trial"
        self.assertEqual(self.result(), [])
        (self.series / "calibration.txt").write_text("{}", encoding="utf-8")
        self.assertIn("evidence/calibration", check_series(self.root, "trial"))

    def test_bad_input_and_duplicate_fields(self):
        for name in ("../trial", "//host/share", "unknown", "trial"):
            self.assertTrue(check_series(self.root, name))
        (self.series / "preflight.json").write_text('{"a":1,"a":2}', encoding="utf-8")
        self.assertTrue(check_series(self.root, "trial"))
        for bad in (None, [], {"controls": [1]}, {"evidence": False}):
            self.plan = bad
            self.assertTrue(self.result())


if __name__ == "__main__":
    unittest.main()
