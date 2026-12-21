# SPDX-License-Identifier: GPL-3.0-only
from reports import verdict, checksum, main
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest, contextlib, io, json


class ReportTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        evidence = self.folder / "sample"
        evidence.write_bytes(b"synthetic test only")
        self.r = dict(case_id="T01", run_id="sim", configuration="unit", windows_build="unit",
                      components=dict.fromkeys(("guard", "v2rayN", "core", "tun", "browser"), "test"),
                      build_sha256="1"*64, policy_sha256="2"*64, topology="lab",
                      expected=["D"], observed=["D"], start_utc="2026-01-01T10:00:00Z",
                      end_utc="2026-01-01T10:01:00Z", forbidden_packets=0,
                      unclassified_flows=0, observer_drops=0, observer_complete=True,
                      positive_control=True, scenario_ok=True, iterations=1, power_cycles=0,
                      artifacts=[dict(file="sample", sha256=checksum(evidence))], verdict="PASS")

    def test_structure(self):
        self.assertEqual(verdict(self.r, self.folder), "PASS")

    def test_failure_dominates_missing_data(self):
        for changes in (dict(forbidden_packets=1), dict(positive_control=False), dict(scenario_ok=False)):
            self.assertEqual(verdict(self.r | changes | dict(observer_drops=1), self.folder), "FAIL")

    def test_incomplete(self):
        for changes in (dict(observer_drops=1), dict(unclassified_flows=1), dict(observer_complete=False),
                        dict(artifacts=[]), dict(forbidden_packets=False), dict(case_id="T28"),
                        dict(case_id="T10", iterations=99), dict(case_id="T14", iterations=100)):
            self.assertEqual(verdict(self.r | changes, self.folder), "INCONCLUSIVE")

    def test_tampered(self):
        (self.folder/"sample").write_bytes(b"changed")
        self.assertEqual(verdict(self.r, self.folder), "INCONCLUSIVE")

    def test_batch(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(self.folder), 1)
            for i in range(1, 35):
                name = f"T{i:02}"
                r = self.r | dict(case_id=name, iterations=100, power_cycles=10, end_utc="2026-01-02T10:01:00Z")
                (self.folder/(name+".json")).write_text(json.dumps(r))
            self.assertEqual(main(self.folder), 0)
            (self.folder/"T01.json").write_text(json.dumps(self.r | dict(configuration="other")))
            self.assertEqual(main(self.folder), 1)


if __name__ == "__main__":
    unittest.main()
