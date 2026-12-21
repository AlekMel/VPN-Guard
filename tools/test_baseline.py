# SPDX-License-Identifier: GPL-3.0-only
from baseline import compare
import unittest


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(mode=m, observer=o, marker=m+"-"+o, seen=True,
                          drops=0, unknown=0, complete=True)
                     for m, obs in (("direct", ["host", "wifi", "ethernet", "dns", "site"]),
                                    ("vpn", ["host", "wifi", "ethernet", "tun", "entry",
                                             "exit", "dns", "site"])) for o in obs]

    def test_require_every_control(self):
        self.assertEqual(compare(self.rows), "REVIEW")
        for i in range(len(self.rows)):
            self.assertEqual(compare(self.rows[:i]+self.rows[i+1:]), "INCONCLUSIVE")

    def test_uncertain(self):
        for patch in ({"seen": False}, {"complete": False}, {"drops": 1},
                      {"unknown": 1}, {"drops": False}, {"marker": " "},
                      {"marker": self.rows[-1]["marker"]}):
            self.assertEqual(compare([self.rows[0] | patch]+self.rows[1:]), "INCONCLUSIVE")
        self.assertEqual(compare(self.rows+self.rows[:1]), "INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()
