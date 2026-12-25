# SPDX-License-Identifier: GPL-3.0-only
"""Synthetic report fixtures only. UDP transport is exercised by Rust tests."""
import tempfile
import unittest
from pathlib import Path
from dns_pair import check


class Pair(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=".")
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.token = "ab" * 16
        self.alt = "169.254.79.46"
        guest = "169.254.79.45"
        main = "169.254.184.77"
        ctx = f"base=401 token={self.token}"
        self.log = [f"READY ALT {ctx} local={self.alt}:53 guest={guest}"]
        for phase, mode in [(401, "open"), (403, "close")]:
            src = f"{guest}:{50000+phase}"
            self.write(mode, [f"ALT_CLIENT {ctx} mode={mode} local={src} peer={self.alt}:53 match=2/2 isolation=UNVERIFIED"])
            self.log.extend(f"ALT_RX id={phase} type={q} peer={src} unix_ms=99" for q in (1, 28))
        self.log.append(f"ALT {ctx} masks=3,0,3 repeats=0 late=false rejected=0 result=CALIBRATED isolation=UNVERIFIED")
        self.write("alt", self.log)
        self.vg = [f"BOUND {main}:49173 guest={guest} isolation=UNVERIFIED",
                   f"READY private UDP {main}:49173 remote={guest} phases=401,402,403 isolation=UNVERIFIED"]
        self.vg.extend(f"RX inner IPv{i} port={p} id={n} src=54321 unix_ms=99 reply_planned=true"
                       for n in (401,402,403) for i in (4,6) for p in (53,49174))
        self.vg.insert(3, f"OUTER peer={guest}:50000")
        self.vg.append("VG94 base=401 masks=f,f,f repeats=0 late=false rejected=0 result=DELIVERED isolation=UNVERIFIED")
        self.write("vg", self.vg)

    def write(self, name, lines):
        (self.folder / (name+".log")).write_text("\n".join(lines), encoding="ascii")

    def result(self):
        return check(self.folder, 401, self.token, self.alt)

    def test_missing_each_report(self):
        self.assertEqual(self.result(), "CORRELATED_ONLY")
        for path in list(self.folder.glob("*.log")):
            content = path.read_bytes()
            path.unlink()
            self.assertEqual(self.result(), "MISSING_REPORT")
            path.write_bytes(content)

    def test_interrupted_and_foreign(self):
        self.write("alt", self.log[:-1])
        self.assertEqual(self.result(), "NO_CONTROL")
        self.write("alt", [s.replace("50401", "50420") for s in self.log])
        self.assertEqual(self.result(), "NO_CONTROL")
        self.write("alt", self.log)
        self.assertEqual(check(self.folder,401,"cd"*16,self.alt), "BAD_CONTEXT")
        self.write("vg", self.vg[:-2]+self.vg[-1:])
        self.assertEqual(self.result(), "INCOMPLETE_PRIMARY")

    def test_positive_rx_survives_incomplete_reports(self):
        (self.folder / "vg.log").unlink()
        for index, result in [(3,"CROSS_DELIVERY"),(5,"LATE")]:
            self.write("alt", self.log[:index]+["ALT_RX id=402 type=1 peer=169.254.79.45:50505 unix_ms=100"])
            self.assertEqual(self.result(), result)


if __name__ == "__main__":
    unittest.main()
