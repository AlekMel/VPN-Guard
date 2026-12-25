# SPDX-License-Identifier: GPL-3.0-only
"""Offline VG94 fixture with real CNG signatures and Rust check-hold."""
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

if sys.platform == "win32":
    import dns_signed as d
    import test_dns_signed as signed


@unittest.skipUnless(sys.platform == "win32", "Windows CNG")
class Hold(unittest.TestCase):
    if sys.platform == "win32":
        write = signed.Signed.write
        report = signed.Signed.report

    def setUp(self):
        signed.Signed.setUp(self)
        self.hold = self.folder / "local.log"
        token = self.run_id
        prefix = (f"VG94 token={token} pid=4 luid=12 "
                  "guid=00112233-4455-6677-8899-aabbccddeeff index=3 ")
        self.lines = [f"RUN token={token}", prefix+"CREATE", prefix+"START", "READY VG94"]
        self.lines.extend(prefix+f"RX {family} port={port} id={phase}"
                          for phase in range(401, 404) for family in (4, 6)
                          for port in (53, 49174))
        self.lines.extend([prefix+"BEFORE_END", "ADAPTER_CLOSED success=true", prefix+"COMPLETE"])
        self.save(self.lines)
        self.series = self.folder / "series.log"
        self.records = [f"VG94 token={token} base=401 id={i} exit=0 match=4/4"
                        for i in range(401, 404)] + [f"COMPLETE token={token} base=401"]
        self.series.write_bytes(("\n".join(self.records)+"\n").encode("ascii"))

    def save(self, lines):
        self.hold.write_bytes(("\n".join(lines)+"\n").encode("ascii"))

    def review(self, code=0):
        return d.review(self.state, self.out, hold=(self.hold, code, self.series))

    def produce(self, middle="", stop=False):
        # Replace only the isolated guest preflight and the probe executable.
        script = d.Path(__file__).with_name("tun_series.ps1").read_text(encoding="ascii")
        tail = script.split("\nTest-PrivateGuest\n", 1)[1]
        params = script.split('$SeriesPath = ', 1)[0]
        stub = """
$Control=$Target=Join-Path $PSScriptRoot 'fixture.cmd'
$SeriesPath=Join-Path $PSScriptRoot 'series.log'
function Test-PrivateGuest { if ($args.Count) { throw 'unexpected args' } }
"""
        if stop:
            stub += "function Test-PrivateGuest { if ($codes.Count -eq 1) { throw 'stop' } }\n"
        ps = self.folder / "fixture.ps1"
        ps.write_text(params+stub+tail, encoding="ascii")
        cmd = self.folder / "fixture.cmd"
        cmd.write_text("""@echo off
if "%1"=="ready" exit /b 0
echo RUN token=%2
echo id=%4 192.0.2.2 port=53: Ok(true)
echo id=%4 192.0.2.2 port=49174: Ok(true)
echo id=%4 fd94::2 port=53: Ok(true)
echo id=%4 fd94::2 port=49174: Ok(true)
""" + middle + "\necho MATCH 4/4\nexit /b 0\n", encoding="ascii")
        self.series.unlink(missing_ok=True)
        shell = d.Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
        return subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-File",
                               str(ps.resolve()), "-Token", self.run_id, "-Base", "401",
                               "-ProbeSha256", "0"*64, "-Calibrate", "-Run", "-RecordCalibration"], capture_output=True, timeout=15)

    def test_producer_failures(self):
        for middle, stop in [('if "%4"=="402" (echo MATCH 4/4 & exit /b 7)', False),
                             ('if "%4"=="402" (echo MATCH 3/4 & exit /b 0)', False),
                             ("", True)]:
            run = self.produce(middle, stop)
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(d.series_matches(self.series, self.run_id, 401))
            if "exit /b 7" in middle:
                self.assertIn(b"id=402 exit=7", self.series.read_bytes())

        self.assertEqual(self.review(), "SERIES_REJECTED")

    def test_reject_series(self):
        rows = self.records
        for bad in [rows[:-1], rows[:1]+rows[2:], rows[::-1], rows+rows,
                    [r.replace(self.run_id, "cd"*16) for r in rows],
                    [r.replace("base=401", "base=402") for r in rows],
                    [r.replace("id=402", "id=403") for r in rows],
                    [r.replace("id=402 exit=0", "id=402 exit=1") for r in rows],
                    ["evil.exe"]+rows]:
            self.series.write_bytes(("\n".join(bad)+"\n").encode("ascii"))
            self.assertFalse(d.series_matches(self.series, self.run_id, 401))
        self.series.unlink()
        self.assertEqual(self.review(), "SERIES_REJECTED")
        with self.assertRaisesRegex(ValueError, "REPLAY"):
            self.review()

    def test_lost_ticket(self):
        self.state.with_name(self.run_id+".pending").unlink()
        with self.assertRaisesRegex(ValueError, "HISTORY_LOST"):
            self.review()

    def test_once(self):
        run = self.produce()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertTrue(d.series_matches(self.series, self.run_id, 401))
        if not d.CHECKER.is_file():
            self.skipTest("build tools/tun-check.exe first")
        argv = ["dns_signed.py", "review-hold", str(self.state), str(self.out), str(self.hold), "0", str(self.series)]
        with patch.object(sys, "argv", argv), patch("builtins.print") as output:
            self.assertEqual(d.main(), 0)
            output.assert_called_once_with("CORRELATED_WITH_HOLD_ONLY", "isolation=UNVERIFIED")
        with self.assertRaisesRegex(ValueError, "REPLAY"):
            self.review()
        with self.assertRaisesRegex(ValueError, "REPLAY"):
            d.review(self.state, self.out)

    def test_real_parser(self):
        if not d.CHECKER.is_file():
            self.skipTest("build tools/tun-check.exe first")
        lines = self.lines
        for bad in ([s.replace(self.run_id, "cd"*16) for s in lines],
                    [s.replace("id=402", "id=403") for s in lines],
                    lines[:8]+lines[12:], lines[:8]+lines[7:], lines[:-1],
                    [s.replace("success=true", "success=false") for s in lines]):
            self.save(bad)
            self.assertEqual(d.check_hold(self.hold, 0, self.run_id, 401), "HOLD_REJECTED")
        self.save(lines)
        self.assertEqual(d.check_hold(self.hold, 0, self.run_id, 402), "HOLD_REJECTED")
        self.save(lines[:-1])
        self.assertEqual(self.review(), "HOLD_REJECTED")
        self.save(lines)
        with self.assertRaisesRegex(ValueError, "REPLAY"):
            self.review()

    def test_untrusted_text_never_selects_executable(self):
        self.hold.write_bytes(b"bad.exe --run fake\n")
        with patch.object(d, "CHECKER", d.Path(__file__).resolve()) as checker, \
                patch.object(d.subprocess, "run") as run:
            run.return_value = d.subprocess.CompletedProcess([], 0, b"LOCAL_SERIES\n", b"")
            self.assertEqual(self.review(), "HOLD_REJECTED")
            self.assertEqual(run.call_args.args[0],
                             [str(checker), "--run", self.run_id, "check-hold", "401"])
            self.assertEqual(run.call_args.kwargs["input"], self.hold.read_bytes())

    def test_owner_failure(self):
        self.assertEqual(self.review(1), "HOLD_EXIT")

    def test_missing_checker(self):
        with patch.object(d, "CHECKER", self.folder/"absent.exe"):
            self.assertEqual(self.review(), "HOLD_UNAVAILABLE")

    def test_external_failures(self):
        with patch.object(d.subprocess, "run") as run:
            (self.out/"vg.sig").unlink()
            with self.assertRaisesRegex(ValueError, "INCOMPLETE_OR_EXTRA"):
                self.review()
            self.report("vg", token="cd"*16)
            with self.assertRaisesRegex(ValueError, "VerifySignature"):
                self.review()
            self.report("vg", key=self.keys[1])
            with self.assertRaisesRegex(ValueError, "VerifySignature"):
                self.review()
            self.report("vg", code=1)
            with self.assertRaisesRegex(ValueError, "SOURCE_EXIT"):
                self.review()
            self.write("vg", [s for s in self.vg if "id=402 " not in s])
            self.report("vg")
            self.assertEqual(self.review(), "INCOMPLETE_PRIMARY")
            run.assert_not_called()

    def test_cross_delivery_survives_bad_local(self):
        self.series.unlink()
        self.hold.unlink()
        self.write("alt", self.log[:3]+["ALT_RX id=402 type=1 peer=169.254.79.45:50505 unix_ms=99"])
        self.report("alt", code=1)
        self.assertEqual(self.review(1), "CROSS_DELIVERY")


if __name__ == "__main__":
    unittest.main()
