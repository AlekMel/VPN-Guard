# SPDX-License-Identifier: GPL-3.0-only
"""Windows CNG on synthetic logs. No persistent private keys."""
import sys
import unittest
from unittest.mock import patch
import test_dns_pair
if sys.platform == "win32":
    import dns_signed as d


@unittest.skipUnless(sys.platform == "win32", "Windows CNG")
class Signed(unittest.TestCase):
    write = test_dns_pair.Pair.write

    def setUp(self):
        test_dns_pair.Pair.setUp(self)
        self.out = self.folder / "reports"
        self.out.mkdir()
        self.state = self.folder / "challenge"
        self.keys = [self.enterContext(d.Key()) for _ in range(3)]
        self.pins = [k.pin for k in self.keys]
        with patch.object(d, "now", return_value=1000):
            self.run_id = d.initialize(self.state, 401, self.alt, self.pins)
        self.enterContext(patch.object(d, "now", return_value=2000))
        for role in d.ROLES:
            self.report(role)

    def report(self, role, key=None, token=None, time=None, event=None, extra="", code=0):
        token = token or self.run_id
        text = (self.folder / (role+".log")).read_text(encoding="ascii").replace(self.token, token)
        if role == "alt":
            text = text.replace("ms=99", "ms=1150", 2).replace("ms=99", "ms=1650")
        text = text.replace("ms=99", "ms=" + str(event or 1400))
        log = f"RUN token={token}\n{text}\n{extra}".encode()
        key = key or self.keys[min(2, d.ROLES.index(role))]
        start, stop = time or {"open": (1100,1200), "close": (1600,1700)}.get(role, (1010,1900))
        data = d.envelope(key, role, token, 401, self.alt, start, stop, code, log)
        (self.out / (role+".sig")).write_bytes(data)

    def test_no_downgrade_and_changed_header(self):
        for log, error in [(b"legacy\n", "BAD_MARKER"),
                           (b"RUN token=" + self.run_id.encode() + b"\n", "MIXED_RUN")]:
            base = 402 if error == "MIXED_RUN" else 401
            data = d.envelope(self.keys[0], "vg", self.run_id, base, self.alt, 1100, 1200, 0, log)
            (self.out / "vg.sig").write_bytes(data)
            with self.assertRaisesRegex(ValueError, error):
                d.review(self.state, self.out)

    def test_lost_history_before_and_after_review(self):
        ticket = self.state.with_name(self.run_id + ".pending")
        original = ticket.read_bytes()
        ticket.unlink()
        with self.assertRaisesRegex(ValueError, "HISTORY_LOST"):
            d.review(self.state, self.out)
        ticket.write_bytes(b"corrupt")
        with self.assertRaisesRegex(ValueError, "HISTORY_LOST"):
            d.review(self.state, self.out)
        ticket.write_bytes(original)
        self.assertEqual(d.review(self.state, self.out), "CORRELATED_ONLY")
        self.state.with_name(self.run_id + ".used").unlink()
        with self.assertRaisesRegex(ValueError, "HISTORY_LOST"):
            d.review(self.state, self.out)

    def test_once_only(self):
        self.assertEqual(d.review(self.state, self.out), "CORRELATED_ONLY")
        with self.assertRaisesRegex(ValueError, "REPLAY"):
            d.review(self.state, self.out)

    def test_wrong_owner_nonce_or_signature(self):
        with self.assertRaisesRegex(ValueError, "REUSED_PIN"):
            d.initialize(self.folder/"new", 401, self.alt, [self.pins[0]]*3)
        self.report("vg", key=self.keys[1])
        with self.assertRaisesRegex(ValueError, "VerifySignature"):
            d.review(self.state, self.out)
        self.report("vg", token="cd"*16)
        with self.assertRaisesRegex(ValueError, "VerifySignature"):
            d.review(self.state, self.out)
        self.report("vg")
        path = self.out / "vg.sig"
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaisesRegex(ValueError, "VerifySignature"):
            d.review(self.state, self.out)

    def test_clock_and_brackets(self):
        for kwargs, error in [({"time": (999,1900)}, "STALE_REPORT"),
                              ({"time": (1010,2001)}, "STALE_REPORT"),
                              ({"event": 1950}, "BAD_RX_TIME"),
                              ({"event": 1651}, "UNBRACKETED"),
                              ({"code": 1}, "SOURCE_EXIT")]:
            self.report("vg", **kwargs)
            with self.assertRaisesRegex(ValueError, error):
                d.review(self.state, self.out)
        with patch.object(d, "now", return_value=1000+d.LIFETIME):
            with self.assertRaisesRegex(ValueError, "EXPIRED"):
                d.review(self.state, self.out)

    def test_missing_and_duplicate(self):
        extra = self.out / "second.sig"
        extra.write_bytes((self.out/"alt.sig").read_bytes())
        with self.assertRaisesRegex(ValueError, "INCOMPLETE_OR_EXTRA"):
            d.review(self.state, self.out)
        extra.unlink()
        for role in d.ROLES:
            (self.out / (role+".sig")).unlink()
            with self.assertRaisesRegex(ValueError, "INCOMPLETE_OR_EXTRA"):
                d.review(self.state, self.out)
            self.report(role)
        self.report("open", extra="duplicate\n")
        self.assertEqual(d.review(self.state, self.out), "NO_CONTROL")


if __name__ == "__main__":
    unittest.main()
