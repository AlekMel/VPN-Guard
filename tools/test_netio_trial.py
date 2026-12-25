# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import json
import tempfile
from pathlib import Path
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO
import unittest
from test_driver_symbols import pair
import driver_symbols as ds
import netio_trial as trial


class Trial(unittest.TestCase):
    def setUp(self):
        image, pdb = pair()
        image[222] |= 0x80
        self.header = b"VGOL1..." + b"b"*32
        image[800:848] = self.header + bytes(8)
        self.files = image, pdb
        build = dict.fromkeys(ds.VERSIONS, "test")
        build.update(dict.fromkeys(ds.HASHES, "a"*64))
        build.update(target="x86_64-pc-windows-msvc",
                     sys_sha256=hashlib.sha256(image).hexdigest(),
                     pdb_sha256=hashlib.sha256(pdb).hexdigest())
        self.build = build
        self.report = ds.inspect(image, pdb, build)
        self.data = dict.fromkeys(trial.CHECKS, True)
        self.data.update(run="b"*32, guest_sys=build["sys_sha256"],
                         before=trial.TOPOLOGY, after=trial.TOPOLOGY,
                         loaded_id=self.report["id"], faults=[], trace="c"*64,
                         events=list(trial.ORDER), epochs=[11, 12, 14, 15, 16],
                         registered=[21, 22], cancelled=[22, 21],
                         pending=0, callbacks=0, stale=0, stop_ms=500)

    def verify(self):
        return trial.evaluate(self.data, self.report, "b"*32)

    def test_complete(self):
        self.assertEqual(self.verify(), "NEED_SNAPSHOT")

    def test_no_worker_or_callback(self):
        for event in trial.ORDER:
            self.data["events"] = [e for e in trial.ORDER if e != event]
            with self.subTest(event=event):
                self.assertEqual(self.verify(), "SKIP")

    def test_wrong_order(self):
        self.data["events"].reverse()
        self.assertRaises(ValueError, self.verify)

    def test_reject(self):
        for key, value in [(k, False) for k in trial.CHECKS] + [
                ("before", ""), ("after", ""), ("loaded_id", "old"), ("run", "a"*32),
                ("guest_sys", "a"*64), ("epochs", [1, 2, 2, 3, 4]),
                ("registered", [1, 1]), ("cancelled", [21, 21]), ("cancelled", [22]),
                ("pending", 1), ("callbacks", 1), ("stale", True), ("stale", 1),
                ("stop_ms", 30001), ("faults", ["0x139"]), ("trace", "")]:
            with self.subTest(key=key):
                old = self.data[key]
                self.data[key] = value
                self.assertRaises(ValueError, self.verify)
                self.data[key] = old

    def test_fault_beats_skip(self):
        self.data.update(events=[], faults=["late_callback"])
        self.assertRaises(ValueError, self.verify)

    def test_snapshot(self):
        full = self.header + bytes.fromhex("0102030405060700")
        self.assertTrue(trial.confirm(full, "b"*32, trial.ORDER))
        for bad in (full[:-1], full + full, full[::-1], full[:-8]+bytes(8),
                    full[:-8]+bytes.fromhex("0102030405000000"),
                    full[:-8]+bytes.fromhex("0103020405060000"),
                    full[:-8]+bytes.fromhex("0102030305060000"),
                    full[:-8]+bytes([255])*8):
            with self.assertRaises(ValueError):
                trial.confirm(bad, "b"*32, trial.ORDER)
        with self.assertRaises(ValueError):
            trial.confirm(full, "a"*32, trial.ORDER)
        with self.assertRaises(ValueError):
            trial.confirm(full, "b"*32, trial.ORDER[:6])

    def test_cli(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as tmp:
            image, pdb, build, record, trace = [Path(tmp)/s for s in "ipbrt"]
            image.write_bytes(self.files[0])
            pdb.write_bytes(self.files[1])
            build.write_bytes(json.dumps(self.build).encode())
            digest = hashlib.sha256(build.read_bytes()).hexdigest()
            args = ["trial", *map(str, (image, pdb, build, record)), digest, "b"*32]

            def run(expected):
                with patch("sys.argv", args), redirect_stdout(StringIO()) as out:
                    self.assertEqual(trial.main(), expected, out.getvalue())

            record.write_text(json.dumps({k: self.data[k] for k in
                              ("run", "before", "guest_sys", *trial.CHECKS[:4])}))
            run(3)
            args[-1] = "a"*32
            record.write_text(record.read_text().replace("b"*32, "a"*32))
            run(1)
            args[-1] = "b"*32
            record.write_text(record.read_text().replace("a"*32, "b"*32))
            args.extend(["--trace", str(trace)])
            run(1)
            trace.write_bytes(b"fixture")
            self.data["trace"] = hashlib.sha256(b"fixture").hexdigest()
            record.write_text(json.dumps(self.data))
            run(2)
            snapshot = Path(tmp)/"snap"
            snapshot.write_bytes(self.header + bytes.fromhex("0102030405060700"))
            args.extend(["--snapshot", str(snapshot)])
            run(0)
            trace.write_bytes(b"changed")
            run(1)
            trace.write_bytes(b"fixture")
            self.data["events"].remove("worker_enter")
            record.write_text(json.dumps(self.data))
            run(1)
            del args[-2:]
            run(2)
            build.write_bytes(build.read_bytes()+b" ")
            run(1)
