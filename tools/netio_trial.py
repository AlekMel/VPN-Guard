# SPDX-License-Identifier: GPL-3.0-only
"""Offline review of a manually correlated disposable-guest trace. No VM access."""
import argparse
import hashlib
import json
from pathlib import Path
import re

import driver_symbols as ds

TOPOLOGY = "Topology checks complete. No guest operation or restore performed."
CHECKS = ("disposable", "restore_tested", "isolated", "signature_checked",
          "symbols_resolved", "baseline_restored", "capture_complete")
ORDER = ("install", "add4", "notify4", "add6", "notify6", "create",
         "worker_enter", "cleanup_detached", "worker_rejected", "close",
         "remove4", "notify_remove4", "remove6", "notify_remove6",
         "retire", "cancel_complete", "drained", "unloaded", "quiet")


def number(x):
    return type(x) is int and 0 <= x < 2**64


def evaluate(d, report, run):
    check = ds.require
    check(isinstance(d, dict) and d.get("run") == run and
          re.fullmatch("[0-9a-f]{32}", run), "RUN")
    check(d.get("before") == TOPOLOGY and d.get("guest_sys") == report["sys_sha256"]
          and all(d.get(k) is True for k in CHECKS[:4]), "PREFLIGHT")
    if set(d) == {"run", "before", "guest_sys", *CHECKS[:4]}:
        return "PREFLIGHT_ONLY"
    check(set(d) == {*CHECKS, "run", "before", "guest_sys", "after", "loaded_id",
                     "faults", "trace", "events", "epochs", "registered", "cancelled",
                     "pending", "callbacks", "stale", "stop_ms"}, "FIELDS")
    check(d["faults"] == [] and d["after"] == TOPOLOGY and
          all(d[k] is True for k in CHECKS[4:]), "STOP_OR_UNVERIFIED")
    check(d["loaded_id"] == report["id"] and isinstance(d["trace"], str)
          and re.fullmatch("[0-9a-f]{64}", d["trace"]), "EVIDENCE")
    for key in ("pending", "callbacks", "stale"):
        check(number(d[key]) and d[key] == 0, key)
    check(number(d["stop_ms"]) and 0 < d["stop_ms"] <= 30000, "STOP_TIMEOUT")
    for key in ("registered", "cancelled"):
        h = d[key]
        check(type(h) is list and len(h) == 2 and
              all(number(v) and v for v in h) and h[0] != h[1], key)
    check(set(d["registered"]) == set(d["cancelled"]), "HANDLE")
    events = d["events"]
    check(type(events) is list and all(e in ORDER for e in events) and
          events == [e for e in ORDER if e in events], "ORDER")
    epochs = d["epochs"]
    check(type(epochs) is list and len(epochs) <= 5 and
          all(number(v) and 0 <= v < 2**64-1 for v in epochs)
          and all(a < b for a, b in zip(epochs, epochs[1:])), "EPOCH")
    return "NEED_SNAPSHOT" if tuple(events) == ORDER and len(epochs) == 5 else "SKIP"


def header(run):
    return b"VGOL1..." + run.encode("ascii")


def confirm(snapshot, run, events):
    # The x64 witness is a single terminal sequence, never a partial log.
    ds.require(snapshot == header(run) + bytes.fromhex("0102030405060700"),
               "OVERLAP_SEQUENCE")
    ds.require(all(e in events for e in ORDER[5:10]), "OVERLAP_CONFLICT")
    return True


def read(path):
    return json.loads(ds.load(path, 65536).decode("utf-8-sig"),
                      object_pairs_hook=ds.unique_fields)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("sys", "pdb", "build", "record"):
        parser.add_argument(name, type=Path)
    parser.add_argument("approved_build_sha256")
    parser.add_argument("run")
    parser.add_argument("--trace", type=Path)
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    try:
        raw = ds.load(args.build, 65536)
        ds.require(hashlib.sha256(raw).hexdigest() == args.approved_build_sha256,
                   "UNAPPROVED_BUILD")
        build = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=ds.unique_fields)
        ds.require(isinstance(build, dict), "BUILD")
        image = ds.load(args.sys, 16 << 20)
        report = ds.inspect(image, ds.load(args.pdb, 64 << 20), build)
        ds.require(report.get("force_integrity") is True and not report["stripped"] and report["build"] == "OUTPUT_HASHES_MATCH",
                   "SYMBOLS")
        record = read(args.record)
        result = evaluate(record, report, args.run)
        ds.require(image.count(header(args.run) + bytes(8)) == 1, "LAB_IMAGE")
        if result == "PREFLIGHT_ONLY":
            ds.require(args.trace is None and args.snapshot is None, "MISSING_RESULTS")
        else:
            ds.require(args.trace is not None, "MISSING_TRACE")
            with args.trace.open("rb") as stream:
                ds.require(stream.read(1), "EMPTY_TRACE")
                stream.seek(0)
                ds.require(hashlib.file_digest(stream, "sha256").hexdigest()
                           == record["trace"], "TRACE_HASH")
            if args.snapshot is None:
                result = "SKIP"
            else:
                confirm(ds.load(args.snapshot, 48), args.run, record["events"])
                if result == "NEED_SNAPSHOT":
                    result = "OBSERVED"
    except (ValueError, OSError, RecursionError) as error:
        print("STOP", error)
        return 1
    print(result, "T30=NOT_RUN")
    return {"OBSERVED": 0, "PREFLIGHT_ONLY": 3, "SKIP": 2}[result]


if __name__ == "__main__":
    raise SystemExit(main())
