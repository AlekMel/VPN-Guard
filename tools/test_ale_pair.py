# SPDX-License-Identifier: GPL-3.0-only
"""Integration controls against the two real offline builds. Never writes binaries."""
import sys
from pathlib import Path
from check_ale_pair import TAG, TRACE, verify
from driver_symbols import load, require


def rejected(binary, symbols, lab, code):
    try:
        verify(binary, symbols, lab)
    except ValueError as exc:
        require(str(exc) == code, f"unexpected failure {exc}")
        print("rejected", code)
        return
    raise AssertionError(f"false acceptance {code}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        raise SystemExit("lab.sys lab.pdb normal.sys normal.pdb")
    lab, private, normal, baseline = [
        load(Path(path), limit << 20) for path, limit in zip(sys.argv[1:], (8, 32, 8, 32))]
    require(verify(lab, private, True)["size"] == 48, "lab")
    require(verify(normal, baseline, False)["record"] == "ABSENT", "normal")
    rejected(lab, baseline, True, "GUID_OR_AGE_MISMATCH")
    rejected(normal, private, False, "GUID_OR_AGE_MISMATCH")
    rejected(lab, private, False, "NOT_NORMAL")
    rejected(normal, baseline, True, "NOT_LAB")
    rejected(lab.replace(TAG, bytes(8)), private, True, "TRACE_INITIAL")
    rejected(lab+TAG, private, True, "TRACE_INITIAL")
    rejected(normal+TAG, baseline, False, "NOT_NORMAL")
    # Change LF_STRUCTURE size in memory. Skip only this mutation if its
    # bytes span non-contiguous MSF pages in a different build.
    before = b"\x30\x00"+TRACE+b"\0"
    if private.count(before) == 1:
        rejected(lab, private.replace(before, b"\x20"+before[1:]), True, "TRACE_LAYOUT")
    else:
        print("SKIP split type record")
