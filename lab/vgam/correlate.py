# SPDX-License-Identifier: GPL-3.0-only
"""Read only prefiltered one-shot messages, never a full debugger log."""
import re
import sys
from pathlib import Path


def mapping(trace, clean):
    if not clean or len(trace) != 4:
        return "UNKNOWN"
    expected = None
    for prefix, line in zip(("VGAM BEFORE", "VGMR1 INPUT", "VGMR1 MAPPED",
                             "VGAM AFTER_RESET"), trace):
        match = re.fullmatch(prefix + r" ([0-9A-Fa-f]{16})", line)
        if not match:
            return "UNKNOWN"
        value = int(match[1], 16)
        if not value or expected not in (None, value):
            return "UNKNOWN"
        expected = value
    return "CORRELATED_ONLY"


def test():
    trace = ["VGAM BEFORE a100000000000001", "VGMR1 INPUT A100000000000001",
             "VGMR1 MAPPED A100000000000001", "VGAM AFTER_RESET a100000000000001"]
    assert mapping(trace, True) == "CORRELATED_ONLY"
    assert mapping(trace, False) == "UNKNOWN"
    for i in range(4):
        for changed in ([], [trace[i]] * 2, [trace[i][:-1] + "2"], [""]):
            assert mapping(trace[:i] + changed + trace[i+1:], True) == "UNKNOWN"
    assert mapping(trace[::-1], True) == "UNKNOWN"
    assert mapping([s[:-16]+"0"*16 for s in trace], True) == "UNKNOWN"


if __name__ == "__main__":
    if sys.argv[1:] == ["--test"] and __debug__:
        test()
    else:
        result = "UNKNOWN"
        if len(sys.argv) == 3 and sys.argv[1] == "--verified-window":
            try:
                with Path(sys.argv[2]).open("rb") as f:
                    data = f.read(513)
                if len(data) <= 512:
                    result = mapping(data.decode("ascii").splitlines(), True)
            except (OSError, UnicodeError):
                pass
        print(result)
        sys.exit(0 if result == "CORRELATED_ONLY" else 2)
