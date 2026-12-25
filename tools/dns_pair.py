# SPDX-License-Identifier: GPL-3.0-only
"""Offline VG94 correlation only. No PASS, isolation or admission verdict."""
import argparse
from ipaddress import IPv4Address
from pathlib import Path
import re


def read(path):
    with path.open("rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("oversize")
    return data.decode("ascii").splitlines()


def check(folder, base, token, alt, guest="169.254.79.45", main="169.254.184.77", *, reader=read):
    peers = [IPv4Address(ip) for ip in (alt, guest, main)]
    if (len(set(peers)) != 3 or not 1 <= base <= 65533
            or not all(p.is_link_local and p.packed[2] not in (0, 255) for p in peers)
            or not re.fullmatch("[a-f0-9]{32}", token) or token == "0" * 32):
        return "BAD_CONTEXT"
    context = f"base={base} token={token}"
    try:
        log = reader(folder / "alt.log")
        if not log or log[0] != f"READY ALT {context} local={alt}:53 guest={guest}":
            return "BAD_CONTEXT"
        # Preserve positive RX even on a failed or incomplete trial.
        target = f"ALT_RX id={base+1} "
        if any(line.startswith(target) for line in log):
            close = f"ALT_RX id={base+2} "
            return ("LATE" if any(line.startswith(close) for line in
                    log[:next(i for i, line in enumerate(log) if line.startswith(target))])
                    else "CROSS_DELIVERY")
        if len(log) != 6 or log[-1] != (
                f"ALT {context} masks=3,0,3 repeats=0 late=false rejected=0 "
                "result=CALIBRATED isolation=UNVERIFIED"):
            return "NO_CONTROL"
        for index, (mode, phase) in enumerate((("open", base), ("close", base+2))):
            receipt = reader(folder / f"{mode}.log")
            if len(receipt) != 1:
                return "NO_CONTROL"
            prefix = f"ALT_CLIENT {context} mode={mode} local={guest}:"
            suffix = f" peer={alt}:53 match=2/2 isolation=UNVERIFIED"
            m = re.fullmatch(re.escape(prefix) + r"([0-9]{1,5})" + re.escape(suffix), receipt[0])
            if not m or not 1024 <= int(m[1]) <= 65535:
                return "NO_CONTROL"
            for offset, qtype in enumerate((1, 28)):
                rx = f"ALT_RX id={phase} type={qtype} peer={guest}:{m[1]} unix_ms="
                if not re.fullmatch(re.escape(rx) + "[0-9]+", log[1+2*index+offset]):
                    return "NO_CONTROL"
        vg = reader(folder / "vg.log")
        if len(vg) != 16 or vg[:2] != [
                f"BOUND {main}:49173 guest={guest} isolation=UNVERIFIED",
                f"READY private UDP {main}:49173 remote={guest} phases={base},{base+1},{base+2} isolation=UNVERIFIED"]:
            return "INCOMPLETE_PRIMARY"
        if not re.fullmatch(re.escape(f"OUTER peer={guest}:") + "[0-9]+", vg[3]):
            return "INCOMPLETE_PRIMARY"
        expected = [(phase, family, port) for phase in range(base, base+3)
                    for family in (4, 6) for port in (53, 49174)]
        for line, (phase, family, port) in zip(vg[2:3]+vg[4:-1], expected, strict=True):
            prefix = f"RX inner IPv{family} port={port} id={phase} "
            if not re.fullmatch(re.escape(prefix)+r"src=\d+ unix_ms=\d+ reply_planned=true", line):
                return "INCOMPLETE_PRIMARY"
        if vg[-1] != (f"VG94 base={base} masks=f,f,f repeats=0 late=false rejected=0 "
                      "result=DELIVERED isolation=UNVERIFIED"):
            return "INCOMPLETE_PRIMARY"
        return "CORRELATED_ONLY"
    except FileNotFoundError:
        return "MISSING_REPORT"
    except (OSError, ValueError):
        return "UNREADABLE_REPORT"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("base", type=int)
    parser.add_argument("token")
    parser.add_argument("alt")
    parser.add_argument("--guest", default="169.254.79.45")
    result = check(**vars(parser.parse_args()))
    print(result, "isolation=UNVERIFIED")
    raise SystemExit(0 if result == "CORRELATED_ONLY" else 1)
