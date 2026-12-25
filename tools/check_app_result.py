# SPDX-License-Identifier: GPL-3.0-only
"""Offline VGMR1 position in the exact optimized x64 build (private PDB required)."""
import argparse
import json
from pathlib import Path
from check_ale_pair import definition, records
from driver_symbols import image, inspect, load, require, span, streams, unpack

PREFIX = b"driver::instance_wdk::measure::order::result::"
TAG = b"VGMR1..."


def check(binary, pdb, lab):
    pair = inspect(binary, pdb)
    require(not pair["stripped"] and pair["force_integrity"], "PRIVATE_INTEGRITY")
    stream = streams(pdb)
    symbols = stream(unpack(stream(3), 20, "H")[0])
    hits = [unpack(row, 4, "IIH") for kind, row in records(symbols)
            if kind in (0x110c, 0x110d) and row[14:].startswith(PREFIX+b"RESULT\0")]
    tpi = stream(2)
    result = {k: pair[k] for k in ("id", "sys_sha256", "pdb_sha256")}
    if not lab:
        require(not hits and TAG not in binary and PREFIX+b"Record\0" not in tpi,
                "NOT_NORMAL")
        return dict(result, record="ABSENT")
    require(len(hits) == 1, "PRIVATE_RESULT")
    index, delta, segment = hits[0]
    version, start, low, high, length = unpack(tpi, 0, "5I")
    require(version == 20040203 and 56 <= start <= len(tpi) and start+length == len(tpi)
            and low == 4096 and low < high <= 200000, "TPI")
    types = dict(enumerate(records(tpi, start), low))
    require(len(types) == high-low, "TYPE_COUNT")
    size, layout = definition(types, index, PREFIX+b"Record")
    require(size == 24 and {k: v[0] for k, v in layout.items()} ==
            {b"tag": 0, b"state": 8, b"nonce": 16}, "LAYOUT")
    sections = image(binary)[1]
    require(1 <= segment <= len(sections), "SEGMENT")
    virtual, base, raw, ptr, flags = sections[segment-1]
    require(flags & 0xe0000000 == 0xc0000000 and delta+size <= min(virtual, raw)
            and (base+delta) % 8 == 0, "DATA_RANGE")
    require(binary.count(TAG) == 1 and span(binary, ptr+delta, size) == TAG+bytes(16),
            "INITIAL")
    return dict(result, record="PRESENT", size=size, rva=hex(base+delta),
                state_rva=hex(base+delta+8))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("lab_sys", "lab_pdb", "normal_sys", "normal_pdb"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    pairs = {}
    for mode in ("lab", "normal"):
        binary = load(getattr(args, mode+"_sys"), 8 << 20)
        pdb = load(getattr(args, mode+"_pdb"), 32 << 20)
        pairs[mode] = check(binary, pdb, mode == "lab")
    require(pairs["lab"]["id"] != pairs["normal"]["id"], "SAME_PAIR")
    print(json.dumps(pairs, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        raise SystemExit(f"UNVERIFIED: {exc}")
