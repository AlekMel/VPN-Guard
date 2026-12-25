# SPDX-License-Identifier: GPL-3.0-only
"""Offline VGAL1 layout check for the pinned MSVC/Rust lab builds."""
import argparse
import json
from pathlib import Path
from driver_symbols import inspect, image, require, streams, unpack, span, load

TAG = b"VGAL1..."
SYMBOL = b"driver::ale_callouts::ENDPOINTS"
EPOCHS = b"driver::policy::tcp::Epochs"
TRACE = b"driver::policy::tcp::lab::Trace"


def records(data, offset=0):
    while offset < len(data):
        size, kind = unpack(data, offset, "HH")
        require(size >= 2 and (size+2) % 4 == 0, "CV_LENGTH")
        yield kind, span(data, offset, size+2)
        offset += size+2


def fields(types, item):
    """Only direct LF_MEMBER entries with small constant offsets are supported."""
    kind, record = types.get(item, (0, b""))
    require(kind == 0x1203, "FIELD_LIST")
    pos, result = 4, {}
    while pos < len(record):
        leaf, _, ref, offset = unpack(record, pos, "HHIH")
        end = record.find(b"\0", pos+10)
        require(leaf == 0x150d and offset < 0x8000 and end > pos+10, "MEMBER")
        name = record[pos+10:end]
        require(name not in result, "DUPLICATE_MEMBER")
        result[name] = offset, ref
        pos = (end+4) & ~3
    require(pos == len(record), "FIELD_LENGTH")
    return result


def definition(types, ref, expected):
    def structure(index):
        kind, data = types.get(index, (0, b""))
        require(kind == 0x1505, "STRUCTURE")
        count, flags, members, size = unpack(data, 4, "HHI8xH")
        name, uid, *_ = data[22:].split(b"\0")
        require(name == expected and flags & 0x200 and uid and size < 0x8000, "TYPE_NAME")
        return count, flags, members, size, uid

    count, flags, members, size, uid = structure(ref)
    if flags & 0x80:
        # LF_STRUCTURE forward declaration. Require the exact unique name.
        matches = [i for i, (k, row) in types.items() if k == 0x1505 and
                   row[22:].startswith(expected+b"\0"+uid+b"\0") and
                   not unpack(row, 6, "H")[0] & 0x80]
        require(len(matches) == 1, "FORWARD_REF")
        count, flags, members, size, _ = structure(matches[0])
    layout = fields(types, members)
    require(count == len(layout), "MEMBER_COUNT")
    return size, layout


def verify(sys, pdb, lab):
    pair = inspect(sys, pdb)
    require(not pair["stripped"] and pair["force_integrity"], "PRIVATE_INTEGRITY")
    stream = streams(pdb)
    symbols = stream(unpack(stream(3), 20, "H")[0])
    hits = [unpack(row, 4, "IIH") for kind, row in records(symbols)
            if kind in (0x110c, 0x110d) and row[14:].startswith(SYMBOL+b"\0")]
    require(len(hits) == 1, "PRIVATE_ENDPOINTS")
    index, delta, segment = hits[0]
    tpi = stream(2)
    version, start, low, high, length = unpack(tpi, 0, "5I")
    require(version == 20040203 and 56 <= start <= len(tpi) and
            start+length == len(tpi) and low == 4096 and low < high <= 200000, "TPI")
    types = dict(enumerate(records(tpi, start), low))
    require(len(types) == high-low, "TYPE_COUNT")
    size, layout = definition(types, index, EPOCHS)
    sections = image(sys)[1]
    require(1 <= segment <= len(sections), "SEGMENT")
    virtual, base, raw, ptr, flags = sections[segment-1]
    require(flags & 0xe0000000 == 0xc0000000 and delta+size <= virtual and
            (base+delta) % 8 == 0, "DATA_RANGE")
    result = dict(pair_id=pair["id"], sys_sha256=pair["sys_sha256"],
                  pdb_sha256=pair["pdb_sha256"], endpoints_rva=hex(base+delta))
    if not lab:
        require(size == 2056 and set(layout) == {b"unknown", b"slots", b"flows"}
                and TAG not in sys and TRACE+b"\0" not in tpi, "NOT_NORMAL")
        return dict(result, record="ABSENT")
    require(size == 2104 and layout.get(b"lab", (-1,))[0] == 0 and
            layout.get(b"unknown", (-1,))[0] == 48, "NOT_LAB")
    length, trace = definition(types, layout[b"lab"][1], TRACE)
    names = (b"tag", b"state", b"arm", b"tick", b"generation", b"endpoint")
    require(length == 48 and {n: v[0] for n, v in trace.items()} ==
            {n: 8*i for i, n in enumerate(names)}, "TRACE_LAYOUT")
    require(delta+length <= raw and sys.count(TAG) == 1 and
            span(sys, ptr+delta, length) == TAG+bytes(40), "TRACE_INITIAL")
    return dict(result, record="PRESENT", size=length, diagnostic_prefix=32)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("lab_sys", "lab_pdb", "normal_sys", "normal_pdb"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    pairs = {}
    for mode in ("lab", "normal"):
        binary = load(getattr(args, mode+"_sys"), 8 << 20)
        symbols = load(getattr(args, mode+"_pdb"), 32 << 20)
        pairs[mode] = verify(binary, symbols, mode == "lab")
    require(pairs["lab"]["pair_id"] != pairs["normal"]["pair_id"], "SAME_PAIR")
    print(json.dumps(pairs, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as exc:
        raise SystemExit(f"UNVERIFIED: {exc}")
