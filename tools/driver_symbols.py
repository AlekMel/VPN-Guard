# SPDX-License-Identifier: GPL-3.0-only
"""Offline JoinCheck SYS/PDB preflight. Never load images or follow embedded paths."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import uuid

MSF = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
VERSIONS = "vs msbuild sdk wdk kmdf rustc_vv linker".split()
HASHES = ("sys_sha256 pdb_sha256 source_sha256 driver_lib_sha256 "
          "helper_lib_sha256 lock_sha256 dependencies_sha256").split()


def require(ok, code):
    if not ok:
        raise ValueError(code)


def span(data, offset, size):
    require(0 <= offset <= len(data) and 0 <= size <= len(data)-offset, "TRUNCATED")
    return data[offset:offset+size]


def unpack(data, offset, fmt):
    fmt = "<" + fmt
    return struct.unpack(fmt, span(data, offset, struct.calcsize(fmt)))


def identity(raw, age):
    require(any(raw) and age, "INVALID_ID")
    return f"{uuid.UUID(bytes_le=bytes(raw))}:{age}"


def image(data):
    require(data[:2] == b"MZ", "DOS_HEADER")
    pe, = unpack(data, 60, "I")
    sig, machine, count, stamp, opt, flags = unpack(data, pe, "4sHHI8xHH")
    require(pe >= 64 and sig == b"PE\0\0" and machine == 0x8664 and
            flags & 2 and 0 < count <= 96 and opt >= 168, "PE_X64")
    header = span(data, pe+24, opt)
    size, headers, checksum, subsystem = unpack(header, 56, "IIIH")
    require(unpack(header, 0, "H") == (0x20b,) and subsystem == 1 and
            pe+24+opt+40*count <= headers <= len(data) and
            7 <= unpack(header, 108, "I")[0] <= (opt-112)//8, "PE_NATIVE")
    sections = [unpack(data, pe+24+opt+40*i+8, "IIII12xI") for i in range(count)]
    for virtual, base, length, start, _ in sections:
        require(base + virtual <= size and
                (not length or headers <= start <= len(data)-length), "PE_SECTION")

    def locate(rva, length):
        hits = [start+rva-base for virtual, base, raw, start, _ in sections
                if base <= rva and rva+length <= base+min(raw, virtual)]
        require(len(hits) == 1, "PE_RVA")
        return hits[0]

    rva, length = unpack(header, 160, "II")
    require(0 < length <= 28*128 and length % 28 == 0, "DEBUG_DIRECTORY")
    start = locate(rva, length)
    ids = []
    for pos in range(start, start+length, 28):
        kind, n, addr, ptr = unpack(data, pos+12, "4I")
        if kind == 2:
            require(25 <= n <= 65536 and locate(addr, n) == ptr, "CODEVIEW_RANGE")
            record = span(data, ptr, n)
            magic, guid, age = unpack(record, 0, "4s16sI")
            require(magic == b"RSDS" and 0 in record[24:], "RSDS")
            ids.append(identity(guid, age))
    require(len(ids) == 1, "AMBIGUOUS_CODEVIEW")
    cert, length = unpack(header, 144, "II")
    require((not cert and not length) or
            (cert >= headers and cert % 8 == 0 and 8 <= length <= len(data)-cert),
            "CERT_DIRECTORY")
    dll_flags, = unpack(header, 70, "H")
    return dict(id=ids[0], machine="AMD64", timestamp=stamp, image_size=size,
                force_integrity=bool(dll_flags & 0x0080),
                checksum=checksum, certificate_table=bool(cert)), sections


def streams(data):
    require(data[:32] == MSF, "MSF7")
    block, fpm, total, length, _, index = unpack(data, 32, "6I")
    require(block in (512, 1024, 2048, 4096) and fpm in (1, 2) and
            block*total == len(data) and 3 <= index < total and
            4 <= length <= block*block//4 and length % 4 == 0, "MSF_HEADER")
    used = {0, index}

    def pages(table, offset, size):
        count = (size+block-1)//block
        require(count <= total, "MSF_SIZE")
        numbers = unpack(table, offset, f"{count}I")
        for page in numbers:
            require(page < total and page % block not in (1, 2) and page not in used,
                    "MSF_PAGE")
            used.add(page)
        return numbers

    def read(numbers, size):
        return b"".join(data[p*block:(p+1)*block] for p in numbers)[:size]

    directory = read(pages(data, index*block, length), length)
    count, = unpack(directory, 0, "I")
    require(4 <= count <= 65536, "MSF_STREAM_COUNT")
    offset = 4+4*count
    rows = []
    for size in unpack(directory, 4, f"{count}I"):
        size = 0 if size == 0xffffffff else size
        numbers = pages(directory, offset, size)
        rows.append((numbers, size))
        offset += 4*len(numbers)
    require(offset == length, "MSF_DIRECTORY")

    def stream(i):
        require(i < count and rows[i][1], "MISSING_STREAM")
        return read(*rows[i])
    return stream


def symbols(data, sections):
    stream = streams(data)
    version, _, age, guid = unpack(stream(1), 0, "III16s")
    dbi = stream(3)
    sig, _, dbi_age, public, records = unpack(dbi, 0, "III4xH2xH")
    flags, machine = unpack(dbi, 56, "HH")
    require(version == 20000404 and sig == 0xffffffff and len(dbi) >= 64 and
            dbi_age == age and machine == 0x8664, "DBI_HEADER")
    require(public >= 4 and records >= 4 and public != records, "PUBLIC_STREAM")
    # The publics address map indexes S_PUB32 records by stream offset.
    table = stream(public)
    buckets, size = unpack(table, 0, "II")
    require(16 <= buckets and 0 < size <= 4*65536 and size % 4 == 0, "PUBLIC_INDEX")
    indexed = set(unpack(table, 28+buckets, f"{size//4}I"))
    require(len(indexed) == size//4, "DUPLICATE_OFFSET")
    data = stream(records)
    offset = 0
    found = {}
    while offset < len(data):
        length, kind = unpack(data, offset, "HH")
        require(length >= 2 and offset+length+2 <= len(data), "SYMBOL_RECORD")
        if offset in indexed:
            indexed.remove(offset)
            require(kind == 0x110e, "PUBLIC_KIND")
            record = span(data, offset, length+2)
            attributes, displacement, segment = unpack(record, 4, "IIH")
            require(0 in record[14:], "SYMBOL_NAME")
            name = record[14:].split(b"\0", 1)[0]
            if attributes & 2 and 1 <= segment <= len(sections):
                virtual, base, raw, _, characteristics = sections[segment-1]
                if displacement < min(virtual, raw) and characteristics & 0x20000000:
                    if name == b"DriverEntry":
                        found["DriverEntry"] = base+displacement
                    if b"proof_worker6worker" in name:
                        found["proof_worker::worker"] = base+displacement
                    if b"image_verify10image_hash" in name:
                        found["image_verify::image_hash"] = base+displacement
        offset += length+2
    require(not indexed, "PUBLIC_OFFSET")
    require("DriverEntry" in found, "NO_DRIVER_ENTRY")
    return identity(guid, age), found, bool(flags & 2)


def inspect(sys, pdb, build=None, dump_id=None):
    report, sections = image(sys)
    pdb_id, names, stripped = symbols(pdb, sections)
    require(report["id"] == pdb_id, "GUID_OR_AGE_MISMATCH")
    report.update(pair="MATCH", symbol_rvas=names, stripped=stripped,
                  diagnostic="FUNCTIONS" if len(names) == 3 else "LIMITED",
                  sys_sha256=hashlib.sha256(sys).hexdigest(),
                  pdb_sha256=hashlib.sha256(pdb).hexdigest(),
                  build="NOT_SUPPLIED", dump="UNVERIFIED", signature="UNVERIFIED",
                  t30="BLOCKED_ENV")
    if build is not None:
        require(isinstance(build, dict) and all(isinstance(build.get(k), str) and
                build[k].strip() for k in VERSIONS+HASHES), "BUILD_FIELDS")
        require(build.get("target") == "x86_64-pc-windows-msvc", "BUILD_TARGET")
        require(all(re.fullmatch("[a-f0-9]{64}", build[k]) for k in HASHES) and
                all(build[k] == report[k] for k in ("sys_sha256", "pdb_sha256")),
                "BUILD_HASH")
        report["build"] = "OUTPUT_HASHES_MATCH"
    if dump_id is not None:
        require(dump_id.lower() == pdb_id, "DUMP_ID_MISMATCH")
        report["dump"] = "ID_MATCH"
    return report


def diagnostic_inputs(report):
    return (report["diagnostic"] == "FUNCTIONS" and not report["stripped"] and
            report["dump"] == "ID_MATCH" and report["build"] == "OUTPUT_HASHES_MATCH")


def load(path, limit):
    with path.open("rb") as file:
        data = file.read(limit+1)
    require(len(data) <= limit, "FILE_LIMIT")
    return data


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "DUPLICATE_FIELD")
    return fields


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sys", type=Path)
    parser.add_argument("pdb", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--require-integrity", action="store_true",
                        help="Require PE FORCE_INTEGRITY. Does not verify a signature.")
    parser.add_argument("--dump-id", help="Module CodeView GUID:decimal_age from debugger")
    parser.add_argument("--require-diagnostic", action="store_true",
                        help="Return 2 without build, dump ID and unstripped function symbols")
    args = parser.parse_args()
    try:
        build = None
        if args.build:
            build = json.loads(load(args.build, 65536).decode("utf-8-sig"),
                               object_pairs_hook=unique_fields)
            require(isinstance(build, dict), "BUILD_FIELDS")
        result = inspect(load(args.sys, 16 << 20), load(args.pdb, 64 << 20),
                         build, args.dump_id)
        require(not args.require_integrity or result["force_integrity"], "FORCE_INTEGRITY_MISSING")
        result["diagnostic_inputs"] = diagnostic_inputs(result)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        result = {"error": "INPUT_ERROR"}
    except ValueError as exc:
        result = {"error": str(exc)}
    if "error" in result:
        result.update(t30="BLOCKED_ENV", diagnostic="REJECTED")
    print(json.dumps(result, indent=2))
    if "error" in result:
        return 1
    return 2 if args.require_diagnostic and not result["diagnostic_inputs"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
