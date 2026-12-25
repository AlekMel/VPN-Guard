# SPDX-License-Identifier: GPL-3.0-only
"""Compare a local EXE with one audited ZIP entry. No extraction or execution."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zipfile
import zlib

MAX_ZIP = 192 << 20
MAX_IMAGE = 192 << 20  # Includes the WPF controller, not an enrollment limit.
MAX_ENTRIES = 256
CHUNK = 64 << 10

# Fixed subset of the 2026-12-25 static audit. A release tag describes its
# own package only. The version of the bundled Xray remains unknown.
_AUDIT = (
    ("https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip",
     "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d", 17059899, (
        ("xray.exe", 36195328,
         "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb",
         "carrier_or_creator_candidate", '26.12.22', "XTLS release tag only"),
    )),
    ("https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64.zip",
     "9b94718c2a214a246b04dec84b9a27f1f0ced8489c2dd25eb80a0fbb806bd13f", 168730000, (
        ("v2rayN-windows-64/bin/sing_box/sing-box.exe", 81987584,
         "5c19bb3f8c12d4e85b3d47fe63123a7624b314b58dd7a8e32f51004f1c4d2faf",
         "creator_candidate", '1.14.3', "Go module"),
        ("v2rayN-windows-64/bin/xray/xray.exe", 38781440,
         "accbc95197799903338d59796dff54f79e854cea6cfc87be9c9949211f9a96e6",
         "carrier_or_creator_candidate", None, "unknown"),
        ("v2rayN-windows-64/v2rayN.exe", 178346751,
         "49bd4774269b7e0b23229b54baab21db85c13b08740ec9beedec37e1357b5749",
         "controller", '7.25.6.0', "PE"),
    )),
    ("https://github.com/2dust/v2rayN/releases/download/7.25.6/v2rayN-windows-64-desktop.zip",
     "defb18a16dac1d44659c30d0b8934f8b085cf540133574b892919ea29b083b00", 144735873, (
        ("v2rayN-windows-64/bin/sing_box/sing-box.exe", 81987584,
         "5c19bb3f8c12d4e85b3d47fe63123a7624b314b58dd7a8e32f51004f1c4d2faf",
         "creator_candidate", '1.14.3', "Go module"),
        ("v2rayN-windows-64/bin/xray/xray.exe", 38781440,
         "accbc95197799903338d59796dff54f79e854cea6cfc87be9c9949211f9a96e6",
         "carrier_or_creator_candidate", None, "unknown"),
        ("v2rayN-windows-64/v2rayN.exe", 106846341,
         "3c04cfba62ab63957c81d360cca5f9ae603e42e4292f325c165de4b5f8a9d5e1",
         "controller", '7.25.6.0', "PE"),
    )),
)


def inventory():
    return [dict(url=url, release=url.split("/")[-2], sha256=pin, size=size,
                 member=path, length=n, image=image, role=role, version=v,
                 version_source=source)
            for url, pin, size, files in _AUDIT
            for path, n, image, role, v, source in files]


def require(ok, code):
    if not ok:
        raise ValueError(code)


def local(path, suffix):
    require(path.suffix.lower() == suffix, "BAD_EXTENSION")
    if os.name == "nt":
        # Reject UNC, devices, mapped drives and reparse components before opening.
        require(not path.anchor or re.fullmatch(r"[a-zA-Z]:\\", path.anchor), "NOT_LOCAL")
        path = path.absolute()
        require(re.fullmatch(r"[a-zA-Z]:\\", path.anchor)
                and ctypes.windll.kernel32.GetDriveTypeW(path.anchor) == 3, "NOT_FIXED")
        require(all(":" not in p and p != ".." and not p.endswith((" ", "."))
                    and not re.fullmatch(r"con|aux|prn|nul|com[0-9]|lpt[0-9]",
                                         p.split(".")[0].lower().rstrip())
                    for p in path.parts[1:]), "BAD_LOCAL_PATH")
    for p in (*reversed(path.parents), path):
        st = p.lstat()
        require(not stat.S_ISLNK(st.st_mode)
                and not getattr(st, "st_file_attributes", 0) & 0x400, "LINK")
    require(stat.S_ISREG(st.st_mode), "NOT_FILE")
    return path.open("rb")


def digest(stream, limit):
    stream.seek(0)
    h = hashlib.sha256()
    n = 0
    while part := stream.read(CHUNK):
        n += len(part)
        require(n <= limit, "SIZE_LIMIT")
        h.update(part)
    return n, h.hexdigest()


def directory(stream, size):
    # Bound central directory allocation before constructing any ZipInfo.
    # These pinned small inventories need no multi-disk, ZIP64 or ZIP comments.
    require(22 <= size <= MAX_ZIP, "ZIP_SIZE")
    stream.seek(size - 22)
    sig, disk, start, here, total, length, offset, comment = struct.unpack(
        "<4s4H2IH", stream.read(22))
    require(sig == b"PK\x05\x06" and not (disk or start or comment)
            and 0 < total == here <= MAX_ENTRIES and length <= 1 << 20
            and offset + length == size - 22, "BAD_DIRECTORY")
    return total, offset


def parts(name):
    require(name.isascii() and len(name) <= 512 and "\\" not in name, "BAD_PATH")
    items = name.removesuffix("/").lower().split("/")
    for p in items:
        require(p and not p.endswith((" ", ".")) and not re.search(r'[\x00-\x1f<>:"|?*]', p)
                and not re.fullmatch(r"con|aux|prn|nul|com[0-9]|lpt[0-9]", p.split(".")[0]),
                "BAD_PATH")
    return tuple(items)


def select(z, wanted, total):
    entries = z.infolist()
    require(len(entries) == total, "BAD_COUNT")
    seen, parents, targets = set(), set(), []
    basename = parts(wanted)[-1]
    for entry in entries:
        require(entry.orig_filename == entry.filename, "NORMALIZED_NAME")
        key = parts(entry.orig_filename)
        kind = stat.S_IFMT(entry.external_attr >> 16)
        require(kind in (0, stat.S_IFDIR if entry.is_dir() else stat.S_IFREG)
                and not entry.external_attr & 0x400 and not entry.flag_bits & 1, "NOT_REGULAR")
        require(key not in seen, "DUPLICATE")
        seen.add(key)
        parents.update(key[:i] for i in range(1, len(key)))
        if key[-1] == basename:
            targets.append(entry)
    require(not any(not e.is_dir() and parts(e.filename) in parents for e in entries),
            "FILE_AS_DIRECTORY")
    require(len(targets) == 1 and targets[0].filename == wanted, "AMBIGUOUS_MEMBER")
    return targets[0]


def chunks(stream, z, entry, expected, boundary):
    require(0 < entry.file_size == expected <= MAX_IMAGE, "IMAGE_SIZE")
    require(entry.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
            "UNSUPPORTED_COMPRESSION")
    # zipfile checks the local name and overlaps. Decode just this member
    # directly so a forged small file_size cannot hide extra inflated bytes.
    stream.seek(entry.header_offset)
    header = stream.read(30)
    require(len(header) == 30, "SHORT_HEADER")
    flags, method = struct.unpack_from("<HH", header, 6)
    require(flags == entry.flag_bits and method == entry.compress_type, "HEADER_CONFLICT")
    if not flags & 8:
        require(struct.unpack_from("<III", header, 14) ==
                (entry.CRC, entry.compress_size, entry.file_size), "SIZE_CONFLICT")
    with z.open(entry):
        pos = stream.tell()
    require(pos + entry.compress_size <= boundary, "BAD_EXTENT")
    stream.seek(pos)
    left = entry.compress_size
    decoder = zlib.decompressobj(-15) if entry.compress_type else None
    while left:
        data = stream.read(min(CHUNK, left))
        require(data, "TRUNCATED")
        left -= len(data)
        if decoder is None:
            yield data
        else:
            while data:
                yield decoder.decompress(data, CHUNK)
                require(not decoder.unused_data, "EXTRA_STREAM")
                data = decoder.unconsumed_tail
    require(decoder is None or decoder.eof, "TRUNCATED")


def check(archive, image, member, pin):
    require(re.fullmatch("[0-9a-fA-F]{64}", pin), "BAD_PIN")
    rows = [r for r in inventory() if r["sha256"] == pin.lower() and r["member"] == member]
    require(len(rows) == 1, "UNAUDITED_PAIR")
    row = rows[0]
    with local(archive, ".zip") as src, local(image, ".exe") as exe:
        before = [os.fstat(f.fileno()) for f in (src, exe)]
        require(before[0].st_size == row["size"] <= MAX_ZIP, "ZIP_SIZE")
        require(0 < before[1].st_size <= MAX_IMAGE, "LOCAL_SIZE")
        require(digest(src, MAX_ZIP) == (row["size"], pin.lower()), "ZIP_DIGEST")
        total, boundary = directory(src, row["size"])
        h, crc, n, equal = hashlib.sha256(), 0, 0, True
        with zipfile.ZipFile(src) as z:
            entry = select(z, member, total)
            for data in chunks(src, z, entry, row["length"], boundary):
                n += len(data)
                require(n <= row["length"], "EXPANSION_LIMIT")
                h.update(data)
                crc = zlib.crc32(data, crc)
                equal &= exe.read(len(data)) == data
            require(n == row["length"] and crc == entry.CRC and h.hexdigest() == row["image"],
                    "BAD_MEMBER")
            equal &= not exe.read(1)
        count, actual = digest(exe, MAX_IMAGE)
        require(digest(src, MAX_ZIP) == (row["size"], pin.lower()), "ZIP_CHANGED")
        for f, path, old in zip((src, exe), (archive, image), before):
            for new in (os.fstat(f.fileno()), path.lstat()):
                require(os.path.samestat(old, new) and old.st_mtime_ns == new.st_mtime_ns
                        and old.st_size == new.st_size, "FILE_CHANGED")
    equal = equal and count == n and actual == row["image"]
    return dict(archive_url=row["url"], release=row["release"], archive_sha256=pin.lower(),
                member=member, member_sha256=row["image"], member_size=n, local_name=image.name,
                local_sha256=actual, local_size=count, bytes_equal=equal,
                role=row["role"] if equal else "unknown", version=row["version"] if equal else None,
                version_source=row["version_source"] if equal else "unknown",
                trust_source="operator_pin_and_static_audit", independent_source_verified=False,
                release_signature_verified=False, publisher_verified=False, admission=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--member", required=True)
    parser.add_argument("--archive-sha256", required=True)
    args = parser.parse_args()
    try:
        result = check(args.zip, args.exe, args.member, args.archive_sha256)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, struct.error, zlib.error) as e:
        print(json.dumps(dict(error=str(e) if type(e) is ValueError else type(e).__name__,
                              admission=False, publisher_verified=False)))
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["bytes_equal"] else 1


if __name__ == "__main__":
    sys.exit(main())
