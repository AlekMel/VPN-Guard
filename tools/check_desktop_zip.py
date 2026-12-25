# SPDX-License-Identifier: GPL-3.0-only
"""Inspect release contents without executing any binaries."""
from pathlib import Path
import hashlib
import struct
import sys
import zipfile


def debug_entries(b):
    pe = struct.unpack_from("<I", b, 60)[0]
    assert b[pe:pe+4] == b"PE\0\0"
    count = struct.unpack_from("<H", b, pe + 6)[0]
    opt = pe + 24
    assert struct.unpack_from("<H", b, opt)[0] == 523
    rva, size = struct.unpack_from("<II", b, opt + 112 + 6*8)
    if not size:
        return []
    sections = opt + struct.unpack_from("<H", b, pe+20)[0]
    for i in range(count):
        virtual, length, raw = struct.unpack_from("<III", b, sections+40*i+12)
        if virtual <= rva and rva+size <= virtual+length:
            assert size % 28 == 0
            return [struct.unpack_from("<II", b, raw+rva-virtual+k+12)
                    for k in range(0, size, 28)]
    raise ValueError("unmapped debug directory")


def check(path, folder):
    allowed = {"Начните здесь.txt", "components.json", "LICENSE.txt", "SHA256SUMS.txt",
               "guard-service.exe", "guard-cli.exe", "VPN Guard.exe",
               "windows_x86_64_msvc-MIT.txt", "windows-sys-MIT.txt", "windows-targets-MIT.txt"}
    with zipfile.ZipFile(path) as z:
        assert len(z.namelist()) == len(allowed) and set(z.namelist()) == allowed
        m = z.read("SHA256SUMS.txt").decode().splitlines()
        assert len(m) == len(allowed)-1
        assert {line[66:] for line in m} == allowed-{"SHA256SUMS.txt"}
        for line in m:
            f = line[66:]
            b = z.read(f)
            assert hashlib.sha256(b).hexdigest() == line[:64] and b == (folder/f).read_bytes()
            for s in ("-----BEGIN", "--lab-wfp", "lab-driver-reset", "VGTC1", "VGTC2",
                      "VGT2", "VGR2", "VPN Guard: laboratory DNS", ".pdb", "VGOL1...", "VGAM", "VGML1", "VGMR1", "review-hold", "VG94 token=",  "lab-vgam", "vg-image-test", "vg-carrier-test"):
                for enc in ("utf8", "utf-16le"):
                    assert s.encode(enc) not in b, (f, s)
            if f.endswith(".exe"):
                entries = debug_entries(b)
                print(f, "PE debug (type, size)", entries)
                assert all(kind in (13,16,20) for kind, size in entries)
        print("hash and contents verified", len(m), hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O")
    check(Path(sys.argv[1]), Path(sys.argv[2]))
