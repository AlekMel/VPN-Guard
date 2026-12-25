# SPDX-License-Identifier: GPL-3.0-only
"""Read files only, no guest execution or ETW."""
import argparse
import hashlib
import uuid
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("root", type=Path)
parser.add_argument("--negative", action="store_true", help="require the diagnostics for IDs 3 and 4")
args = parser.parse_args()
root = args.root
kit = root / "paired"
required = {"guard-service.exe", "guard-cli.exe", "vg-image-test.exe",
            "vg-carrier-test.exe", "VpnGuard.sys", "vgam-guest.exe"}
if {p.name for p in kit.iterdir()} != required:
    raise ValueError("unexpected kit contents")
rows = []
provider = uuid.UUID("01a2aee3-68cb-780d-ab9a-30c2e949454d").bytes_le
for name in required:
    data = (kit / name).read_bytes()
    if name == "vgam-guest.exe":
        if args.negative and not all(s in data for s in (b"VGMR1 DIAG", b"no_stamp", b"mapping_unconfirmed")):
            raise ValueError("missing negative diagnostics")
        for tag in [provider, b"VGMR1-Lab-", b"CORRELATED_ONLY", b"StartTraceW\0",
                    b"EnableTraceEx2\0", b"ProcessTrace\0", b"ControlTraceW\0", b"CloseTrace\0"]:
            if tag not in data:
                raise ValueError(f"missing receiver marker {tag!r}")
    elif data != (root / "guest" / name).read_bytes():
        raise ValueError(name)
    if name == "VpnGuard.sys":
        if args.negative and b"IoQueryFileDosDeviceName\0" not in data:
            raise ValueError("missing held path query for negative events")
        if data != (root.with_name(root.name + "-lab") / name).read_bytes() or provider not in data:
            raise ValueError("wrong sender")
    rows.append(hashlib.sha256(data).hexdigest().upper() + "  " + name)
if sorted(rows) != sorted((root / "paired.sha256").read_text("ascii").splitlines()):
    raise ValueError("manifest mismatch")
print("offline kit verified", sum(p.stat().st_size for p in kit.iterdir()))
