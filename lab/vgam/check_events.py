# SPDX-License-Identifier: GPL-3.0-only
"""Static marker check only. Never load a driver or start a trace."""
import sys
import uuid
from pathlib import Path

GUID = uuid.UUID("01a2aee3-68cb-780d-ab9a-30c2e949454d").bytes_le
IMPORTS = (b"EtwRegister\0", b"EtwWrite\0", b"EtwUnregister\0")


def check(path, events):
    data = path.read_bytes()
    if data[:2] != b"MZ" or data.count(GUID) != int(events):
        raise ValueError(f"{path.name}: provider mismatch")
    if any((name in data) != events for name in IMPORTS):
        raise ValueError(f"{path.name}: ETW import markers mismatch")
    print(path.name, "app-events" if events else "no app-events markers")


if __name__ == "__main__":
    lab, normal, *others = map(Path, sys.argv[1:])
    check(lab, True)
    for binary in (normal, *others):
        check(binary, False)
