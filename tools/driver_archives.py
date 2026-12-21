"""Check registry archives for the pinned driver without extracting or running them."""
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path
import hashlib
import stat
import sys
import tomllib

from check import UP, require
from driver_metadata import LOCK_SHA

LOCK = UP / "portmaster/windows_kext/driver/Cargo.lock"


def registry_pins(data):
    require(hashlib.sha256(data).hexdigest() == LOCK_SHA, "unexpected driver lock")
    packages = tomllib.loads(data.decode("utf8"))["package"]
    return {f"{p['name']}-{p['version']}.crate": p["checksum"] for p in packages
            if p.get("source") == "registry+https://github.com/rust-lang/crates.io-index"}


def redirected(info):
    flags = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(flags & (
        stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE))


def inspect_archives(folder, pins):
    """Use a stable local directory. Only read the expected archive names."""
    root = folder.absolute()
    require(not root.anchor.startswith(("\\\\", "//")), "local directory required")
    for item in [*reversed(root.parents), root]:
        info = item.lstat()
        require(stat.S_ISDIR(info.st_mode) and not redirected(info), "unsafe directory")
    problems = {}
    for name, digest in sorted(pins.items()):
        path = root / name
        try:
            info = path.lstat()
            if redirected(info) or not stat.S_ISREG(info.st_mode):
                problems[name] = "unsafe"
                continue
            with path.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                    problems[name] = "checksum"
        except FileNotFoundError:
            problems[name] = "missing"
        except OSError:
            problems[name] = "unreadable"
    return problems


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: driver_archives.py LOCAL_ARCHIVE_DIRECTORY")
    try:
        pins = registry_pins(LOCK.read_bytes())
        problems = inspect_archives(Path(sys.argv[1]), pins)
    except (OSError, ValueError) as err:
        sys.exit("Check local driver lock and directory (" + type(err).__name__ + ")")
    for name, reason in problems.items():
        print(reason, name)
    print(f"Matched {len(pins) - len(problems)}/{len(pins)} registry archives. "
          "Index, Git sources and build not checked.")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
