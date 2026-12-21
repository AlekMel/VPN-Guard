"""Prepare or verify a pristine local copy before building. No build steps run."""
# SPDX-License-Identifier: GPL-3.0-only
import argparse
import hashlib
import json
import stat
import sys
from pathlib import Path
from check import ROOT, UP, require, verify_sources


def baseline():
    data = (ROOT / "third-party.lock.json").read_bytes()
    require(hashlib.sha256(data).hexdigest() ==
            "8681b24f6bc9bbeb42f6efcff882f195a988924ee3a98b1ceaa226159ad7065a",
            "unexpected source manifest")
    return {e["path"]: e["sha256"] for e in json.loads(data)["files"]
            if e["project"] == "portmaster" and
            (e["path"] == "LICENSE" or e["path"].startswith("windows_kext/"))}


def local_mode(path):
    info = path.lstat()
    flags = getattr(info, "st_file_attributes", 0)
    require(not stat.S_ISLNK(info.st_mode) and not flags & (
        stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_OFFLINE), "unsafe entry")
    return info.st_mode


def local_directory(path):
    path = path.absolute()
    require(not path.anchor.startswith(("//", "\\\\")) and ".." not in path.parts,
            "use an explicit local directory")
    for parent in [*reversed(path.parents), path]:
        require(stat.S_ISDIR(local_mode(parent)), "expected directory")
    return path


def check_parents(parents):
    """Reject implicit inputs above a verified copy without reading their content."""
    def mode_or_missing(path):
        try:
            return local_mode(path)
        except FileNotFoundError:
            return None

    for directory in parents:
        for name in ("Cargo.toml", "Directory.Build.props", "Directory.Build.targets",
                     "Directory.Solution.props", "Directory.Solution.targets",
                     "Directory.Build.rsp"):
            require(mode_or_missing(directory / name) is None, "external build input")
        cargo = directory / ".cargo"
        mode = mode_or_missing(cargo)
        if mode is not None:
            require(stat.S_ISDIR(mode), "unexpected Cargo directory type")
            for name in ("config", "config.toml"):
                require(mode_or_missing(cargo / name) is None, "external Cargo config")


def verify_stage(root, pins):
    root = local_directory(root)
    pending = [root]
    missing = set(pins)
    while pending:
        for path in pending.pop().iterdir():
            mode = local_mode(path)
            if stat.S_ISDIR(mode):
                pending.append(path)
                continue
            name = path.relative_to(root).as_posix()
            require(stat.S_ISREG(mode) and name in missing, "unexpected staged file")
            with path.open("rb") as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == pins[name],
                        "staged checksum mismatch")
            missing.remove(name)
    require(not missing, "missing staged file")
    return len(pins)


def prepare(dest, pins):
    parent = local_directory(dest.parent)
    require(dest.name not in ("", ".", "..") and not parent.is_relative_to(ROOT),
            "use a new directory outside the workspace")
    dest.mkdir()
    for name, digest in pins.items():
        src = UP / "portmaster" / name
        local_directory(src.parent)
        require(stat.S_ISREG(local_mode(src)), "unexpected source type")
        data = src.read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, "source changed during staging")
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Only check an existing copy")
    parser.add_argument("--check-parents", action="store_true",
                        help="Reject Cargo and MSBuild inputs above the copy")
    parser.add_argument("destination", type=Path, help="Baseline directory outside the starter")
    args = parser.parse_args()
    pins = baseline()
    if not args.verify:
        verify_sources()
        prepare(args.destination, pins)
    count = verify_stage(args.destination, pins)
    if args.check_parents:
        check_parents(local_directory(args.destination).parents)
    print(f"Verified {count} staged files. No build or installation.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as err:
        sys.exit(f"Stage failed ({type(err).__name__}). Do not build from this copy.")
