"""Prepare a fresh copy for the baseline build. No scripts or build steps run."""
# SPDX-License-Identifier: GPL-3.0-only
import argparse
import shutil
import sys
from pathlib import Path
from check import ROOT, UP, verify_sources

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("destination", type=Path, help="New directory outside the starter")
dest = parser.parse_args().destination.resolve()
if dest.is_relative_to(ROOT) or dest.exists() or not dest.parent.is_dir():
    sys.exit("Use a NEW directory outside this workspace with an existing parent.")
verify_sources()
source = UP / "portmaster"
dest.mkdir()
shutil.copytree(source / "windows_kext", dest / "windows_kext")
shutil.copyfile(source / "LICENSE", dest / "LICENSE")
for f in (dest / "windows_kext").rglob("*"):
    if f.is_file() and f.read_bytes() != (source / f.relative_to(dest)).read_bytes():
        sys.exit("Copy mismatch: " + str(f))
print(f"Staged in {dest}. No build, installation or network changes.")
