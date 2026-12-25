# SPDX-License-Identifier: GPL-3.0-only
"""Offline regression for an explicit, audited project fixture. No GUI or service."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
DIGEST = "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb"


def check(path):
    if (not path.is_absolute() or path.drive.upper() != "C:"
            or path.name.lower() != "xray.exe" or ".." in path.parts
            or any(part.lower() == "users" for part in path.parts)
            or any(p.lstat().st_file_attributes & 0x400 for p in (path, *path.parents))
            or path.stat().st_size != 36195328):
        raise SystemExit("Expected the offline Xray 26.12.22 audit fixture")
    with path.open("rb") as file:
        if hashlib.sha256(file.read(36195329)).hexdigest() != DIGEST:
            raise SystemExit("Wrong Xray audit fixture")


def run(src, original, root):
    check(original)
    fixture = original  # Read-only. Discovery intentionally excludes Users.
    files = ["Cargo.toml", "Cargo.lock", "kernel/protocol/src/observation.rs"]
    crates = ("ui", "runtime", "config", "driver-api", "policy", "vpn", "wfp", "dns", "service")
    for folder in [*(src / "crates" / ("guard-" + n) for n in crates), src / "lab/core-build"]:
        files.append((folder / "Cargo.toml").relative_to(src))
        for sub in ("src", "examples") if folder.name != "core-build" else (".",):
            sources = folder.glob("*.rs") if sub == "." else (folder / sub).rglob("*.rs")
            files.extend(p.relative_to(src) for p in sources)
    for name in files:
        dest = root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / name, dest)
    ui = root / "crates/guard-ui/src"
    # Test visibility only. Retain the actual validators and worker closure.
    for name, funcs in [("search", ["summary"]), ("certificates", ["signed"])]:
        path = ui / f"profile_{name}.rs"
        data = path.read_text(encoding="utf-8")
        for fn in funcs:
            old = f"\nfn {fn}("
            if data.count(old) != 1:
                raise ValueError(fn)
            data = data.replace(old, f"\npub(super) fn {fn}(")
        path.write_text(data, encoding="utf-8")
    with (ui / "profile_draft.rs").open("a", encoding="utf-8") as out:
        out.write("\n" + (HERE / "draft.rs").read_text(encoding="utf-8"))
    with (root / "crates/guard-runtime/src/windows/identity.rs").open("a", encoding="utf-8") as out:
        out.write("\n" + (HERE / "runtime.rs").read_text(encoding="utf-8"))
    model = root / "lab/unsigned-review"
    model.mkdir()
    for name in ("Cargo.toml", "Cargo.lock", "lib.rs", "held.rs", "policy.rs", "tests.rs"):
        shutil.copyfile(HERE.parent / "unsigned-review" / name, model / name)
    with (model / "tests.rs").open("a", encoding="utf-8") as out:
        out.write("\n" + (HERE / "model.rs").read_text(encoding="utf-8"))
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0",
               CARGO_PROFILE_TEST_DEBUG="0", CARGO_TARGET_DIR=str(root / "target"),
               LOCALAPPDATA=str(root / "local"), VG_XRAY_FIXTURE=str(fixture),
               VG_TEST_DIGEST=DIGEST)
    for cwd, args, expected in [(root, ["-p", "guard-ui", "draft_readiness"], "1 passed"),
                                (root, ["-p", "guard-runtime", "draft_readiness"], "1 passed"),
                                (model, ["draft_readiness"], "1 passed")]:
        result = subprocess.run(["cargo", "test", "--lib", "--locked", "--offline",
                                 *args, "--", "--nocapture"], cwd=cwd, env=env,
                                stdout=subprocess.PIPE, check=True, timeout=180)
        sys.stdout.buffer.write(result.stdout)
        sys.stdout.buffer.flush()
        if f"ok. {expected};".encode() not in result.stdout:
            raise RuntimeError("Test not selected")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.platform != "win32":
        raise SystemExit("Windows: run.py SOURCE AUDITED_XRAY_FIXTURE")
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        run(Path(sys.argv[1]).absolute(), Path(sys.argv[2]).absolute(), Path(tmp))
