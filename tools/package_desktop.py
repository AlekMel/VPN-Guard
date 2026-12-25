# SPDX-License-Identifier: GPL-3.0-only
"""Build a user-mode preview. Never package private data or a kernel binary."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

TARGET = "x86_64-pc-windows-msvc"


def output(*args):
    return subprocess.check_output(args, encoding="utf-8").strip()


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package(name):
    if not name or any(not (c.isascii() and (c.isalnum() or c in "-_")) for c in name):
        raise ValueError("Use a new simple folder name under work")
    dest = Path("work") / name
    archive = dest.with_suffix(".zip")
    if archive.exists() or dest.exists():
        raise FileExistsError("Choose a new package name. Existing builds are preserved.")
    # A clean Windows guest has no Visual C++ redistributable. Keep this
    # setting local to the desktop build, including its target dependencies.
    env = os.environ.copy()
    flags = env.get("CARGO_ENCODED_RUSTFLAGS", "\x1f".join(env.get("RUSTFLAGS", "").split()))
    env["CARGO_ENCODED_RUSTFLAGS"] = (flags + "\x1f-Ctarget-feature=+crt-static\x1f-Clink-arg=/DEBUG:NONE").lstrip("\x1f")
    subprocess.run(["cargo", "build", "--release", "--locked", "--offline",
                    "-p", "guard-ui", "-p", "guard-runtime", "--target", TARGET], check=True, env=env)
    metadata = json.loads(output("cargo", "metadata", "--locked", "--offline",
                                 "--format-version", "1", "--filter-platform", TARGET))
    packages = {p["id"]: p for p in metadata["packages"]}
    graph = {n["id"]: n["dependencies"] for n in metadata["resolve"]["nodes"]}
    pending = [next(k for k, p in packages.items() if p["name"] == "guard-ui")]
    included = {}
    while pending:
        key = pending.pop()
        if key in included:
            continue
        p = packages[key]
        included[key] = {field: p[field] for field in ("name", "version", "license")}
        pending.extend(graph[key])
    build = Path(metadata["target_directory"]) / TARGET / "release"
    for binary in ("guard-ui.exe", "guard-service.exe", "guard-cli.exe"):
        if b"vcruntime140.dll" in (build / binary).read_bytes().lower():
            raise ValueError(f"{binary} still needs the Visual C++ runtime DLL")
    dest.mkdir(parents=True)
    for source, target in [(build / "guard-ui.exe", "VPN Guard.exe"),
                           (build / "guard-service.exe", "guard-service.exe"),
                           (build / "guard-cli.exe", "guard-cli.exe"),
                           ("LICENSE", "LICENSE.txt"),
                           ("docs/DESKTOP-START.md", "Начните здесь.txt")]:
        shutil.copyfile(source, dest / target)
    for key in included:
        p = packages[key]
        if p["source"]:
            if p["license"] != "MIT OR Apache-2.0":
                raise ValueError("Review license before packaging")
            shutil.copyfile(Path(p["manifest_path"]).with_name("license-mit"),
                            dest / (p["name"] + "-MIT.txt"))
    info = dict(target=TARGET, rustc=output("rustc", "-V"), cargo=output("cargo", "-V"),
                components=sorted(included.values(), key=lambda x: x["name"]))
    (dest / "components.json").write_text(json.dumps(info, indent=2), encoding="utf8")
    (dest / "SHA256SUMS.txt").write_text(
        "".join(f"{checksum(f)}  {f.name}\n" for f in sorted(dest.iterdir())), encoding="utf8")
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(dest.iterdir()):
            z.write(f, f.name)
    print(archive, checksum(archive))


if __name__ == "__main__":
    package(sys.argv[1] if len(sys.argv) > 1 else "VPN-Guard-Service-x64")
