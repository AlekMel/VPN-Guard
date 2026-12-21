"""Read the pinned dependency graph without invoking a build tool."""
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path
import tomllib
from check import UP, require, verify_sources

ROOT = UP / "portmaster/windows_kext"
REV = "dffa8b03dc4987c278d82e88015ffe96aa8ac317"


def graph():
    lock = tomllib.loads((ROOT / "driver/Cargo.lock").read_text("utf8"))
    packages = {p["name"]: p for p in lock["package"]}
    require(len(packages) == len(lock["package"]), "ambiguous package")
    for name in ("driver", "wdk", "protocol"):
        deps = tomllib.loads((ROOT / name / "Cargo.toml").read_text("utf8"))["dependencies"]
        require(set(deps) == set(packages[name]["dependencies"]), name)
        if name != "protocol":
            require(deps["windows-sys"]["rev"] == REV, name)
    for name, p in sorted(packages.items()):
        source = p.get("source", "")
        if source.startswith("git+"):
            require(source == f"git+https://github.com/microsoft/windows-rs?rev={REV}#{REV}", name)
        elif source:
            require(source == "registry+https://github.com/rust-lang/crates.io-index"
                    and len(p["checksum"]) == 64, name)
        else:
            require(name in {"driver", "wdk", "protocol"}, name)
        children = sorted(p.get("dependencies", ()))
        require(all(child in packages for child in children), name)
        yield name + " " + p["version"] + (" -> " + ", ".join(children) if children else "")


if __name__ == "__main__":
    verify_sources()
    print(*graph(), sep="\n")
