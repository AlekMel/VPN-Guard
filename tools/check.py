"""Offline checks for the Codex starter. Python 3.11+. No elevation, no network."""
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path, PurePosixPath
import json, csv, hashlib, tomllib, sys, re

ROOT = Path(__file__).resolve().parents[1]
UP = ROOT / "third_party"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def csv_rows(file):
    with (ROOT / file).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream, delimiter=";"))


def verify_sources():
    lock = json.loads((ROOT / "third-party.lock.json").read_text("utf8"))
    require(lock["version"] == 1, "lock version")
    known = set()
    for entry in lock["files"]:
        project = entry["project"]
        spec = lock["projects"][project]
        require(re.fullmatch("[0-9a-f]{40}", spec["commit"]), project)
        name = project + "/" + entry["path"]
        rel = PurePosixPath(name)
        require(not rel.is_absolute() and ".." not in rel.parts and "\\" not in name
                and ":" not in name and name == rel.as_posix() and name not in known, name)
        known.add(name)
        path = UP / rel
        require(not path.is_symlink() and path.resolve().is_relative_to(UP), name)
        data = path.read_bytes()
        blob = hashlib.sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False)
        require(len(data) == entry["size"] and blob.hexdigest() == entry["git_blob"]
                and hashlib.sha256(data).hexdigest() == entry["sha256"], "modified " + name)
    extras = {"pia/COPYING.GPL3": "portmaster/LICENSE",
              "amnezia/COPYING.MPL2": "mullvad/LICENSE-MPL.txt"}
    for copy, src in extras.items():
        require((UP / copy).read_bytes() == (UP / src).read_bytes(), copy)
    contents = list(UP.rglob("*"))
    require(not any(x.is_symlink() for x in contents), "symlink in third_party")
    actual = {p.relative_to(UP).as_posix() for p in contents if p.is_file()}
    require(actual == known | extras.keys(), f"unexpected files {actual - known - extras.keys()}")
    require(len(known) == 273 and len(lock["projects"]) == 9, "unexpected manifest")
    print(f"Git blobs + SHA256 OK: {len(known)} files / {len(lock['projects'])} projects")
    return known


def main():
    known = verify_sources()
    rows = csv_rows("docs/FILES.csv")
    require(len(rows) == len(known) and {r["path"] for r in rows} == known, "FILES.csv")
    checks = csv_rows("docs/ANCHORS.csv")
    for r in checks:
        require(r["path"] in known, r["path"])
        lines = (UP / r["path"]).read_text("utf8").splitlines()
        n = int(r["line"])
        require(0 < n <= len(lines) and lines[n-1].strip() == r["anchor"], r["path"])
    print(f"Source map OK: {len(checks)} anchors")
    data = (ROOT / "docs/TZ.md").read_bytes()
    require(hashlib.sha256(data).hexdigest() ==
            "f7d28453c9c0e9a8c22c43b059feeee1ba53258fac0d3c5e4a24dea62c52f1e9", "TZ.md")
    spec = [line.split("|")[1:4] for line in data.decode("utf8").splitlines()
            if re.match(r"^\| T\d\d \|", line)]
    cases = csv_rows("lab/acceptance.csv")
    require(len(spec) == len(cases) == 34, "case count")
    for i, (src, row) in enumerate(zip(spec, cases), 1):
        require(row["id"] == f"T{i:02}" and [x.strip() for x in src] ==
                [row["id"], row["Сценарий"], row["Критерий"]], str(i))
        require(row["Статус"] in ("PASS", "NOT_RUN", "FAIL", "INCONCLUSIVE"), str(i))
        if row["Статус"] == "PASS":
            require(row["Путь к отчёту"] and row["Сборка"], "missing report: " + row["id"])
    config = tomllib.loads((ROOT / "examples/policy.example.toml").read_text("utf8"))
    require(config["schema_version"] == 2 and not config["allow_direct_relay"]
            and config["default_action"] == "vpn_only" and config["unknown_owner"] == "block"
            and config["apps"][0]["dns"] == "verified_app_doh", "example")
    for name in ("README.md", "AGENTS.md", "SPEC.md", "PLAN.md", "STATUS.md",
                 "docs/IMPLEMENTATION.md", "docs/SOURCE-MAP.md", "docs/BUILD.md",
                 "lab/RUNBOOK.md", "lab/report.example.json", "Cargo.toml", "Cargo.lock"):
        require((ROOT / name).is_file(), name)
    print("Spec + example + 34 case definitions OK. No Windows acceptance tests were run.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, IndexError) as err:
        sys.exit(f"ERROR: {err}")
