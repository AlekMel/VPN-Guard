"""Offline comparison of an unfiltered Cargo metadata export with the pinned lock."""
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path, PurePosixPath
import hashlib
import json
import sys
import tomllib

from check import require

LOCK_SHA = "ceb43150a9eb94a0457f1e74b5c76c3acfa7ec086720ed700922e4d4fa9d8c1f"
LOCAL = {"driver", "wdk", "protocol"}


def index(rows, field):
    result = {}
    for row in rows:
        key = row[field]
        require(isinstance(key, str) and key and key not in result, "ambiguous identity")
        result[key] = row
    return result


def compare(packages, metadata):
    """Match resolved IDs, including their edges. Never open paths from the JSON."""
    locked = index(packages, "name")
    require(metadata["version"] == 1, "unsupported metadata")
    resolved = metadata["resolve"]
    actual = index(metadata["packages"], "id")
    nodes = index(resolved["nodes"], "id")
    require(nodes.keys() == actual.keys() and resolved["root"] in nodes, "incomplete graph")
    names = {key: p["name"] for key, p in actual.items()}
    active = set(names.values())
    require(len(active) == len(names) and LOCAL <= active <= locked.keys(), "unexpected packages")
    require(names[resolved["root"]] == "driver", "wrong root")
    manifest = PurePosixPath(actual[resolved["root"]]["manifest_path"].replace(chr(92), "/"))
    base = manifest.parent.parent
    for key, p in actual.items():
        name = names[key]
        pin = locked[name]
        require(p["version"] == pin["version"] and p["source"] == pin.get("source"),
                "version or source mismatch")
        if name in LOCAL:
            require(p["source"] is None and
                    p["manifest_path"].replace(chr(92), "/") == str(base / name / "Cargo.toml"),
                    "unexpected local crate")
        else:
            require(bool(p["source"]), "external source missing")
        ids = nodes[key]["dependencies"]
        require(isinstance(ids, list) and len(ids) == len(set(ids)) and set(ids) <= nodes.keys(),
                "invalid edges")
        expected = set(pin.get("dependencies", []))
        require(expected <= locked.keys(), "incomplete lock")
        require({names[x] for x in ids} == expected & active, "edge mismatch")
    reached = set()
    todo = [resolved["root"]]
    while todo:
        key = todo.pop()
        if key not in reached:
            reached.add(key)
            todo.extend(nodes[key]["dependencies"])
    require(reached == nodes.keys(), "disconnected graph")
    return len(active), sorted(locked.keys() - active)


def verify(lock_bytes, metadata):
    require(hashlib.sha256(lock_bytes).hexdigest() == LOCK_SHA, "unexpected driver lock")
    count, missing = compare(tomllib.loads(lock_bytes.decode("utf8"))["package"], metadata)
    require(not missing, "need full unfiltered dependency graph")
    return count


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: driver_metadata.py DRIVER_LOCK METADATA_JSON")
    try:
        count = verify(Path(sys.argv[1]).read_bytes(),
                       json.loads(Path(sys.argv[2]).read_text("utf-8-sig")))
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as err:
        sys.exit("Graph not confirmed (" + type(err).__name__ + ")")
    print(f"Matched {count} packages and dependency edges. No build or ABI verification.")
