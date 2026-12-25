# SPDX-License-Identifier: GPL-3.0-only
"""Offline review of a two-uplink trial folder. Never authorizes a trial or traffic."""
import json
from pathlib import Path
import re
import sys

from baseline import compare
from reports import HASH, checksum, filled, local_file, unique_fields


def controls_ok(rows, markers):
    if not isinstance(rows, list) or compare(rows) != "REVIEW":
        return False
    current = {row["marker"].strip() for row in rows}
    if current & markers:
        return False
    markers.update(current)
    dns = [row for row in rows if row["observer"] == "dns"]
    for field in ("resolver", "answer"):
        if not all(filled(row.get(field)) for row in dns):
            return False
        if len({row[field].strip().casefold() for row in dns}) != 2:
            return False
    return True


def evidence_ok(folder, item):
    if not isinstance(item, dict):
        return False
    try:
        path = local_file(folder, item.get("file"))
        return bool(path and path.name.casefold() != "preflight.json"
                    and checksum(path) == item.get("sha256"))
    except (OSError, ValueError):
        return False


def check_series(root, name):
    """Return missing or malformed material. The root must be local and stationary."""
    if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
        return ["run_id"]
    try:
        path = local_file(root, name + "/preflight.json")
        if not path:
            return ["preflight.json"]
        plan = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)
    except (OSError, ValueError, RecursionError):
        return ["preflight.json"]
    if not isinstance(plan, dict) or plan.get("run_id") != name:
        return ["run_id"]
    errors = [k for k in ("windows_build", "configuration", "topology") if not filled(plan.get(k))]
    for k in ("build_sha256", "policy_sha256"):
        if not filled(plan.get(k)) or not HASH.fullmatch(plan[k]):
            errors.append(k)
    components = plan.get("components")
    for k in ("guard", "v2rayN", "core", "tun", "browser"):
        if not isinstance(components, dict) or not filled(components.get(k)):
            errors.append("components/" + k)
    evidence = plan.get("evidence")
    for k in ("isolation", "restore", "console", "calibration", "physical", "before_boot"):
        if not isinstance(evidence, dict) or not evidence_ok(path.parent, evidence.get(k)):
            errors.append(("T14/" if k in ("physical", "before_boot") else "evidence/") + k)
    if "evidence/calibration" not in errors:
        try:
            file = local_file(path.parent, evidence["calibration"]["file"])
            data = json.loads(file.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)
        except (OSError, ValueError, RecursionError):
            data = None
        if not isinstance(data, dict) or data.get("run_id") != name:
            errors.append("calibration/run_id")
        else:
            markers = set()
            for family in ("ipv4", "ipv6"):
                if not controls_ok(data.get(family), markers):
                    errors.append("calibration/" + family)
    return errors


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python tools/vpn_preflight.py RUN_ID")
    issues = check_series(Path(__file__).resolve().parents[1] / "lab" / "private", sys.argv[1])
    if issues:
        print("BLOCKED_ENV", *issues)
        sys.exit(2)
    print("REVIEW: verify evidence independently. No trial executed or approved.")
