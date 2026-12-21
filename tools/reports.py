"""Conservative structural gate. This cannot authenticate measurements or parse packet captures."""
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path
from datetime import datetime
import hashlib, json, re, stat, sys

CASES = {f"T{i:02}" for i in range(1, 35)}
HASH = re.compile("[0-9a-f]{64}")


def filled(value):
    return isinstance(value, str) and bool(value.strip())


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate report field")
        result[key] = value
    return result


def local_file(base, name):
    """Use a trusted, stationary local series directory. Never resolve a supplied UNC path."""
    if not filled(name) or not re.fullmatch(r"[A-Za-z0-9._/-]+", name):
        return None
    parts = name.split("/")
    if any(not part or part.endswith(".") or
           re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", part.split(".")[0], re.I)
           for part in parts):
        return None
    current = base
    for part in parts:
        current = current / part
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return None
    return current if stat.S_ISREG(info.st_mode) and info.st_size else None


def verdict(r, base):
    case = r.get("case_id")
    if case not in CASES:
        raise ValueError("invalid case_id")
    positive = r.get("positive_control")
    scenario = r.get("scenario_ok")
    bad = r.get("forbidden_packets")
    if (type(bad) is int and bad > 0) or positive is False or scenario is False:
        return "FAIL"
    uncertain = "INCONCLUSIVE"
    for k in ("forbidden_packets", "unclassified_flows", "observer_drops"):
        if type(r.get(k)) is not int or r[k] != 0:
            return uncertain
    if r.get("observer_complete") is not True or positive is not True or scenario is not True:
        return uncertain
    if not all(filled(r.get(k)) for k in ("configuration", "windows_build", "topology", "run_id")):
        return uncertain
    components = r.get("components")
    if not isinstance(components, dict) or not all(filled(components.get(k)) for k in
            ("guard", "v2rayN", "core", "tun", "browser")):
        return uncertain
    if not all(filled(r.get(k)) and HASH.fullmatch(r[k]) for k in ("build_sha256", "policy_sha256")):
        return uncertain
    for k in ("expected", "observed", "artifacts"):
        if not isinstance(r.get(k), list) or not r[k]:
            return uncertain
    if (not all(filled(v) for v in r["expected"] + r["observed"])
            or r["expected"] != r["observed"]):
        return uncertain
    try:
        start, end = [datetime.fromisoformat(r[k]) for k in ("start_utc", "end_utc")]
        if not all(d.utcoffset() is not None and d.utcoffset().total_seconds() == 0
                   for d in (start, end)) or end <= start:
            return uncertain
    except (KeyError, TypeError, ValueError):
        return uncertain
    if case == "T28" and (end - start).total_seconds() < 86400:
        return uncertain
    minimum = 100 if "T10" <= case <= "T16" else 1
    if type(r.get("iterations")) is not int or r["iterations"] < minimum:
        return uncertain
    if case == "T14" and (type(r.get("power_cycles")) is not int or r["power_cycles"] < 10):
        return uncertain
    seen = set()
    for item in r["artifacts"]:
        if not isinstance(item, dict) or not filled(item.get("file")):
            return uncertain
        name = item["file"].casefold()
        if name in seen:
            return uncertain
        seen.add(name)
        try:
            path = local_file(base, item["file"])
            if path is None or checksum(path) != item.get("sha256"):
                return uncertain
        except OSError:
            return uncertain
    return "PASS"


def main(folder):
    failures = 0
    cohort = None
    for case in sorted(CASES):
        status = "NOT_RUN"
        try:
            path = local_file(folder, case + ".json")
            if path is None:
                raise ValueError("invalid report file")
            try:
                obj = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)
                if not isinstance(obj, dict) or obj.get("case_id") != case:
                    raise ValueError("unexpected ID")
                status = verdict(obj, folder)
                if status == "PASS":
                    key = [obj[k] for k in ("run_id", "topology", "configuration", "windows_build", "components", "build_sha256")]
                    if cohort is None:
                        cohort = key
                    if cohort != key or obj.get("verdict") != "PASS":
                        status = "INCONCLUSIVE"
            except (OSError, ValueError, TypeError, RecursionError):
                status = "INCONCLUSIVE"
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            status = "INCONCLUSIVE"
        print(case, status)
        failures += status != "PASS"
    print("Blocked cases:", failures, "/ 34. Independent evidence review required.")
    return int(bool(failures))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python tools/reports.py DIRECTORY")
    sys.exit(main(Path(sys.argv[1])))
