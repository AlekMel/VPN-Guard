# SPDX-License-Identifier: GPL-3.0-only
"""Offline review of a fixed release inventory. Never an enrollment source."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
SNAPSHOT = "c6988e0806bea3ed8b53434dd43f5a4c6606a3e045b2b93ad503a0f94fd9f08c"


def snapshot():
    return tuple([json.loads(line) for line in (HERE / name).read_text("utf8").splitlines()]
                 for name in ("vgp2_release.jsonl", "vgp2_catalog.jsonl"))


def blockers(size):
    return ["NO_EMBEDDED", "NO_CATALOG", "NO_LIVE_BINDING"] + (
        ["SIZE_LIMIT"] if size > 128 * 1024**2 else [])


def review(audit, catalogs):
    # Reconciliation with the reviewed observations only. This digest is
    # a fixture regression check and cannot confer publisher trust.
    data = json.dumps([audit, catalogs], sort_keys=True, allow_nan=False).encode()
    if hashlib.sha256(data).hexdigest() != SNAPSHOT:
        raise ValueError("UNREVIEWED_INVENTORY")
    rows = []
    for package, index in zip(audit, catalogs, strict=True):
        if (index["sha256"] != package["sha256"] or index["catalogs"]
                or not package["url"].endswith('/' + index["tag"] + '/' + index["asset"])
                or any(x.lower().endswith(".cat") for x in index["catalog_or_key_assets"])):
            raise ValueError("REVIEW_CATALOG_SEPARATELY")
        for file in package["files"]:
            name = file["member"].split("/")[-1]
            if name == "xray.exe":
                roles = ["single.carrier", "single.creator", "pair.carrier"]
            elif name == "sing-box.exe":
                roles = ["pair.creator"]
            elif name == "v2rayN.exe":
                roles = []  # controller only
            else:
                continue
            if (file["arch"] != "x64" or file["embedded"] is not False
                    or file["trust"] != "NO_EMBEDDED"):
                raise ValueError("REVIEW_IMAGE_SEPARATELY")
            rows.append(dict(asset=index["asset"], member=file["member"],
                             sha256=file["sha256"], size=file["size"], roles=roles,
                             if_enrolled=blockers(file["size"])))
    return dict(admission=False, app="SEPARATE_EXE_REQUIRED", candidates=rows)


if __name__ == "__main__":
    try:
        print(json.dumps(review(*snapshot()), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print("INVENTORY_ERROR", error, file=sys.stderr)
        sys.exit(2)
    sys.exit(1)
