"""Offline preflight for a fixed two-uplink laboratory. Never awards acceptance."""
# SPDX-License-Identifier: GPL-3.0-only
COMMON = {"host", "wifi", "ethernet", "dns", "site"}
EXPECTED = {("direct", o) for o in COMMON} | {
    ("vpn", o) for o in COMMON | {"tun", "entry", "exit"}
}


def compare(rows):
    pending, markers = EXPECTED.copy(), set()
    for row in rows:
        if not isinstance(row, dict):
            return "INCONCLUSIVE"
        key = row.get("mode"), row.get("observer")
        marker = row.get("marker")
        if (not all(isinstance(s, str) for s in key) or key not in pending
                or not isinstance(marker, str) or not marker.strip() or marker.strip() in markers
                or row.get("seen") is not True or row.get("complete") is not True
                or any(type(row.get(k)) is not int or row[k] != 0 for k in ("drops", "unknown"))):
            return "INCONCLUSIVE"
        pending.remove(key)
        markers.add(marker.strip())
    return "INCONCLUSIVE" if pending else "REVIEW"
