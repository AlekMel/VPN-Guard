# SPDX-License-Identifier: GPL-3.0-only
"""Offline role correlation examples. No IPC, networking or grant result."""
from dataclasses import dataclass, replace
import unittest


@dataclass(frozen=True)
class Process:
    image: str  # opaque fixture identity, never an executable name
    pid: int
    created: int
    boot: int
    sid: int
    session: int


@dataclass(frozen=True)
class Context:
    run: int
    service: int
    revision: int
    generation: int


@dataclass(frozen=True)
class Evidence:
    context: Context
    process: Process
    resource: tuple


@dataclass(frozen=True)
class Case:
    context: Context
    app: Process
    carrier: Process
    creator: Process
    tcp: tuple
    tun: tuple
    owners: tuple[Evidence, ...]
    creations: tuple[Evidence, ...]
    current: tuple[Process, ...]
    arm_end: int
    connect: int
    read_begin: int
    deadline: int


def diagnose(c):
    # Only cross-check preselected fixtures. Never infer identity from READY,
    # DBWIN, peer RX, interface enumeration, or the approved image alone.
    if not (0 < c.arm_end < c.connect < c.read_begin < c.deadline
            and c.arm_end // 10_000_000 == c.read_begin // 10_000_000):
        return "STALE_WINDOW"
    if c.app.image in (c.creator.image, c.carrier.image):
        return "APP_ALIAS"
    if c.creator.image == c.carrier.image and c.creator != c.carrier:
        return "SPLIT_INSTANCE"
    expected = {c.app, c.carrier, c.creator}
    if (len({p.pid for p in expected}) != len(expected)
            or len({(p.boot, p.sid, p.session) for p in expected}) != 1
            or any(c.current.count(p) != 1 for p in expected)):
        return "PROCESS_CHANGED"
    for label, rows, process, resource in (
        ("TCP", c.owners, c.carrier, c.tcp),
        ("TUN", c.creations, c.creator, c.tun),
    ):
        if len(rows) != 1:
            return label + "_UNKNOWN"
        row = rows[0]
        if row.context != c.context:
            return label + "_CONTEXT"
        if row.process != process or row.resource != resource:
            return label + "_MISMATCH"
    return "MODEL_CORRELATED_ONLY"


class Roles(unittest.TestCase):
    def setUp(self):
        a = Process("A", 10, 100, 1, 2, 3)
        b = replace(a, image="B", pid=11, created=101)
        self.tunnel = replace(b, image="C", pid=12, created=102)
        ctx = Context(123, 8, 2, 5)
        tcp = ("tcp", "client", 50001, "observer", 443)
        tun = ("guid", 73, "driver", 1010)  # includes lifecycle marker
        self.case = Case(ctx, a, b, b, tcp, tun, (Evidence(ctx, b, tcp),),
                         (Evidence(ctx, b, tun),), (a, b), 1100, 1200, 1300, 1400)

    def test_single_and_separate_hypothetical_profiles(self):
        c = self.case
        self.assertEqual(diagnose(c), "MODEL_CORRELATED_ONLY")
        rows = (replace(c.creations[0], process=self.tunnel),)
        self.assertEqual(diagnose(replace(c, creations=rows)), "TUN_MISMATCH")
        pair = replace(c, creator=self.tunnel, creations=rows, current=c.current + (self.tunnel,))
        self.assertEqual(diagnose(pair), "MODEL_CORRELATED_ONLY")

    def test_missing_and_ambiguous(self):
        c = self.case
        for n in (0, 2):
            self.assertEqual(diagnose(replace(c, owners=c.owners*n)), "TCP_UNKNOWN")
            self.assertEqual(diagnose(replace(c, creations=c.creations*n)), "TUN_UNKNOWN")

    def test_wrong_owner_or_resource(self):
        c = self.case
        for process in (c.app, self.tunnel, replace(c.carrier, created=900)):
            rows = (replace(c.owners[0], process=process),)
            self.assertEqual(diagnose(replace(c, owners=rows)), "TCP_MISMATCH")
        for resource in (("udp", "client", 50001, "observer", 49173),
                         ("tcp", "client", 50002, "observer", 443)):
            rows = (replace(c.owners[0], resource=resource),)
            self.assertEqual(diagnose(replace(c, owners=rows)), "TCP_MISMATCH")
        self.assertEqual(diagnose(replace(c, tun=c.tun[:3]+(1011,))), "TUN_MISMATCH")

    def test_stale(self):
        c = self.case
        for key in ("run", "service", "revision", "generation"):
            ctx = replace(c.context, **{key: 999})
            rows = (replace(c.creations[0], context=ctx),)
            self.assertEqual(diagnose(replace(c, creations=rows)), "TUN_CONTEXT")
        for change in (dict(connect=1100), dict(deadline=1300),
                       dict(read_begin=10_000_000, deadline=10_000_001)):
            self.assertEqual(diagnose(replace(c, **change)), "STALE_WINDOW")

    def test_process(self):
        c = self.case
        self.assertEqual(diagnose(replace(c, app=c.carrier)), "APP_ALIAS")
        self.assertEqual(diagnose(replace(c, creator=replace(c.carrier, pid=44))), "SPLIT_INSTANCE")
        for key in ("boot", "sid", "session", "created"):
            changed = replace(c.carrier, **{key: 999})
            self.assertEqual(diagnose(replace(c, current=(c.app, changed))), "PROCESS_CHANGED")
        self.assertEqual(diagnose(replace(c, current=(c.app,))), "PROCESS_CHANGED")


if __name__ == "__main__":
    unittest.main()
