// SPDX-License-Identifier: GPL-3.0-only
//! Only called with the same authenticated channel for both operations.
use super::{
    events::{Arm, Attempt, Event, Flow, Scope, Snapshot},
    wire::{self, Reply, Request},
};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

pub(crate) fn observe(
    scope: Scope,
    start: u64,
    mut now: impl FnMut() -> u64,
    mut exchange: impl FnMut(&[u8; wire::INPUT]) -> Option<[u8; wire::OUTPUT]>,
    wait: impl FnOnce() -> Option<()>,
) -> Option<(Attempt, Snapshot)> {
    let attempt = Attempt::new(scope, start)?;
    let (family, address) = match scope.peer.ip() {
        IpAddr::V4(a) => (4, a.to_ipv6_mapped().octets()),
        IpAddr::V6(a) => (6, a.octets()),
    };
    let mut q = Request {
        session: scope.session,
        network: scope.network,
        revision: scope.revision,
        last: scope.last,
        deadline: scope.deadline,
        pid: scope.pid,
        birth: scope.birth,
        family,
        address,
        port: scope.peer.port(),
        id: 0,
    };
    if now() != start {
        return None;
    }
    let ack = Reply::decode(&exchange(&q.encode())?, q)?;
    let owner = scope.owner();
    // Session::diagnose requires the whole query in its starting tick.
    // Reject a crossing here too: a rollback before the outer check could
    // otherwise hide a later clock sample taken inside this closure.
    let armed = now();
    if armed != start {
        return None;
    }
    let attempt = attempt.arm(
        Arm {
            owner,
            id: ack.id,
            at: ack.at,
            floor: 0,
        },
        scope,
        armed,
    )?;
    wait()?;
    let read = now();
    if read != start {
        return None;
    }
    q.id = ack.id;
    let r = Reply::decode(&exchange(&q.encode())?, q)?;
    let end = now();
    if end != start || r.ale_at > end || r.send_at > end {
        return None;
    }
    // Successful single-use READ certifies liveness at the kernel snapshot
    // only. Stage encodes the contiguous per-arm prefix (0, ALE, ALE+send).
    let mut snapshot = Snapshot {
        owner,
        arm: r.id,
        floor: 0,
        armed_at: r.at,
        live: true,
        ale: None,
        send: None,
    };
    if r.stage != 0 {
        let local = Ipv6Addr::from(r.local);
        let ip = if family == 4 {
            IpAddr::V4(local.to_ipv4_mapped()?)
        } else {
            IpAddr::V6(local)
        };
        let flow = Flow {
            endpoint: r.endpoint,
            handle: r.flow,
            generation: r.generation,
            compartment: r.compartment,
            local: SocketAddr::new(ip, r.port),
            peer: scope.peer,
        };
        let event = Event {
            owner,
            arm: r.id,
            sequence: 1,
            at: r.ale_at,
            flow,
        };
        snapshot.ale = Some(event);
        if r.stage == 2 {
            snapshot.send = Some((
                Event {
                    sequence: 2,
                    at: r.send_at,
                    ..event
                },
                r.bytes,
            ));
        }
    }
    Some((attempt, snapshot))
}
