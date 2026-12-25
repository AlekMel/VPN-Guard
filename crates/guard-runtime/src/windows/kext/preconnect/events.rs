// SPDX-License-Identifier: GPL-3.0-only
//! No network, authorization or wire decoder. Input after arm must come
//! exclusively from the same authenticated kernel file, never from IPC.
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Report {
    Rejected,
    InstanceOnly,
    NoAle,
    AleOnly,
    Paired,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Scope {
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub last: u64,
    pub deadline: u64,
    pub pid: u32,
    pub birth: u64,
    pub created: u64,
    pub approval: [u8; 32],
    pub epoch: u64,
    pub peer: SocketAddr,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Owner {
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub last: u64,
    pub deadline: u64,
    pub pid: u32,
    pub birth: u64,
}

impl Scope {
    pub(crate) fn owner(self) -> Owner {
        let Self {
            session,
            network,
            revision,
            last,
            deadline,
            pid,
            birth,
            ..
        } = self;
        Owner {
            session,
            network,
            revision,
            last,
            deadline,
            pid,
            birth,
        }
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Flow {
    pub endpoint: u64,
    pub handle: u64,
    pub generation: u64,
    pub compartment: u32,
    pub local: SocketAddr,
    pub peer: SocketAddr,
}
#[derive(Clone, Copy)]
pub(crate) struct Event {
    pub owner: Owner,
    pub arm: u64,
    pub sequence: u64,
    pub at: u64,
    pub flow: Flow,
}
/// Kernel must atomically recheck closure, event loss, process and generations
/// at readback. Sequence numbers are per arm, not global WFP event numbers.
#[derive(Clone, Copy)]
pub(crate) struct Snapshot {
    pub owner: Owner,
    pub arm: u64,
    pub floor: u64,
    pub armed_at: u64,
    pub live: bool,
    pub ale: Option<Event>,
    pub send: Option<(Event, u64)>,
}
/// Captured synchronously before the connect attempt, on the same device file.
#[derive(Clone, Copy)]
pub(crate) struct Arm {
    pub owner: Owner,
    pub id: u64,
    pub floor: u64,
    pub at: u64,
}
pub(crate) struct Attempt {
    scope: Scope,
    start: u64,
    armed: Option<Arm>,
}

fn usable(addr: SocketAddr) -> bool {
    let ip = addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast() && v.octets()[0] != 0 && v.octets()[0] < 224,
            IpAddr::V6(v) => {
                v.to_ipv4().is_none()
                    && !v.is_unicast_link_local()
                    && matches!(addr, SocketAddr::V6(a) if a.scope_id() == 0 && a.flowinfo() == 0)
            }
        }
}

impl Attempt {
    pub(crate) fn new(scope: Scope, start: u64) -> Option<Self> {
        (start.checked_add(3) == Some(scope.deadline)
            && scope.pid != 0
            && scope.approval != [0; 32]
            && usable(scope.peer)
            && [
                scope.session,
                scope.network,
                scope.revision,
                scope.last,
                scope.birth,
                scope.created,
                scope.epoch,
            ]
            .iter()
            .all(|n| *n != 0 && *n != u64::MAX))
        .then_some(Self {
            scope,
            start,
            armed: None,
        })
    }

    /// Only a new kernel-issued arm can open this window. Neither the VG01
    /// request number nor a timestamp can substitute for the event cursor.
    pub(crate) fn arm(mut self, ack: Arm, current: Scope, now: u64) -> Option<Self> {
        if self.armed.is_some()
            || current != self.scope
            || ack.owner != current.owner()
            || ack.id == 0
            || ack.floor.checked_add(2).is_none()
            || !(self.start..=now).contains(&ack.at)
            || now >= current.deadline
        {
            return None;
        }
        self.start = now; // Never accept a clock rollback after the arm response.
        self.armed = Some(ack);
        Some(self)
    }

    /// Consuming the attempt forbids a second read or a late upgrade.
    /// VG01 has no arm operation or endpoint readback.
    pub(crate) fn finish(self, snapshot: Option<Snapshot>, current: Scope, now: u64) -> Report {
        let s = self.scope;
        if s != current || !(self.start..s.deadline).contains(&now) {
            return Report::Rejected;
        }
        let (ack, k) = match (self.armed, snapshot) {
            (None, None) => return Report::InstanceOnly,
            (Some(ack), Some(k)) => (ack, k),
            _ => return Report::Rejected,
        };
        if !k.live
            || k.owner != ack.owner
            || k.arm != ack.id
            || k.floor != ack.floor
            || k.armed_at != ack.at
            || now < ack.at
        {
            return Report::Rejected;
        }
        let Some(a) = k.ale else {
            return if k.send.is_none() {
                Report::NoAle
            } else {
                Report::Rejected
            };
        };
        let f = a.flow;
        if a.owner != k.owner
            || a.arm != k.arm
            || a.sequence != k.floor + 1
            || !(k.armed_at..=now).contains(&a.at)
            || f.peer != s.peer
            || !usable(f.local)
            || f.local.is_ipv4() != s.peer.is_ipv4()
            || f.handle == 0
            || f.endpoint == 0
            || f.generation == 0
            || f.generation == u64::MAX
            || f.compartment == 0
        {
            return Report::Rejected;
        }
        let Some((b, bytes)) = k.send else {
            return Report::AleOnly;
        };
        if b.owner != k.owner
            || b.arm != k.arm
            || b.sequence != k.floor + 2
            || !(a.at..=now).contains(&b.at)
            || b.flow != f
            || bytes == 0
        {
            return Report::Rejected;
        }
        Report::Paired
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
