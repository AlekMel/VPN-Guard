// SPDX-License-Identifier: GPL-3.0-only
//! Single-use correlation of two WFP observations. Never a permit.
use super::{Observation, Phase, Policy};
use core::sync::atomic::{AtomicU64, Ordering};
use protocol::abi::EndpointRecord;

#[cfg(feature = "ale-lab")]
#[path = "ale_lab.rs"]
pub(crate) mod lab;

// Closures must invalidate even when Device is busy. Collisions can only
// discard a sample. An unidentifiable close invalidates every bucket.
#[cfg_attr(feature = "ale-lab", repr(C))]
pub(crate) struct Epochs {
    #[cfg(feature = "ale-lab")]
    pub(crate) lab: lab::Trace,
    unknown: AtomicU64,
    slots: [AtomicU64; 128],
    flows: [AtomicU64; 128],
}
#[derive(Clone, Copy)]
pub(crate) struct Ticket {
    endpoint: u64,
    sequence: u64,
    flow: u64,
    incarnation: u64,
    unknown: u64,
}

// Capture before parsing fields or requesting Device. A callback can be
// preempted before both, and handles and tuples can recur after reopen.
pub(crate) struct Arrival<'a> {
    epochs: &'a Epochs,
    #[cfg(feature = "ale-lab")]
    claimed: core::cell::Cell<bool>,
    generation: u64,
}
impl Epochs {
    pub(crate) fn arrival(&self) -> Arrival<'_> {
        Arrival {
            epochs: self,
            #[cfg(feature = "ale-lab")]
            claimed: core::cell::Cell::new(false),
            generation: self.unknown.load(Ordering::Acquire),
        }
    }

    pub const fn new() -> Self {
        Self {
            #[cfg(feature = "ale-lab")]
            lab: lab::Trace::new(),
            unknown: AtomicU64::new(0),
            slots: [const { AtomicU64::new(0) }; 128],
            flows: [const { AtomicU64::new(0) }; 128],
        }
    }
    fn slot(&self, endpoint: u64) -> &AtomicU64 {
        &self.slots[(endpoint ^ (endpoint >> 7) ^ (endpoint >> 32)) as usize % self.slots.len()]
    }
    fn flow_slot(&self, flow: u64) -> &AtomicU64 {
        &self.flows[(flow ^ (flow >> 7) ^ (flow >> 32)) as usize % self.flows.len()]
    }
    fn advance(counter: &AtomicU64) -> Option<u64> {
        let mut old = counter.load(Ordering::Acquire);
        loop {
            let next = old.checked_add(1)?;
            match counter.compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return (next != u64::MAX).then_some(next),
                Err(actual) => old = actual,
            }
        }
    }
    // Only the actual ALE_ENDPOINT_CLOSURE indication is evidence of a close.
    // Other callers rotate the epochs on missing metadata or session change.
    pub(crate) fn endpoint_closed(&self, endpoint: u64) {
        #[cfg(feature = "ale-lab")]
        self.lab.closed(endpoint);
        self.close(endpoint);
    }
    pub fn close(&self, endpoint: u64) {
        Self::advance(if endpoint == 0 {
            &self.unknown
        } else {
            self.slot(endpoint)
        });
    }
    pub fn begin(&self, endpoint: u64, flow: u64) -> Option<Ticket> {
        let unknown = self.unknown.load(Ordering::Acquire);
        if endpoint == 0 || flow == 0 {
            self.close(0);
            return None;
        }
        if unknown == u64::MAX {
            return None;
        }
        // Invalidate both previous identities even if one counter exhausted.
        let sequence = Self::advance(self.slot(endpoint));
        let incarnation = Self::advance(self.flow_slot(flow));
        Some(Ticket {
            endpoint,
            unknown,
            sequence: sequence?,
            flow,
            incarnation: incarnation?,
        })
    }
    fn current(&self, t: Ticket) -> bool {
        self.unknown.load(Ordering::Acquire) == t.unknown
            && self.slot(t.endpoint).load(Ordering::Acquire) == t.sequence
            && self.flow_slot(t.flow).load(Ordering::Acquire) == t.incarnation
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flow {
    pub handle: u64,
    pub compartment: u32,
    pub local: [u8; 16],
    pub port: u16,
    pub peer: EndpointRecord,
}

impl Flow {
    fn complete(self) -> bool {
        let valid = |a: [u8; 16]| match self.peer.family {
            4 => {
                a[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]
                    && !matches!(a[12], 0 | 127 | 224..=255)
            }
            // No zone information for scoped addresses in this observation.
            6 => {
                a[..12] != [0; 12]
                    && a[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255]
                    && a[0] != 255
                    && !(a[0] == 254 && a[1] & 0xc0 == 0x80)
            }
            _ => false,
        };
        self.handle != 0
            && self.compartment != 0
            && self.port != 0
            && self.peer.port != 0
            && self.peer.protocol == 6
            && valid(self.local)
            && valid(self.peer.address)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Owner {
    session: u64,
    network: u64,
    revision: u64,
    pid: u32,
    birth: u64,
    deadline: u64,
}

pub(super) struct Attempt {
    flow: Flow,
    owner: Owner,
    ticket: Ticket,
}

impl Policy {
    fn tcp_owner(&mut self, now: u64) -> Option<Owner> {
        if !self.observe(now) {
            return None;
        }
        let Observation::Sample {
            phase: 2,
            pid,
            birth,
            deadline,
        } = self.carrier
        else {
            return None;
        };
        if !matches!(self.phase, Phase::Active(d) if d == deadline) {
            return None;
        }
        Some(Owner {
            session: self.session,
            network: self.network,
            revision: self.revision,
            pid,
            birth,
            deadline,
        })
    }
    pub(crate) fn note_connect(
        &mut self,
        now: u64,
        flow: Flow,
        ticket: Option<Ticket>,
        pid: u64,
        birth: u64,
    ) {
        let Some(owner) = self.tcp_owner(now) else {
            return;
        };
        if pid != u64::from(owner.pid) || birth != owner.birth || birth == 0 {
            return;
        }
        self.tcp = None;
        let Some(ticket) = ticket else { return };
        let Some((_, records)) = &self.pinned else {
            return;
        };
        if ticket.flow == flow.handle
            && flow.complete()
            && records.endpoints.as_slice() == [flow.peer]
        {
            self.tcp = Some(Attempt {
                flow,
                owner,
                ticket,
            });
        }
    }

    pub(crate) fn watches_flow(&self, handle: u64) -> bool {
        self.tcp.as_ref().is_some_and(|a| a.flow.handle == handle)
    }

    pub(crate) fn consume_stream(
        &mut self,
        now: u64,
        flow: Flow,
        epochs: &Epochs,
        live: impl FnOnce(u64) -> bool,
    ) -> bool {
        if !self.watches_flow(flow.handle) {
            return false;
        }
        let Some(a) = self.tcp.take() else {
            return false;
        };
        a.flow == flow
            && self.tcp_owner(now) == Some(a.owner)
            && live(a.owner.birth)
            && epochs.current(a.ticket)
    }
}

#[test]
fn generation_saturates_instead_of_reusing_old_tickets() {
    let epochs = Epochs::new();
    let pending = epochs.begin(7, 55).unwrap();
    epochs.slot(7).store(u64::MAX - 1, Ordering::Release);
    assert!(epochs.begin(7, 55).is_none());
    assert!(epochs.begin(7, 55).is_none());
    assert!(!epochs.current(pending));
    epochs.unknown.store(u64::MAX, Ordering::Release);
    assert!(epochs.begin(8, 55).is_none());
}

use super::wire::{Reply, Request, OUTPUT};

pub(super) struct Window {
    request: Request,
    result: Reply,
    attempt: Option<(Ticket, Flow)>,
}

impl Policy {
    pub(crate) fn armed(&self) -> bool {
        self.diagnostic.is_some()
    }

    // Only the exclusive device owner can enter. Every READ or failed
    // transaction consumes both the window and phase-zero observation.
    pub(crate) fn diagnostic(
        &mut self,
        input: &[u8],
        now: u64,
        epochs: &Epochs,
        current: impl FnOnce(u64) -> bool,
    ) -> Option<[u8; OUTPUT]> {
        let previous = self.diagnostic.take();
        let reply = (|| {
            let q = Request::decode(input)?;
            if !self.observe(now)
                || !matches!(self.phase, Phase::Closed)
                || !self.last_current_status
                || self.last != q.last
                || self.session != q.session
                || self.network != q.network
                || self.revision.checked_add(1) != Some(q.revision)
                || now >= q.deadline
            {
                return None;
            }
            let Observation::Sample {
                phase: 0,
                pid,
                birth,
                deadline,
            } = self.carrier
            else {
                return None;
            };
            if (pid, birth, deadline) != (q.pid, q.birth, q.deadline) {
                return None;
            }
            if q.id == 0 {
                if previous.is_some() || now.checked_add(3) != Some(deadline) || !current(birth) {
                    return None;
                }
                self.arm_id = self.arm_id.checked_add(1)?;
                // Invalidate an ALE callback that began before this window.
                Epochs::advance(&epochs.unknown)?;
                let result = Reply {
                    id: self.arm_id,
                    at: now,
                    ..Reply::default()
                };
                self.diagnostic = Some(Window {
                    request: Request {
                        id: self.arm_id,
                        ..q
                    },
                    result,
                    attempt: None,
                });
                #[cfg(feature = "ale-lab")]
                epochs.lab.arm(self.arm_id, now, epochs.unknown.load(Ordering::Acquire));
                Some(result.encode(q))
            } else {
                let w = previous?;
                if q != w.request || !current(birth) {
                    return None;
                }
                // Independent snapshot before testing the ordinary endpoint ticket.
                #[cfg(feature = "ale-lab")]
                epochs.lab.finish(q.id, now);
                if w.attempt.is_some_and(|(t, _)| !epochs.current(t)) {
                    return None;
                }
                Some(w.result.encode(q))
            }
        })();
        if self.diagnostic.is_none() {
            #[cfg(feature = "ale-lab")]
            epochs.lab.cancel();
            self.cancel_probe();
        }
        reply
    }

    // The final clock read itself may have invalidated the session even
    // when its whole-second value did not change.
    pub(crate) fn diagnostic_current(
        &self,
        raw: &[u8],
        start: u64,
        end: u64,
        current: impl FnOnce(u64) -> bool,
    ) -> bool {
        Request::decode(raw).is_some_and(|q| {
            self.last_current_status
                && self.session == q.session
                && self.last == q.last
                && (start..q.deadline).contains(&end)
                && current(q.birth)
        })
    }

    pub(crate) fn diag_connect(
        &mut self,
        now: u64,
        flow: Flow,
        ticket: Ticket,
        pid: u64,
        birth: u64,
        arrival: Arrival<'_>,
    ) {
        let epochs = arrival.epochs;
        if arrival.generation != epochs.unknown.load(Ordering::Acquire) || !self.observe(now) {
            return;
        }
        let Some(w) = &mut self.diagnostic else {
            return;
        };
        let q = w.request;
        if now >= q.deadline {
            self.cancel_probe();
            return;
        }
        if pid != u64::from(q.pid)
            || birth != q.birth
            || flow.peer.address != q.address
            || flow.peer.family != q.family
            || flow.peer.port != q.port
        {
            return;
        }
        if w.attempt.is_some()
            || flow.handle != ticket.flow
            || !flow.complete()
            || !epochs.current(ticket)
        {
            self.cancel_probe();
            return;
        }
        w.attempt = Some((ticket, flow));
        w.result = Reply {
            stage: 1,
            local: flow.local,
            port: flow.port,
            compartment: flow.compartment,
            endpoint: ticket.sequence,
            flow: ticket.incarnation,
            generation: ticket.unknown,
            ale_at: now,
            ..w.result
        };
    }

    pub(crate) fn diag_send(
        &mut self,
        now: u64,
        flow: Flow,
        bytes: u64,
        arrival: Arrival<'_>,
        live: impl FnOnce(u64) -> bool,
    ) {
        let epochs = arrival.epochs;
        if arrival.generation != epochs.unknown.load(Ordering::Acquire) || !self.observe(now) {
            return;
        }
        let Some(w) = &mut self.diagnostic else {
            return;
        };
        if now >= w.request.deadline {
            self.cancel_probe();
            return;
        }
        let Some((ticket, expected)) = w.attempt else {
            return;
        };
        if flow.handle != expected.handle {
            return;
        }
        if flow != expected || bytes == 0 || !live(w.request.birth) || !epochs.current(ticket) {
            self.cancel_probe();
            return;
        }
        if w.result.stage == 1 {
            w.result.stage = 2;
            w.result.send_at = now;
            w.result.bytes = bytes;
        }
    }
}
