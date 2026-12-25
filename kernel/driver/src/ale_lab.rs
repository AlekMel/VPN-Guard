// SPDX-License-Identifier: GPL-3.0-only
//! Debugger-only, one arm per loaded image. No callout or READ consumes the result.
use super::{Arrival, EndpointRecord, Policy};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub(crate) const BLOCK: u64 = 1;
pub(crate) const NO_WRITE: u64 = 2;
pub(crate) const MISSING: u64 = 4;
pub(crate) const EARLY: u64 = 8;
const OPEN: u64 = 16;
const BUSY: u64 = 32;
const ENTERED: u64 = 64;
pub(crate) const SEALED: u64 = 256;
pub(crate) const UNKNOWN: u64 = u64::MAX;

#[repr(C)]
pub(crate) struct Trace {
    tag: [u8; 8],
    state: AtomicU64,
    arm: AtomicU64,
    tick: AtomicU64,
    generation: AtomicU64,
    // Transient only. Never dump this field. Cleared on finish/cancellation.
    endpoint: AtomicU64,
}
const _: () = assert!(core::mem::size_of::<Trace>() == 48);

impl Trace {
    pub(super) const fn new() -> Self {
        Self {
            tag: *b"VGAL1...",
            state: AtomicU64::new(0),
            arm: AtomicU64::new(0),
            tick: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            endpoint: AtomicU64::new(0),
        }
    }
    fn step(&self, from: u64, to: u64) -> bool {
        self.state
            .compare_exchange(from, to, SeqCst, SeqCst)
            .is_ok()
    }
    pub(crate) fn conflict(&self) {
        self.state.store(UNKNOWN, SeqCst);
        self.endpoint.store(0, SeqCst);
    }
    pub(crate) fn reopen(&self) {
        if self.state.load(SeqCst) != 0 {
            self.conflict()
        }
    }
    pub(crate) fn cancel(&self) {
        let s = self.state.load(SeqCst);
        if s != 0 && s < SEALED {
            self.conflict()
        }
    }
    pub(super) fn arm(&self, id: u64, tick: u64, generation: u64) {
        if !self.step(0, BUSY) {
            return self.conflict();
        }
        self.arm.store(id, SeqCst);
        self.tick.store(tick, SeqCst);
        self.generation.store(generation, SeqCst);
        if !self.step(BUSY, OPEN) {
            self.conflict()
        }
    }
    pub(crate) fn closed(&self, endpoint: u64) {
        let s = self.state.load(SeqCst);
        if s == 0 || s >= SEALED {
            return;
        }
        if s == BUSY || endpoint == 0 {
            return self.conflict();
        }
        if s == OPEN || endpoint != self.endpoint.load(SeqCst) {
            return;
        }
        if s == ENTERED || s & EARLY != 0 || !self.step(s, s | EARLY) {
            self.conflict()
        }
    }
    pub(super) fn finish(&self, id: u64, now: u64) {
        let s = self.state.load(SeqCst);
        if self.arm.load(SeqCst) != id
            || self.tick.load(SeqCst) != now
            || !(OPEN..BUSY).contains(&s)
            || !self.step(s, SEALED | (s - OPEN))
        {
            self.conflict()
        }
        self.endpoint.store(0, SeqCst);
    }
    #[cfg(test)]
    pub(crate) fn value(&self) -> u64 {
        self.state.load(SeqCst)
    }
}
impl Arrival<'_> {
    pub(crate) fn lab_enter(&self, endpoint: u64) {
        let t = &self.epochs.lab;
        let s = t.state.load(SeqCst);
        if s == 0 || s >= SEALED {
            return;
        }
        if self.generation != t.generation.load(SeqCst) || !t.step(OPEN, BUSY) {
            return t.conflict();
        }
        t.endpoint.store(endpoint, SeqCst);
        if t.step(BUSY, ENTERED) {
            self.claimed.set(true);
        } else {
            t.conflict()
        }
    }
}
impl Policy {
    // Called only under the Device lease. Unbound traffic cannot be labelled
    // as a missing-field observation for this owner.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lab_block(
        &self,
        a: &Arrival<'_>,
        pid: u64,
        birth: Option<u64>,
        peer: EndpointRecord,
        action: Option<bool>,
        complete: bool,
        reauth: bool,
    ) {
        let t = &a.epochs.lab;
        let Some(w) = &self.diagnostic else {
            return t.cancel();
        };
        let q = w.request;
        if !a.claimed.replace(false)
            || q.id != t.arm.load(SeqCst)
            || q.session != self.session
            || pid != u64::from(q.pid)
            || birth != Some(q.birth)
            || peer.protocol != 6
            || peer.family != q.family
            || peer.address != q.address
            || peer.port != q.port
            || reauth
        {
            return t.conflict();
        }
        let kind = match action {
            Some(true) => BLOCK,
            Some(false) => NO_WRITE,
            None => return t.conflict(),
        };
        if !t.step(ENTERED, OPEN | kind | if complete { 0 } else { MISSING }) {
            t.conflict()
        }
    }
}

impl super::Flow {
    pub(crate) fn lab_complete(self) -> bool {
        self.complete()
    }
}
