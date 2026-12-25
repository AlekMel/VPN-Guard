// SPDX-License-Identifier: GPL-3.0-only
//! Negative checks for the VPN-only catalog. VG01 supplies no trusted
//! GUID-to-LUID mapping, source prefix, compartment or route generation.
//! Matching observations are diagnostic only. Never return an action.
use super::Policy;
use core::sync::atomic::{AtomicIsize, AtomicU64, Ordering};

// Registration and teardown have a single PASSIVE_LEVEL owner. Workers
// see readiness only after both subscriptions, and lose it before cancel.
pub(crate) struct Watches {
    route: AtomicIsize,
    link: AtomicIsize,
}
impl Watches {
    pub const fn new() -> Self {
        Self {
            route: AtomicIsize::new(0),
            link: AtomicIsize::new(0),
        }
    }
    pub fn ready(&self) -> bool {
        self.route.load(Ordering::Acquire) != 0 && self.link.load(Ordering::Acquire) != 0
    }
    pub fn install(
        &self,
        route: impl FnOnce() -> Option<isize>,
        link: impl FnOnce() -> Option<isize>,
        cancel: impl FnMut(isize),
    ) {
        let Some(a) = route().filter(|h| *h != 0) else {
            return;
        };
        self.route.store(a, Ordering::Release);
        let Some(b) = link().filter(|h| *h != 0) else {
            self.drain(cancel);
            return;
        };
        self.link.store(b, Ordering::Release);
    }
    pub fn drain(&self, mut cancel: impl FnMut(isize)) {
        for source in [&self.link, &self.route] {
            let handle = source.swap(0, Ordering::AcqRel);
            if handle != 0 {
                cancel(handle);
            }
        }
    }
}

// There is only one diagnostic slot. Any ALE, close or barrier invalidates
// the previous sample, even if the corresponding Device admission fails.
// Stamp IP *before* admission too, so a delayed packet cannot pair forward.
pub(crate) struct Sequence(AtomicU64);
pub(crate) struct Stamp<'a> {
    sequence: &'a Sequence,
    id: u64,
}
impl Sequence {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    pub fn capture(&self) -> Stamp<'_> {
        Stamp {
            sequence: self,
            id: self.0.load(Ordering::Acquire),
        }
    }
    pub fn advance(&self) -> Stamp<'_> {
        let mut old = self.0.load(Ordering::Acquire);
        loop {
            let id = old.saturating_add(1);
            match self
                .0
                .compare_exchange_weak(old, id, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Stamp { sequence: self, id },
                Err(actual) => old = actual,
            }
        }
    }
}
impl Stamp<'_> {
    pub(crate) fn current(&self) -> bool {
        self.id != 0 && self.id != u64::MAX && self.sequence.0.load(Ordering::Acquire) == self.id
    }
}
use protocol::abi::{FlowClass, Records};

pub(crate) fn vpn_only(records: &Records) -> bool {
    !records.apps.is_empty()
        && records
            .apps
            .iter()
            .all(|app| app.class == FlowClass::VpnOnly)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Interface {
    pub luid: u64,
    pub index: u32,
    pub sub: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Path {
    pub family: u8,
    pub local: Interface,
    pub compartment: u32,
    pub flow: u64,
    pub source: [u8; 16],
    pub destination: [u8; 16],
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row {
    pub guid: [u8; 16],
    pub luid: u64,
    pub index: u32,
    pub source: [u8; 16],
    pub prefix: [u8; 16],
    pub bits: u8,
    pub hop: [u8; 16],
    pub metric: u32,
    pub interface_metric: u32,
    pub protocol: i32,
}

impl Row {
    fn covers(self, path: Path) -> bool {
        let width = if path.family == 4 { 32 } else { 128 };
        if self.bits > width {
            return false;
        }
        let mask = if self.bits == 0 {
            0
        } else {
            (u128::MAX >> (128 - self.bits)) << (width - self.bits)
        };
        u128::from_be_bytes(self.prefix) == (u128::from_be_bytes(path.destination) & mask)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Job {
    pub path: Path,
    guid: [u8; 16],
    at: u64,
    generation: u64,
    scope: (u64, u64, u64),
}

impl Job {
    pub(crate) fn fresh(&self, stamp: Stamp<'_>) -> bool {
        stamp.id == self.generation && stamp.current()
    }

    pub(crate) fn measure(
        self,
        seq: &Sequence,
        mut sample: impl FnMut(Path) -> Option<Row>,
    ) -> Option<(Row, Row)> {
        if !self.fresh(seq.capture()) {
            return None;
        }
        let first = sample(self.path)?;
        if !self.fresh(seq.capture()) {
            return None;
        }
        let second = sample(self.path)?;
        self.fresh(seq.capture()).then_some((first, second))
    }
}

pub(super) struct Pending {
    job: Job,
    checked: bool,
}

impl Policy {
    // A system work item cannot assume a caller's non-default compartment.
    // Even in compartment 1 a constrained lookup is only a negative check.
    pub(crate) fn route_job(&self, stamp: Stamp<'_>) -> Option<Job> {
        let pending = self.path.as_ref()?;
        (!pending.checked && pending.job.path.compartment == 1 && pending.job.fresh(stamp))
            .then_some(pending.job)
    }

    pub(crate) fn finish_route(
        &mut self,
        job: Job,
        now: u64,
        stamp: Stamp<'_>,
        first: Row,
        second: Row,
        current: impl FnOnce() -> bool,
    ) -> bool {
        let sequence = stamp.sequence;
        if self.route_job(stamp) != Some(job) {
            return false;
        }
        if self.active(now).is_none()
            || job.at != now
            || job.scope != (self.session, self.network, self.revision)
            || first != second
            || first.guid != job.guid
            || first.luid != job.path.local.luid
            || first.index != job.path.local.index
            || first.source != job.path.source
            || !first.covers(job.path)
            // Cleanup, retirement and NetIO invalidation do not acquire Device.
            || !current()
            || !job.fresh(sequence.capture())
        {
            // A contradictory response consumes this attempt, never a newer ALE.
            self.path = None;
            return false;
        }
        let Some(pending) = self.path.as_mut() else {
            return false;
        };
        pending.checked = true;
        true
    }
}

impl Policy {
    // At most one observation. Replacement, missing fields and overlap
    // can discard diagnostics but cannot affect authorization.
    pub(crate) fn note_path(
        &mut self,
        now: u64,
        observed: Option<(Path, Interface)>,
        arrival: Stamp<'_>,
    ) {
        self.path = None;
        let Some((path, hop)) = observed else { return };
        let Some(records) = self.active(now) else {
            return;
        };
        if !vpn_only(records) {
            return;
        }
        // Session's dual-stack plan requires one adapter. A matching
        // per-family row cannot compensate for a contradictory peer row.
        // Keep single-family observations diagnostic only.
        let guid = match records.links.as_slice() {
            [link] if link.family == path.family => link.interface_guid,
            [a, b]
                if matches!((a.family, b.family), (4, 6) | (6, 4))
                    && a.interface_guid == b.interface_guid =>
            {
                a.interface_guid
            }
            _ => return,
        };
        if guid == [0; 16]
            || !matches!(path.family, 4 | 6)
            || path.local != hop
            || hop.luid == 0
            || hop.index == 0
            || path.compartment == 0
            || path.source == [0; 16]
            || path.destination == [0; 16]
            || path.flow == 0
            || !arrival.current()
        {
            return;
        }
        self.path = Some(Pending {
            checked: false,
            job: Job {
                path,
                guid,
                at: now,
                generation: arrival.id,
                scope: (self.session, self.network, self.revision),
            },
        });
    }

    pub(crate) fn same_path(
        &mut self,
        now: u64,
        packet: Option<Path>,
        arrival: Stamp<'_>,
        current: impl FnOnce() -> bool,
    ) -> bool {
        let Some(pending) = self.path.take() else {
            return false;
        };
        self.active(now).is_some()
            && pending.checked
            && pending.job.at == now
            && pending.job.scope == (self.session, self.network, self.revision)
            && packet == Some(pending.job.path)
            && current()
            && pending.job.fresh(arrival)
    }
}

#[test]
fn no_reuse_after_sequence_exhaustion() {
    let seq = Sequence(AtomicU64::new(u64::MAX - 2));
    let before = seq.advance();
    assert!(before.current());
    assert!(!seq.advance().current());
    assert!(!before.current());
    assert!(!seq.advance().current());
}
