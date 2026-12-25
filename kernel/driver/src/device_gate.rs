// SPDX-License-Identifier: GPL-3.0-only
//! One short exclusive borrow. Callouts must never wait for a reentrant caller.
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
// Identity token only. The driver never dereferences a saved FILE_OBJECT.
pub(crate) struct Owner(AtomicUsize, core::sync::atomic::AtomicU64);
impl Owner {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0), core::sync::atomic::AtomicU64::new(0))
    }
    pub(crate) fn connected(&self) -> bool {
        !matches!(self.0.load(Ordering::Acquire), 0 | usize::MAX)
    }
    pub(crate) fn owns(&self, id: usize, key: u64) -> bool {
        id != 0
            && id != usize::MAX
            && key != 0
            && self.0.load(Ordering::Acquire) == id
            && self.1.load(Ordering::Relaxed) == key
    }
    // CREATE and all ownership checks hold the exclusive device lease.
    // CLEANUP may only remove the matching file. Publish its process key first.
    pub(crate) fn open(&self, id: usize, key: u64) -> bool {
        if id == 0
            || id == usize::MAX
            || key == 0
            || self
                .0
                .compare_exchange(0, usize::MAX, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        self.1.store(key, Ordering::Relaxed);
        self.0.store(id, Ordering::Release);
        true
    }
    pub(crate) fn cleanup(&self, id: usize) {
        if id == usize::MAX {
            return;
        }
        let _detached = self
            .0
            .compare_exchange(id, 0, Ordering::AcqRel, Ordering::Acquire);
        #[cfg(feature = "netio-lab")]
        if id != 0 && _detached.is_ok() {
            crate::netio_lab::OVERLAP.detached();
        } else {
            crate::netio_lab::OVERLAP.reject();
        }
    }
}
#[test]
fn late_cleanup_does_not_detach_another_file() {
    let owner = Owner::new();
    assert!(!owner.open(0, 100));
    assert!(!owner.open(11, 0));
    assert!(owner.open(11, 100));
    assert!(!owner.open(12, 200));
    owner.cleanup(12);
    assert!(owner.owns(11, 100));
    assert!(!owner.owns(11, 200));
    assert!(!owner.owns(11, 0));
    assert!(!owner.owns(12, 100));
    owner.cleanup(11);
    assert!(!owner.connected());
    assert!(owner.open(12, 200));
    owner.cleanup(11);
    assert!(owner.owns(12, 200));
    owner.cleanup(12);
    assert!(owner.open(12, 300));
    assert!(!owner.owns(12, 200));
}
#[test]
fn concurrent_open_cannot_replace_the_winner_key() {
    let owner = Owner::new();
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for id in 1..=8 {
            let (o, b) = (&owner, &start);
            threads.push(scope.spawn(move || {
                b.wait();
                o.open(id, id as u64 + 100).then_some(id)
            }));
        }
        let winners: Vec<_> = threads
            .into_iter()
            .filter_map(|t| t.join().unwrap())
            .collect();
        assert_eq!(winners.len(), 1);
        assert!(owner.owns(winners[0], winners[0] as u64 + 100));
    });
}
const BUSY: u8 = 1;
const CLOSED: u8 = 2;
pub(crate) struct Gate(AtomicU8);
pub(crate) struct Lease<'a>(&'a AtomicU8);
impl Gate {
    pub(crate) const fn new() -> Self {
        Self(AtomicU8::new(0))
    }
    fn claim(&self, expected: u8) -> Option<Lease<'_>> {
        self.0
            .compare_exchange(
                expected,
                expected | BUSY,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .ok()
            .map(|_| Lease(&self.0))
    }
    pub(crate) fn enter(&self) -> Option<Lease<'_>> {
        self.claim(0)
    }
    // A held lease rules out CREATE, so the owner can disappear but
    // cannot be replaced between ingress and the final diagnostic check.
    pub(crate) fn route_current(&self, owner: &Owner) -> bool {
        self.0.load(Ordering::Acquire) == BUSY && owner.connected()
    }
    // A held lease blocks teardown, but does not stop unload from closing
    // admission or CLEANUP from detaching the owner while a probe runs.
    pub(crate) fn probe_current(&self, owner: &Owner, id: usize, key: u64) -> bool {
        self.0.load(Ordering::Acquire) == BUSY && owner.owns(id, key)
    }
    #[cfg(feature = "netio-lab")]
    pub(crate) fn leased(&self) -> bool {
        self.0.load(Ordering::Acquire) == BUSY
    }
    pub(crate) fn close(&self) {
        self.0.fetch_or(CLOSED, Ordering::AcqRel);
    }
    pub(crate) fn teardown(&self) -> Option<Lease<'_>> {
        self.claim(CLOSED)
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.0.fetch_and(!BUSY, Ordering::Release);
    }
}

#[test]
fn teardown_excludes_active_callback_and_never_reopens() {
    let gate = Gate::new();
    assert!(gate.teardown().is_none());
    let active = gate.enter().unwrap();
    assert!(gate.enter().is_none());
    gate.close();
    assert!(gate.teardown().is_none());
    drop(active);
    let shutdown = gate.teardown().unwrap();
    gate.close();
    assert!(gate.teardown().is_none());
    drop(shutdown);
    let unload = gate.teardown().unwrap();
    assert!(gate.enter().is_none());
    drop(unload);
    assert!(gate.enter().is_none());
}

#[test]
fn parallel_callbacks_and_retirement_never_overlap() {
    use std::sync::{atomic::AtomicBool, Barrier};
    let gate = Gate::new();
    let start = Barrier::new(9);
    let held = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                start.wait();
                for _ in 0..1024 {
                    if let Some(_lease) = gate.enter() {
                        assert!(!held.swap(true, Ordering::SeqCst));
                        assert!(held.swap(false, Ordering::SeqCst));
                    }
                }
            });
        }
        start.wait();
        gate.close();
        loop {
            if let Some(_lease) = gate.teardown() {
                assert!(!held.load(Ordering::SeqCst));
                break;
            }
            std::thread::yield_now();
        }
    });
    assert!(gate.enter().is_none());
}

#[test]
fn cleanup_and_retirement_during_request_exclude_reopen() {
    let owner = Owner::new();
    let gate = Gate::new();
    let request = gate.enter().unwrap();
    assert!(owner.open(11, 100));
    std::thread::scope(|s| {
        s.spawn(|| owner.cleanup(11));
        s.spawn(|| {
            gate.close();
            assert!(gate.teardown().is_none());
        });
    });
    assert!(!owner.owns(11, 100));
    assert!(gate.enter().is_none());
    drop(request);
    let retired = gate.teardown().unwrap();
    assert!(gate.teardown().is_none());
    drop(retired);
    assert!(gate.enter().is_none());
}
