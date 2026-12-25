// SPDX-License-Identifier: GPL-3.0-only

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, Receiver, TryRecvError},
    },
    time::{Duration, Instant},
};

// Each refresh owns a fresh receiver. Replacing it retires the previous
// generation even when the new path and revision are identical (ABA).
pub(super) const MAX_AGE: Duration = Duration::from_secs(5);
pub(super) struct Pending<T> {
    rx: Receiver<T>,
    start: Instant,
}
impl<T> Pending<T> {
    fn new(rx: Receiver<T>, start: Instant) -> Self {
        Self { rx, start }
    }
}

// The runtime owns the pipe deadlines. Never let repeated clicks create
// unbounded workers while a retired read is still unwinding.
pub(super) fn spawn<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<Pending<T>> {
    static LIVE: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            LIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let old = LIVE.fetch_add(1, Ordering::Relaxed);
    let slot = Slot;
    if old >= 4 {
        return None;
    }
    let (tx, rx) = mpsc::channel();
    let job = Pending::new(rx, Instant::now());
    std::thread::Builder::new()
        .spawn(move || {
            let result = work();
            drop(slot);
            let _ = tx.send(result);
        })
        .ok()?;
    Some(job)
}

pub(super) fn poll<T>(slot: &mut Option<Pending<T>>, now: Instant) -> Option<Result<T, ()>> {
    let job = slot.as_ref()?;
    let reply = if now.duration_since(job.start) >= MAX_AGE {
        Err(())
    } else {
        match job.rx.try_recv() {
            Ok(value) => Ok(value),
            Err(TryRecvError::Disconnected) => Err(()),
            Err(TryRecvError::Empty) => return None,
        }
    };
    *slot = None;
    Some(reply)
}

// For an explicit operation, preserve ordering and wait for its own outcome.
// No mutable window state may be borrowed across pump().
pub(super) fn wait<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
    mut pump: impl FnMut() -> bool,
) -> Option<T> {
    let job = spawn(work)?;
    loop {
        match job.rx.try_recv() {
            Ok(value) => return Some(value),
            Err(TryRecvError::Disconnected) => return None,
            Err(TryRecvError::Empty) => {
                if !pump() {
                    return None;
                }
            }
        }
    }
}

// A revision number alone survives a service restart. Require fresh
// evidence of the same state and the same local selection after a wait.
pub(super) fn consistent<T: Eq>(before: Option<T>, after: Option<T>) -> Option<T> {
    before.filter(|v| Some(v) == after.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    #[test]
    fn stalled_worker_does_not_own_the_ui_thread() {
        let (release, gate) = channel();
        let mut release = Some(release);
        let main = std::thread::current().id();
        let result = wait(
            move || {
                gate.recv().unwrap();
                std::thread::current().id()
            },
            || {
                assert_eq!(std::thread::current().id(), main);
                if let Some(tx) = release.take() {
                    tx.send(()).unwrap();
                }
                std::thread::yield_now();
                true
            },
        );
        assert!(result.is_some_and(|worker| worker != main));
    }
    #[test]
    fn cancelled_read_cannot_poison_a_reconnected_profile() {
        let (release, gate) = channel();
        let (done, joined) = channel();
        // Keep the first worker alive until the replacement request completed.
        let cancelled = wait(
            move || {
                gate.recv().unwrap();
                done.send(()).unwrap();
                (1, true)
            },
            || false,
        );
        assert!(cancelled.is_none());
        let next = wait(
            || (2, false),
            || {
                std::thread::yield_now();
                true
            },
        );
        release.send(()).unwrap();
        joined.recv().unwrap();
        assert_eq!(next, Some((2, false)));
    }

    #[test]
    fn file_and_profile_changes_cannot_reuse_confirmation() {
        let old = ([1u8; 32], [2u8; 32]);
        for current in [([1; 32], [3; 32]), ([4; 32], [2; 32])] {
            assert!(consistent(Some(old), Some(current)).is_none());
        }
        assert!(consistent(Some(old), None).is_none());
    }

    #[test]
    fn unchanged_revision_is_not_evidence_after_restart() {
        let old = (1, "first.exe", true);
        assert_eq!(consistent(Some(old), None), None);
        for changed in [
            (1, "next.exe", true),
            (1, "first.exe", false),
            (2, "first.exe", true),
        ] {
            assert_eq!(consistent(Some(old), Some(changed)), None);
        }
        assert_eq!(consistent(Some(old), Some(old)), Some(old));
    }

    #[test]
    fn reconnect_cannot_deliver_the_previous_reply() {
        let start = Instant::now();
        let (old, rx) = channel();
        let mut pending = Some(Pending::new(rx, start));
        assert_eq!(poll(&mut pending, start), None);
        // Connection lost, same path and revision on the replacement connection.
        let (new, rx) = channel();
        pending = Some(Pending::new(rx, start));
        assert!(old.send(true).is_err());
        assert_eq!(poll(&mut pending, start), None);
        new.send(false).unwrap();
        assert_eq!(poll(&mut pending, start), Some(Ok(false)));
        assert_eq!(poll(&mut pending, start), None);
    }

    #[test]
    fn disconnect_expiry_and_queued_stale_result_fail_closed() {
        let start = Instant::now();
        let (tx, rx) = channel::<bool>();
        let mut pending = Some(Pending::new(rx, start));
        drop(tx);
        assert_eq!(poll(&mut pending, start), Some(Err(())));
        let (tx, rx) = channel();
        pending = Some(Pending::new(rx, start));
        tx.send(true).unwrap();
        assert_eq!(poll(&mut pending, start + MAX_AGE), Some(Err(())));
        assert!(pending.is_none());
    }

    #[test]
    fn edit_while_hashing_or_waiting_invalidates_result() {
        let (tx, rx) = channel();
        let start = Instant::now();
        let mut pending = Some(Pending::new(rx, start));
        tx.send(true).unwrap();
        drop(pending.take());
        assert_eq!(poll(&mut pending, start), None);
    }
}
