// SPDX-License-Identifier: GPL-3.0-only
//! Transient debugger watchpoint, never read by the decision path.
use super::{Stamp, load::Evidence};
use core::sync::atomic::{AtomicU64, Ordering::SeqCst};

const BUSY: u64 = 1;
const MATCHED: u64 = 2;
const SPENT: u64 = 3;

#[repr(C)]
pub(crate) struct Record {
    tag: [u8; 8],
    state: AtomicU64,
    nonce: AtomicU64,
}
const _: () = assert!(core::mem::size_of::<Record>() == 24);

#[used]
pub(crate) static RESULT: Record = Record::new();

pub(crate) struct Attempt<'a>(&'a Record);
impl Record {
    const fn new() -> Self {
        Self {
            tag: *b"VGMR1...",
            state: AtomicU64::new(0),
            nonce: AtomicU64::new(0),
        }
    }
    pub(crate) fn observed(&self, expected: u64) -> bool {
        expected != 0
            && self.state.load(SeqCst) == MATCHED
            && self.nonce.load(SeqCst) == expected
            && self.state.load(SeqCst) == MATCHED
    }
    pub(crate) fn begin(&self) -> Option<Attempt<'_>> {
        if self
            .state
            .compare_exchange(0, BUSY, SeqCst, SeqCst)
            .is_err()
        {
            self.revoke();
            return None;
        }
        Some(Attempt(self))
    }
    pub(crate) fn revoke(&self) {
        if self.state.load(SeqCst) != 0 {
            self.state.store(SPENT, SeqCst);
            self.nonce.store(0, SeqCst);
        }
    }
}
impl Attempt<'_> {
    // The existing one-shot is cleared before debugger output. These are
    // input/output labels from one driver call, not a service receipt.
    pub(crate) fn finish(
        self,
        input: u64,
        reply: u64,
        stamp: Option<Stamp>,
        current: impl FnOnce() -> bool,
        emit: impl FnOnce(u64, u64),
    ) {
        self.publish(reply, stamp);
        let matched = input == reply && self.0.observed(reply);
        drop(self);
        if matched && current() {
            emit(input, reply);
        }
    }

    pub(crate) fn publish(&self, nonce: u64, stamp: Option<Stamp>) {
        let Some(s) = stamp else { return };
        if nonce == 0
            || s.registration == 0
            || s.create == 0
            || s.mapping != Evidence::CreationFileMapped
        {
            return;
        }
        self.0.nonce.store(nonce, SeqCst);
        // Watch this transition only. A concurrent revocation is irreversible.
        if self
            .0
            .state
            .compare_exchange(BUSY, MATCHED, SeqCst, SeqCst)
            .is_err()
        {
            self.0.revoke();
        }
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        self.0.revoke()
    }
}

#[cfg(feature = "app-events")]
pub(crate) mod negative {
    use super::super::load::Mapping;
    use super::{Evidence, Stamp};

    // The creation selector is a suffix. Also require the exact held file
    // name of this guest fixture. Never retain or emit the queried name.
    pub(crate) fn target(path: &[u16]) -> bool {
        path.iter()
            .copied()
            .eq(r"C:\Program Files\VG-Lab\vg-image-test.exe".encode_utf16())
    }

    #[derive(Clone, Copy)]
    pub(crate) enum Review {
        Start,
        First(Mapping, Option<Stamp>),
        Done(u16),
        Silent,
    }
    impl Review {
        pub(crate) fn sample(
            self,
            m: Mapping,
            s: Option<Stamp>,
            exact: impl FnOnce() -> bool,
        ) -> Self {
            if m == Mapping::Off
                || s.is_some_and(|x| {
                    x.registration == 0
                        || x.create == 0
                        || x.mapping != Evidence::Unknown
                        || m == Mapping::Seen
                })
            {
                return Self::Silent;
            }
            match self {
                Self::Start if exact() => Self::First(m, s),
                Self::First(old, before) if old == m && before == s => {
                    Self::Done(if s.is_none() { 3 } else { 4 })
                }
                _ => Self::Silent,
            }
        }
        pub(crate) fn id(self) -> Option<u16> {
            if let Self::Done(id) = self {
                Some(id)
            } else {
                None
            }
        }
    }
}

#[cfg(feature = "app-events")]
impl Attempt<'_> {
    pub(crate) fn reject(
        self,
        input: u64,
        reply: u64,
        id: u16,
        current: impl FnOnce() -> bool,
        emit: impl FnOnce(u16, u64),
    ) {
        // Consume only an unrevoked attempt. Never store a nonce or enter MATCHED.
        if input == 0
            || input != reply
            || !matches!(id, 3 | 4)
            || self
                .0
                .state
                .compare_exchange(BUSY, SPENT, SeqCst, SeqCst)
                .is_err()
        {
            return;
        }
        drop(self);
        if current() {
            emit(id, input);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn stamp() -> Stamp {
        Stamp {
            registration: 1,
            create: 2,
            mapping: Evidence::CreationFileMapped,
        }
    }
    #[test]
    fn one_shot_no_replay_no_stale_result() {
        let t = Record::new();
        assert!(!t.observed(17));
        {
            let a = t.begin().unwrap();
            assert!(!t.observed(17));
            a.publish(17, Some(stamp()));
            assert!(t.observed(17));
            assert!(!t.observed(18));
        }
        assert!(!t.observed(17));
        assert_eq!(t.nonce.load(SeqCst), 0);
        assert!(t.begin().is_none());
    }
    #[test]
    fn no_result_after_overlap_cleanup_or_missing_evidence() {
        for i in 0..8 {
            let t = Record::new();
            t.revoke(); // no previous measurement
            let a = t.begin().unwrap();
            match i {
                0 => a.publish(17, None),
                1 => a.publish(
                    17,
                    Some(Stamp {
                        mapping: Evidence::Unknown,
                        ..stamp()
                    }),
                ),
                2 => a.publish(0, Some(stamp())),
                3 => {
                    t.revoke();
                    a.publish(17, Some(stamp()));
                }
                4 => {
                    assert!(t.begin().is_none());
                    a.publish(17, Some(stamp()));
                }
                5 => {
                    a.publish(17, Some(stamp()));
                    t.revoke();
                }
                6 => {
                    a.publish(17, Some(stamp()));
                    assert!(t.begin().is_none());
                }
                _ => {} // early return or cancellation
            }
            assert!(!t.observed(17));
            drop(a);
            assert_eq!(t.nonce.load(SeqCst), 0);
            assert!(t.begin().is_none());
        }
    }

    #[test]
    fn only_a_current_match_can_emit_after_cleanup() {
        for case in 0..8 {
            let r = Record::new();
            let a = r.begin().unwrap();
            let mut messages = Vec::new();
            if case == 1 {
                r.revoke();
            }
            if case == 2 {
                assert!(r.begin().is_none());
            }
            let s = match case {
                3 => None,
                4 => Some(Stamp {
                    mapping: Evidence::Unknown,
                    ..stamp()
                }),
                _ => Some(stamp()),
            };
            let request = if case == 5 { 123 } else { 77 };
            let response = if case == 6 { 0 } else { 77 };
            a.finish(
                request,
                response,
                s,
                || case != 7,
                |input, reply| {
                    assert_eq!(r.state.load(SeqCst), SPENT);
                    assert_eq!(r.nonce.load(SeqCst), 0);
                    messages.push((input, reply));
                },
            );
            assert_eq!(
                messages.as_slice(),
                if case == 0 { &[(77, 77)][..] } else { &[] },
                "case {case}"
            );
            assert!(r.begin().is_none());
        }
    }

    #[cfg(feature = "app-events")]
    #[test]
    fn only_a_selected_stable_sample_can_explain_unknown() {
        use super::super::load::Mapping::*;
        use super::negative::*;
        let unknown = Some(Stamp {
            mapping: Evidence::Unknown,
            ..stamp()
        });
        let path = |s: &str| target(&s.encode_utf16().collect::<Vec<_>>());
        assert!(path(r"C:\Program Files\VG-Lab\vg-image-test.exe"));
        assert!(!path(r"C:\Other\VG-Lab\vg-image-test.exe"));
        assert!(!path(r"D:\Program Files\VG-Lab\vg-image-test.exe"));
        for (m, st, expected) in [
            (Off, None, None),
            (Waiting, None, Some(3)),
            (Lost, unknown, Some(4)),
            (Seen, Some(stamp()), None),
            (Seen, None, Some(3)),
            (Off, unknown, None),
            (
                Waiting,
                Some(Stamp {
                    create: 0,
                    ..unknown.unwrap()
                }),
                None,
            ),
        ] {
            let first = Review::Start.sample(m, st, || true);
            assert_eq!(first.id(), None);
            assert_eq!(first.sample(m, st, || panic!()).id(), expected);
            assert_eq!(first.sample(Off, st, || panic!()).id(), None);
            assert_eq!(
                Review::Start
                    .sample(m, st, || false)
                    .sample(m, st, || panic!())
                    .id(),
                None
            );
        }
        let first = Review::Start.sample(Waiting, unknown, || true);
        assert_eq!(first.sample(Waiting, None, || panic!()).id(), None);
        assert_eq!(first.sample(Lost, unknown, || panic!()).id(), None);
        assert_eq!(
            first
                .sample(
                    Waiting,
                    Some(Stamp {
                        create: 7,
                        ..unknown.unwrap()
                    }),
                    || panic!()
                )
                .id(),
            None
        );
    }

    #[cfg(feature = "app-events")]
    #[test]
    fn negative_consumes_busy_without_publishing_a_match() {
        for id in [3, 4] {
            for case in 0..7 {
                let r = Record::new();
                let a = r.begin().unwrap();
                if case == 1 {
                    r.revoke();
                }
                if case == 2 {
                    assert!(r.begin().is_none());
                }
                let mut writes = Vec::new();
                a.reject(
                    if case == 3 { 0 } else { 17 },
                    if case == 4 { 18 } else { 17 },
                    if case == 6 { 2 } else { id },
                    || case != 5,
                    |stage, n| {
                        assert_eq!(r.state.load(SeqCst), SPENT);
                        assert_eq!(r.nonce.load(SeqCst), 0);
                        writes.push((stage, n));
                    },
                );
                assert_eq!(writes, if case == 0 { vec![(id, 17)] } else { vec![] });
                assert!(!r.observed(17) && r.begin().is_none());
            }
        }
    }
}
