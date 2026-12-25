// SPDX-License-Identifier: GPL-3.0-only
//! No image bytes, addresses, names or extra file references in retained state.
use core::sync::atomic::{AtomicBool, Ordering};

pub(crate) struct Registration(AtomicBool);
impl Registration {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }
    pub(crate) fn active(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    // Install and drain have one lifecycle owner. Never publish before success.
    pub(crate) fn install(&self, process_ready: bool, register: impl FnOnce() -> bool) {
        if process_ready && register() {
            self.0.store(true, Ordering::Release);
        }
    }
    pub(crate) fn remove(&self, mut unregister: impl FnMut() -> bool) {
        if self.0.swap(false, Ordering::AcqRel) {
            while !unregister() {}
        }
    }
}

// Lab selection only. An exact, case-sensitive component suffix is not identity.
pub(crate) fn target(path: &[u16]) -> bool {
    const SUFFIX: &[u8] = br"\VG-Lab\vg-image-test.exe";
    path.len() >= SUFFIX.len()
        && path[path.len() - SUFFIX.len()..]
            .iter()
            .copied()
            .eq(SUFFIX.iter().copied().map(u16::from))
}

// IMAGE_INFO.Properties, ntddk.h. Require extended information and a
// complete user mapping without all-PID or machine-mismatch flags.
pub(crate) fn full(flags: u32) -> bool {
    flags & ((1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 19)) == 1 << 10
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Evidence {
    Unknown,
    CreationFileMapped,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mapping {
    Off,
    Waiting,
    Seen,
    Lost,
}
impl Mapping {
    pub(crate) fn new(selected: bool) -> Self {
        if selected { Self::Waiting } else { Self::Off }
    }
    pub(crate) fn event(self, file: usize, stream: usize, mapped: Option<(usize, usize)>) -> Self {
        if matches!(self, Self::Off | Self::Lost) {
            return self;
        }
        let Some((f, s)) = mapped else {
            return Self::Lost;
        };
        if f == 0 || s == 0 || file == 0 || stream == 0 {
            return Self::Lost;
        }
        if f != file && s != stream {
            return self;
        } // unrelated module
        if f == file && s == stream && self == Self::Waiting {
            Self::Seen
        } else {
            Self::Lost
        }
    }
    pub(crate) fn result(self) -> Evidence {
        if self == Self::Seen {
            Evidence::CreationFileMapped
        } else {
            Evidence::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Window;
    use super::*;
    use crate::instance::Births;
    const EXE: Option<(usize, usize)> = Some((10, 20));
    #[test]
    fn subscription_and_target_selection() {
        let sub = Registration::new();
        let path: Vec<_> = r"\Device\HarddiskVolume2\VG-Lab\vg-image-test.exe"
            .encode_utf16()
            .collect();
        let other: Vec<_> = r"\Device\HarddiskVolume2\other\vg-image-test.exe"
            .encode_utf16()
            .collect();
        assert!(target(&path));
        assert!(!target(&other));
        assert!(!target(&path[..path.len() - 1]));
        sub.install(false, || panic!());
        sub.install(true, || false);
        assert!(!sub.active());
        sub.remove(|| panic!());
        sub.install(true, || {
            assert!(!sub.active());
            true
        });
        assert!(sub.active());
        let mut calls = 0;
        sub.remove(|| {
            assert!(!sub.active());
            calls += 1;
            calls == 2
        });
        assert_eq!(calls, 2);
        sub.remove(|| panic!());
    }
    #[test]
    fn only_complete_extended_mapping_of_the_create_object() {
        assert!(full(1 << 10));
        for bits in [0, 1 << 8, 1 << 9, 1 << 11, 1 << 19] {
            assert!(!full(if bits == 0 { 0 } else { bits | (1 << 10) }));
        }
        let watch = Mapping::new(true);
        let dll = watch.event(10, 20, Some((30, 40)));
        assert_eq!(dll.result(), Evidence::Unknown);
        let seen = dll.event(10, 20, EXE);
        assert_eq!(seen.result(), Evidence::CreationFileMapped);
        assert_eq!(seen.event(10, 20, Some((30, 40))), seen);
        for lost in [None, Some((11, 20)), Some((10, 21)), EXE] {
            assert_eq!(seen.event(10, 20, lost).result(), Evidence::Unknown);
        }
        assert_eq!(
            Mapping::new(false).event(10, 20, EXE).result(),
            Evidence::Unknown
        );
        assert_eq!(
            watch.event(10, 20, None).event(10, 20, EXE).result(),
            Evidence::Unknown
        );
    }
    #[test]
    fn no_transfer_across_exit_pid_reuse_collision_or_registration() {
        use core::cell::Cell;
        let mut table = Births::<Cell<Mapping>, 2>::new();
        let mut w = Window::<8>::new();
        w.start();
        let deliver = |w: &Window<8>, table: &Births<Cell<Mapping>, 2>, pid, key| {
            if let Some(slot) = w.lookup(pid, key).and_then(|_| table.get(key)) {
                slot.set(slot.get().event(10, 20, EXE));
            }
        };
        deliver(&w, &table, 5, 7); // early
        w.record(5, 7, true);
        table.replace(7, Cell::new(Mapping::new(true)));
        assert_eq!(table.get(7).unwrap().get().result(), Evidence::Unknown);
        deliver(&w, &table, 5, 7);
        assert_eq!(
            table.get(7).unwrap().get().result(),
            Evidence::CreationFileMapped
        );
        w.record(5, 7, false);
        table.remove(7);
        deliver(&w, &table, 5, 7); // late
        w.record(5, 9, true);
        table.replace(9, Cell::new(Mapping::new(true)));
        deliver(&w, &table, 5, 7);
        deliver(&w, &table, 6, 9);
        assert_eq!(table.get(9).unwrap().get().result(), Evidence::Unknown);
        table.replace(11, Cell::new(Mapping::new(true)));
        deliver(&w, &table, 5, 9);
        assert_eq!(table.get(11).unwrap().get().result(), Evidence::Unknown);
        w.record(6, 11, true);
        w.loss();
        deliver(&w, &table, 6, 11);
        assert_eq!(table.get(11).unwrap().get().result(), Evidence::Unknown);
        w.stop();
        table.clear();
        w.start();
        deliver(&w, &table, 6, 11);
        assert!(w.lookup(6, 11).is_none());
    }
}
