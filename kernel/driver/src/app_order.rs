// SPDX-License-Identifier: GPL-3.0-only
//! Registration-local serialization only. No boot ordinal or permission.
#[path = "app_load.rs"]
pub(crate) mod load;
#[path = "app_result.rs"]
pub(crate) mod result;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) registration: u64,
    pub(crate) create: u64,
    pub(crate) mapping: load::Evidence,
}

#[derive(Clone, Copy)]
struct Event {
    sequence: u64,
    pid: usize,
    key: u64,
    create: bool,
}

pub(crate) struct Window<const N: usize> {
    generation: u64,
    running: bool,
    last: u64,
    count: usize,
    events: [Option<Event>; N],
}

impl<const N: usize> Window<N> {
    pub(crate) const fn new() -> Self {
        Self {
            generation: 0,
            running: false,
            last: 0,
            count: 0,
            events: [None; N],
        }
    }
    pub(crate) fn start(&mut self) {
        self.stop();
        if let Some(g) = self.generation.checked_add(1) {
            self.generation = g;
            self.last = 0;
            self.running = N != 0;
        }
    }
    pub(crate) fn stop(&mut self) {
        self.running = false;
        self.count = 0;
        self.events.fill(None);
    }
    // A known gap ends the usable suffix. Do not restart numbering.
    pub(crate) fn loss(&mut self) {
        if self.running {
            // Reserve a missing sequence even when no event can be retained.
            let Some(next) = self.last.checked_add(1) else {
                self.stop();
                return;
            };
            self.last = next;
            self.count = 0;
        }
    }

    pub(crate) fn record(&mut self, pid: usize, key: u64, create: bool) {
        if !self.running {
            return;
        }
        if pid == 0 || key == 0 {
            self.loss();
            return;
        }
        let Some(sequence) = self.last.checked_add(1) else {
            self.stop();
            return;
        };
        self.events[sequence as usize % N] = Some(Event {
            sequence,
            pid,
            key,
            create,
        });
        self.last = sequence;
        self.count = (self.count + 1).min(N);
    }

    pub(crate) fn lookup(&self, pid: usize, key: u64) -> Option<Stamp> {
        for offset in 0..self.count {
            let sequence = self.last.checked_sub(offset as u64)?;
            let e = self.events[sequence as usize % N]?;
            if sequence != e.sequence {
                return None;
            }
            if e.pid == pid || e.key == key {
                return (e.create && e.pid == pid && e.key == key).then_some(Stamp {
                    registration: self.generation,
                    create: sequence,
                    mapping: load::Evidence::Unknown,
                });
            }
        }
        None
    }
}

#[cfg(test)]
#[test]
fn gaps_exit_and_exhaustion_never_reuse_a_stamp() {
    let mut w = Window::<4>::new();
    w.start();
    w.record(1, 11, true);
    w.record(2, 22, true);
    w.record(2, 22, false);
    assert!(w.lookup(2, 22).is_none());
    assert_eq!(w.lookup(1, 11).unwrap().create, 1);
    w.events[2] = None;
    assert!(w.lookup(1, 11).is_none());
    w.record(1, 11, true);
    w.record(0, 0, false);
    assert!(w.lookup(1, 11).is_none());
    w.last = u64::MAX - 1;
    w.record(1, 11, true);
    assert_eq!(w.lookup(1, 11).unwrap().create, u64::MAX);
    w.record(2, 22, true);
    assert!(w.lookup(1, 11).is_none());
    w.generation = u64::MAX;
    w.start();
    w.record(1, 11, true);
    assert!(w.lookup(1, 11).is_none());
}
