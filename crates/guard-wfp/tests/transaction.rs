// SPDX-License-Identifier: GPL-3.0-only
use guard_wfp::transaction::*;
#[derive(Default)]
struct Fake {
    count: Option<usize>,
    live: usize,
    staged: usize,
    fail: Option<usize>,
    commits: usize,
    lost: bool,
    aborts: usize,
    fail_abort: bool,
    fail_read: bool,
    fail_begin: bool,
    corrupt_stage: bool,
    edits: usize,
}
impl Backend for Fake {
    fn object_count(&self) -> usize {
        self.count.unwrap_or(COUNT)
    }
    fn begin(&mut self) -> bool {
        self.staged = self.live;
        !self.fail_begin
    }
    fn inspect(&mut self) -> Option<bool> {
        if self.corrupt_stage && self.edits > 0 && self.aborts == 0 {
            return None;
        }
        match self.staged {
            0 => Some(false),
            n if n == self.object_count() => Some(true),
            _ => None,
        }
    }
    fn edit(&mut self, index: usize, add: bool) -> bool {
        self.edits += 1;
        if self.fail == Some(index) {
            return false;
        }
        if add {
            assert_eq!(self.staged, index);
            self.staged += 1
        } else {
            self.staged -= 1;
            assert_eq!(self.staged, index)
        }
        true
    }
    fn abort(&mut self) -> bool {
        self.aborts += 1;
        !self.fail_abort
    }
    fn commit(&mut self) -> bool {
        self.commits += 1;
        self.live = self.staged;
        !self.lost
    }
    fn reopen_and_read(&mut self) -> Option<bool> {
        if self.fail_read {
            return None;
        }
        self.staged = self.live;
        self.inspect()
    }
}
#[test]
fn every_edit_rolls_back_in_both_directions() {
    for add in [false, true] {
        let start = if add { 0 } else { COUNT };
        for i in 0..COUNT {
            let mut f = Fake {
                live: start,
                fail: Some(i),
                ..Default::default()
            };
            assert_eq!(change(&mut f, add), Err(Failure::RolledBack));
            assert_eq!((f.live, f.commits, f.aborts), (start, 0, 1));
        }
    }
}
#[test]
fn replay_and_removal_are_idempotent() {
    let mut f = Fake::default();
    for add in [true, true, false, false] {
        assert_eq!(change(&mut f, add), Ok(()));
    }
    assert_eq!((f.live, f.edits), (0, COUNT * 2));
}
#[test]
fn uncertainty_never_triggers_compensating_delete() {
    let mut f = Fake {
        lost: true,
        ..Default::default()
    };
    assert_eq!(change(&mut f, true), Err(Failure::Uncertain));
    assert_eq!((f.live, f.edits), (COUNT, COUNT));
    let mut f = Fake {
        live: 2,
        ..Default::default()
    };
    assert_eq!(change(&mut f, false), Err(Failure::Uncertain));
    assert_eq!(f.edits, 0);
    for mut f in [
        Fake {
            fail: Some(1),
            fail_abort: true,
            ..Default::default()
        },
        Fake {
            fail_read: true,
            ..Default::default()
        },
    ] {
        assert_eq!(change(&mut f, true), Err(Failure::Uncertain));
    }
}
#[test]
fn begin_and_staged_inspection_failures_are_distinct() {
    let mut f = Fake {
        fail_begin: true,
        ..Default::default()
    };
    assert_eq!(change(&mut f, true), Err(Failure::Uncertain));
    assert_eq!((f.edits, f.aborts, f.commits), (0, 0, 0));
    let mut f = Fake {
        corrupt_stage: true,
        ..Default::default()
    };
    assert_eq!(change(&mut f, true), Err(Failure::RolledBack));
    assert_eq!((f.live, f.aborts, f.commits), (0, 1, 0));
}

#[test]
fn application_set_is_atomic_and_uses_its_own_bounds() {
    for index in 0..6 {
        let mut f = Fake {
            count: Some(6),
            ..Default::default()
        };
        for add in [true, false] {
            f.fail = Some(index);
            assert_eq!(change(&mut f, add), Err(Failure::RolledBack));
            assert_eq!(f.live, if add { 0 } else { 6 });
            f.fail = None;
            assert_eq!(change(&mut f, add), Ok(()));
        }
    }
    for count in [0, 2, COUNT + 1] {
        let mut f = Fake {
            count: Some(count),
            ..Default::default()
        };
        assert_eq!(change(&mut f, true), Err(Failure::Uncertain));
        assert_eq!(f.edits, 0);
    }
}
