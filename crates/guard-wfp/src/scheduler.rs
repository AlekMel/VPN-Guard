// SPDX-License-Identifier: GPL-3.0-only
//! Stateful deny-set scheduler. Pure: tracks the object set through the plan,
//! snapshots it at every step and refuses on failure or duplicate. No system calls.
use super::{Action, Failure, Object, Recovery, objects};

pub const OBJECT_CAP: usize = 18;
const PLAN_LEN: usize = 23;

/// An ordered set of our isolated objects. Insert refuses duplicates and overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Set {
    items: [Option<Object>; OBJECT_CAP],
    len: usize,
}
impl Set {
    pub fn empty() -> Self {
        Self {
            items: [None; OBJECT_CAP],
            len: 0,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn contains(&self, o: Object) -> bool {
        self.items[..self.len].contains(&Some(o))
    }
    pub fn insert(&mut self, o: Object) -> bool {
        if self.len == OBJECT_CAP || self.contains(o) {
            return false;
        }
        self.items[self.len] = Some(o);
        self.len += 1;
        true
    }
    pub fn objects(&self) -> impl Iterator<Item = Object> + '_ {
        self.items[..self.len].iter().filter_map(|x| *x)
    }
    pub fn matches_inventory(&self) -> bool {
        self.len == objects().count() && objects().all(|o| self.contains(o))
    }
}

fn recovery_for(at: Action) -> Recovery {
    match at {
        Action::CheckPrerequisites | Action::Begin => Recovery::KeepClosed,
        Action::Add(_) => Recovery::AbortAndInspect,
        _ => Recovery::InspectUnderBarrier,
    }
}

/// Walks the canonical plan once, accumulating the object set. A refused or failed
/// step halts the scheduler; the partial set stays available for inspection.
pub struct Scheduler {
    actions: [Action; PLAN_LEN],
    cursor: usize,
    set: Set,
    last: Option<Action>,
    halt: Option<Action>,
}
impl Scheduler {
    pub fn new() -> Self {
        let mut actions = [Action::CheckPrerequisites; PLAN_LEN];
        for (i, a) in super::plan().enumerate() {
            actions[i] = a;
        }
        Self {
            actions,
            cursor: 0,
            set: Set::empty(),
            last: None,
            halt: None,
        }
    }
    pub fn snapshot(&self) -> Set {
        self.set
    }
    pub fn is_finished(&self) -> bool {
        self.halt.is_some()
    }
    pub fn last_action(&self) -> Option<Action> {
        self.last
    }
    pub fn step(&mut self, ack: bool) -> Result<Set, Failure> {
        if let Some(at) = self.halt {
            return Err(Failure {
                at,
                recovery: Recovery::KeepClosed,
            });
        }
        let at = self.actions[self.cursor];
        if !ack {
            self.halt = Some(at);
            return Err(Failure {
                at,
                recovery: recovery_for(at),
            });
        }
        if let Action::Add(o) = at {
            if !self.set.insert(o) {
                self.halt = Some(at);
                return Err(Failure {
                    at,
                    recovery: Recovery::AbortAndInspect,
                });
            }
        }
        self.last = Some(at);
        self.cursor += 1;
        if self.cursor == PLAN_LEN {
            self.halt = Some(at);
        }
        Ok(self.set)
    }
}
impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}
