// SPDX-License-Identifier: GPL-3.0-only
use guard_wfp::*;

#[test]
fn snapshot_grows_to_full_inventory() {
    let mut s = Scheduler::new();
    let mut adds = 0;
    let mut last = Set::empty();
    while !s.is_finished() {
        let snap = s.step(true).unwrap();
        if let Some(Action::Add(_)) = s.last_action() {
            adds += 1;
            assert_eq!(snap.len(), adds);
        }
        last = snap;
    }
    assert_eq!(adds, 18);
    assert_eq!(last.len(), 18);
    assert!(last.matches_inventory());
    assert!(s.is_finished());
}

#[test]
fn refusal_at_every_step_keeps_partial_set() {
    let actions: Vec<_> = plan().collect();
    for i in 0..actions.len() {
        let mut s = Scheduler::new();
        for _ in 0..i {
            s.step(true).unwrap();
        }
        let before = s.snapshot();
        let err = s.step(false).unwrap_err();
        assert_eq!(err.at, actions[i]);
        assert_eq!(
            err.recovery,
            match i {
                0 | 1 => Recovery::KeepClosed,
                _ if matches!(actions[i], Action::Add(_)) => Recovery::AbortAndInspect,
                _ => Recovery::InspectUnderBarrier,
            }
        );
        assert!(s.is_finished());
        // The partial set is unchanged by the refused step.
        assert_eq!(s.snapshot(), before);
        let added = actions[..i]
            .iter()
            .filter(|a| matches!(a, Action::Add(_)))
            .count();
        assert_eq!(s.snapshot().len(), added);
        // Stepping a halted scheduler refuses again without changing the set.
        assert_eq!(s.step(true).unwrap_err().recovery, Recovery::KeepClosed);
        assert_eq!(s.snapshot(), before);
    }
}

#[test]
fn duplicate_object_is_refused() {
    let mut set = Set::empty();
    assert!(set.insert(Object::Provider));
    assert!(!set.insert(Object::Provider));
    assert_eq!(set.len(), 1);
    assert!(set.insert(Object::Deny(Family::V4, Lifetime::Boot, Layer::Connect)));
    assert!(!set.insert(Object::Deny(Family::V4, Lifetime::Boot, Layer::Connect)));
    assert_eq!(set.len(), 2);
}

#[test]
fn full_set_refuses_overflow_and_unknown_order() {
    let mut s = Scheduler::new();
    while !s.is_finished() {
        s.step(true).unwrap();
    }
    let full = s.snapshot();
    assert!(full.matches_inventory());
    let mut over = full;
    assert!(!over.insert(Object::Provider));
    assert_eq!(over.len(), 18);
    // A missing object is not a complete inventory.
    let mut partial = Set::empty();
    for o in full.objects().take(17) {
        partial.insert(o);
    }
    assert!(!partial.matches_inventory());
}
