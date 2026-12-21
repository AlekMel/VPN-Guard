// SPDX-License-Identifier: GPL-3.0-only
use guard_wfp::*;

#[test]
fn no_incomplete_plan_or_uncertain_commit_is_accepted() {
    let actions: Vec<_> = plan().collect();
    for i in 0..actions.len() {
        let mut history = Vec::new();
        let err = simulate(|action| {
            history.push(action);
            history.len() != i + 1
        })
        .unwrap_err();
        assert_eq!(err.at, actions[i]);
        assert_eq!(
            err.recovery,
            match i {
                0 | 1 => Recovery::KeepClosed,
                _ if matches!(actions[i], Action::Add(_)) => Recovery::AbortAndInspect,
                _ => Recovery::InspectUnderBarrier,
            }
        );
        assert_eq!(history, actions[..=i]);
    }
    assert_eq!(simulate(|_| true), Ok(ReviewRequired));
}

#[test]
fn both_families_have_independent_denies() {
    let objects: Vec<_> = plan()
        .filter_map(|a| match a {
            Action::Add(o) => Some(o),
            _ => None,
        })
        .collect();
    assert_eq!(&objects[..2], &[Object::Provider, Object::Sublayer]);
    assert_eq!(objects.len(), 18);
    for f in [Family::V4, Family::V6] {
        for stage in [Lifetime::Boot, Lifetime::Persistent] {
            for layer in [Layer::Connect, Layer::Accept, Layer::Packet, Layer::Forward] {
                assert_eq!(
                    objects
                        .iter()
                        .filter(|o| **o == Object::Deny(f, stage, layer))
                        .count(),
                    1
                );
            }
        }
    }
    let mut extra = objects.clone();
    extra.push(Object::Provider);
    assert!(!matches_inventory(&extra));
    assert!(!matches_inventory(&objects[1..]));
    extra.pop();
    extra.reverse();
    assert!(matches_inventory(&extra));
    extra[1] = extra[0];
    assert!(!matches_inventory(&extra));
}
