// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn scope() -> Scope {
    Scope {
        session: 11,
        network: 1,
        revision: 2,
        last: 4,
        deadline: 13,
        pid: 44,
        birth: 45,
        created: 987,
        approval: [1; 32],
        epoch: 5,
        peer: "192.0.2.2:443".parse().unwrap(),
    }
}
fn attempt() -> Attempt {
    Attempt::new(scope(), 10)
        .unwrap()
        .arm(
            Arm {
                owner: scope().owner(),
                id: 99,
                floor: 31,
                at: 10,
            },
            scope(),
            10,
        )
        .unwrap()
}
fn sample() -> Snapshot {
    let owner = scope().owner();
    let flow = Flow {
        endpoint: 77,
        handle: 55,
        generation: 1,
        compartment: 1,
        local: "192.0.2.1:50000".parse().unwrap(),
        peer: scope().peer,
    };
    let ale = Event {
        owner,
        arm: 99,
        sequence: 32,
        at: 10,
        flow,
    };
    let stream = Event {
        sequence: 33,
        at: 11,
        ..ale
    };
    Snapshot {
        owner,
        arm: 99,
        floor: 31,
        armed_at: 10,
        live: true,
        ale: Some(ale),
        send: Some((stream, 42)),
    }
}
#[test]
fn unavailable_is_not_a_pair() {
    let plain = Attempt::new(scope(), 10).unwrap();
    assert_eq!(plain.finish(None, scope(), 10), Report::InstanceOnly);
    assert_eq!(attempt().finish(None, scope(), 10), Report::Rejected);
    let mut s = sample();
    s.send = None;
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::AleOnly);
    s.ale = None;
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::NoAle);
}
#[test]
fn fresh_pair_requires_both_events_in_order() {
    let mut s = sample();
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Paired);
    let a = s.ale.unwrap();
    let (b, _) = s.send.unwrap();
    for bad in [
        Event { arm: 98, ..b },
        Event {
            sequence: a.sequence,
            ..b
        },
        Event { sequence: 35, ..b },
        Event { at: 9, ..b },
        Event { at: 12, ..b },
        Event {
            flow: Flow {
                generation: 2,
                ..b.flow
            },
            ..b
        },
        Event {
            flow: Flow {
                handle: 56,
                ..b.flow
            },
            ..b
        },
        Event {
            flow: Flow {
                endpoint: 0,
                ..b.flow
            },
            ..b
        },
        Event {
            flow: Flow {
                compartment: 3,
                ..b.flow
            },
            ..b
        },
        Event {
            owner: Owner {
                birth: 46,
                ..b.owner
            },
            ..b
        },
    ] {
        s.send = Some((bad, 1));
        assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Rejected);
    }
    s.send = Some((b, 0));
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Rejected);
    s.send = Some((b, 42));
    s.ale = None;
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Rejected);
}
#[test]
fn changed_scope_or_expired_session_is_terminal() {
    let c = scope();
    for changed in [
        Scope { session: 12, ..c },
        Scope { revision: 3, ..c },
        Scope { network: 2, ..c },
        Scope { birth: 46, ..c },
        Scope { pid: 45, ..c },
        Scope { created: 999, ..c },
        Scope { last: 6, ..c },
        Scope {
            approval: [2; 32],
            ..c
        },
        Scope { epoch: 6, ..c },
        Scope {
            peer: "192.0.2.3:443".parse().unwrap(),
            ..c
        },
    ] {
        assert_eq!(
            attempt().finish(Some(sample()), changed, 11),
            Report::Rejected
        );
    }
    for now in [9, 13, 14, u64::MAX] {
        assert_eq!(attempt().finish(None, c, now), Report::Rejected);
        assert_eq!(attempt().finish(Some(sample()), c, now), Report::Rejected);
    }
    assert!(Attempt::new(c, u64::MAX).is_none());
}
#[test]
fn loss_replay_and_revocation_are_not_missing_events() {
    let s = sample();
    for stale in [
        Snapshot { floor: 32, ..s },
        Snapshot {
            floor: u64::MAX,
            ..s
        },
        Snapshot { live: false, ..s },
        Snapshot { armed_at: 9, ..s },
        Snapshot { arm: 0, ..s },
        Snapshot {
            owner: Owner {
                session: 8,
                ..s.owner
            },
            ..s
        },
    ] {
        assert_eq!(attempt().finish(Some(stale), scope(), 11), Report::Rejected);
    }
}

#[test]
fn kernel_arm_precedes_events_and_is_single_use() {
    let c = scope();
    let ack = Arm {
        owner: c.owner(),
        id: 99,
        floor: 31,
        at: 10,
    };
    assert!(attempt().arm(ack, c, 10).is_none());
    for stale in [
        Arm { at: 9, ..ack },
        Arm { at: 11, ..ack },
        Arm { id: 0, ..ack },
        Arm {
            floor: u64::MAX,
            ..ack
        },
        Arm {
            owner: Owner {
                last: 2,
                ..ack.owner
            },
            ..ack
        },
    ] {
        assert!(Attempt::new(c, 10).unwrap().arm(stale, c, 10).is_none());
    }
    assert_eq!(
        Attempt::new(c, 10).unwrap().finish(Some(sample()), c, 11),
        Report::Rejected
    );
    let mut replay = sample();
    replay.arm = 88;
    replay.ale.as_mut().unwrap().arm = 88;
    replay.send.as_mut().unwrap().0.arm = 88;
    assert_eq!(attempt().finish(Some(replay), c, 11), Report::Rejected);
}

#[test]
fn peer_and_local_identity_are_not_inferred_from_the_remote_address() {
    let mut s = sample();
    for local in [
        "0.0.0.0:80",
        "[2001:db8::1]:40",
        "127.0.0.1:99",
        "192.0.2.1:0",
    ] {
        let local = local.parse().unwrap();
        s.ale.as_mut().unwrap().flow.local = local;
        s.send.as_mut().unwrap().0.flow.local = local;
        assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Rejected);
    }
    let mut s = sample();
    let peer = "192.0.2.3:443".parse().unwrap();
    s.ale.as_mut().unwrap().flow.peer = peer;
    s.send.as_mut().unwrap().0.flow.peer = peer;
    assert_eq!(attempt().finish(Some(s), scope(), 11), Report::Rejected);
}

#[test]
fn response_clock_must_not_regress_after_arm() {
    let c = scope();
    let ack = Arm {
        owner: c.owner(),
        id: 99,
        floor: 31,
        at: 10,
    };
    let attempt = Attempt::new(c, 10).unwrap().arm(ack, c, 12).unwrap();
    assert_eq!(attempt.finish(Some(sample()), c, 11), Report::Rejected);
}

#[test]
fn v6_pair_and_revoked_instance() {
    let mut c = scope();
    c.peer = "[2001:db8::2]:443".parse().unwrap();
    let ack = Arm {
        owner: c.owner(),
        id: 99,
        floor: 31,
        at: 10,
    };
    let mut s = sample();
    let local = "[2001:db8::1]:50000".parse().unwrap();
    let flow = Flow {
        peer: c.peer,
        local,
        ..s.ale.unwrap().flow
    };
    s.ale.as_mut().unwrap().flow = flow;
    s.send.as_mut().unwrap().0.flow = flow;
    let run = || Attempt::new(c, 10).unwrap().arm(ack, c, 10).unwrap();
    assert_eq!(run().finish(Some(s), c, 11), Report::Paired);
    s.live = false;
    assert_eq!(run().finish(Some(s), c, 11), Report::Rejected);
}

#[test]
fn missing_identity_never_starts_an_attempt() {
    let c = scope();
    for bad in [
        Scope { pid: 0, ..c },
        Scope { birth: 0, ..c },
        Scope { created: 0, ..c },
        Scope { last: 0, ..c },
        Scope { revision: 0, ..c },
        Scope { session: 0, ..c },
        Scope { network: 0, ..c },
        Scope { epoch: 0, ..c },
        Scope {
            approval: [0; 32],
            ..c
        },
        Scope { deadline: 14, ..c },
    ] {
        assert!(Attempt::new(bad, 10).is_none());
    }
}
