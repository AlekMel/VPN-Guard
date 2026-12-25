// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_policy::{Epoch, flow::Role};

pub(super) fn fixture() -> Live {
    let mut control = Control::new(
        1,
        2,
        Epoch {
            network: 3,
            policy: 4,
        },
    );
    control.establish(1, 20, true).unwrap();
    control
        .claim_tunnel(control.window(1, 15).unwrap(), 1)
        .unwrap();
    let a = LinkKey {
        device: 5,
        luid: 6,
        index: 7,
        compartment: 8,
        address: [192, 0, 2, 1].into(),
        prefix: 24,
        scope: 0,
        network: 3,
        role: Role::Tunnel,
    };
    let b = LinkKey {
        address: "2001:db8::1".parse().unwrap(),
        prefix: 64,
        ..a
    };
    Live {
        control,
        now: 2,
        epoch: 11,
        session: [7; 32],
        profile: LabProfile {
            fingerprint: [9; 32],
            sequence: 3,
            generation: 1,
            tunnel: [a, b],
            resolver: "192.0.2.53".parse().unwrap(),
            answer: [192, 0, 2, 7],
            deadline: 10,
        },
    }
}
fn no_send(_: Binding, _: Arc<AtomicBool>) -> Receiver<bool> {
    panic!("unexpected dispatch")
}

#[test]
fn no_implicit_lab_profile_or_unclaimed_control() {
    for mode in [AccessMode::Journal, AccessMode::Single, AccessMode::Lab] {
        let monitor = Monitor::new(mode, None);
        assert!(monitor.source.is_none());
        let provider: Source = Arc::new(|| panic!("no implicit source read"));
        assert_eq!(
            Monitor::new(mode, Some(provider)).source.is_some(),
            mode.global()
        );
    }
    let mut l = fixture();
    l.control.establish(2, 20, true).unwrap();
    assert_eq!(step(&mut None, Some(l), no_send), Status::Unavailable);
    assert_eq!(step(&mut None, None, no_send), Status::Unavailable);
}

#[test]
fn completion_is_consumed_once_and_never_survives_revocation() {
    for change in 0..10 {
        let mut live = fixture();
        let mut job = None;
        let (tx, rx) = std::sync::mpsc::channel();
        assert_eq!(step(&mut job, Some(live), |_, _| rx), Status::Pending);
        let token = job.as_ref().unwrap().cancel.clone();
        let mut next = Some(live);
        match change {
            0 => (),
            1 => next = None,
            2 => live.epoch += 1,
            3 => live.session = [8; 32],
            4 => live.profile.generation += 1,
            5 => live.profile.resolver = "192.0.2.54".parse().unwrap(),
            6 => live.control.network_change().unwrap(),
            7 => live.control.cancel(),
            8 => live.now = 10,
            _ => live.control.establish(2, 20, true).unwrap(),
        }
        tx.send(true).unwrap();
        let outcome = step(&mut job, next.map(|_| live), no_send);
        assert_eq!(outcome == Status::Matched, change == 0);
        assert!(token.load(Ordering::Acquire));
        assert!(job.is_none());
        assert_eq!(step(&mut job, None, no_send), Status::Unavailable);
    }
}

#[test]
fn stopping_drops_receiver_without_waiting_for_worker() {
    let mut job = None;
    let (tx, rx) = std::sync::mpsc::channel();
    assert_eq!(step(&mut job, Some(fixture()), |_, _| rx), Status::Pending);
    let cancel = job.as_ref().unwrap().cancel.clone();
    assert_eq!(step(&mut job, None, no_send), Status::Unavailable);
    assert!(cancel.load(Ordering::Acquire));
    assert!(tx.send(true).is_err());
}

#[test]
fn real_poll_without_an_approval_never_dispatches() {
    use super::super::Session;
    assert_eq!(Session::new().active.poll(), (Status::Disabled, None));
    let source: Source = Arc::new(|| panic!("no approval, no provider read"));
    let session = Session::with_dns(AccessMode::Lab, Some(source));
    assert_eq!(session.active.poll(), (Status::Unavailable, None));
    assert!(session.active.1.job.lock().unwrap().is_none());
}

#[test]
fn incomplete_profile_and_failed_or_disconnected_worker_never_match() {
    for field in 0..4 {
        let mut l = fixture();
        match field {
            0 => l.profile.fingerprint = [0; 32],
            1 => l.profile.sequence = 0,
            2 => l.profile.answer = [0; 4],
            _ => l.profile.generation = 0,
        }
        assert_eq!(step(&mut None, Some(l), no_send), Status::Unavailable);
    }
    for disconnect in [true, false] {
        let mut job = None;
        assert_eq!(
            step(&mut job, Some(fixture()), |_, _| {
                let (tx, rx) = channel();
                if !disconnect {
                    tx.send(false).unwrap();
                }
                rx
            }),
            Status::Pending
        );
        assert_eq!(step(&mut job, Some(fixture()), no_send), Status::Failed);
        assert!(job.is_none());
    }
}

#[test]
fn actual_session_drop_cancels_even_if_active_is_still_held() {
    let session = super::super::Session::new();
    let retained = session.active.clone();
    let (tx, rx) = channel();
    let cancel = {
        let mut job = retained.1.job.lock().unwrap();
        assert_eq!(step(&mut job, Some(fixture()), |_, _| rx), Status::Pending);
        job.as_ref().unwrap().cancel.clone()
    };
    drop(session);
    assert!(cancel.load(Ordering::Acquire));
    assert!(tx.send(true).is_err());
    assert!(retained.1.job.lock().unwrap().is_none());
}
