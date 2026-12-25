// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::transition::*;
use guard_policy::{Denial, Epoch};

fn active() -> Control {
    let mut c = Control::new(
        1,
        2,
        Epoch {
            policy: 3,
            network: 4,
        },
    );
    c.establish(5, 10, true).unwrap();
    c
}

#[test]
fn transaction_requires_each_ack() {
    for stop in 0..=7 {
        let mut c = active();
        let old = c.window(6, 9).unwrap();
        let mut snap = c;
        let key = c.operation(6).unwrap();
        for (i, (step, effect)) in STEPS.iter().enumerate() {
            if i == stop {
                break;
            }
            assert_eq!(c.advance(key, *step, 3, 4, 5, 6), Ok(*effect));
            assert_eq!(c.phase(), i + 1);
            if i > 0 {
                assert!(c.check(old, 6).is_err())
            }
            snap = c;
        }
        let mut restarted = snap;
        restarted.restart(3);
        assert!(restarted.check(old, 6).is_err());
        assert!(restarted.window(6, 8).is_err());
        if stop < 7 {
            c.cancel();
            assert!(c.check(old, 6).is_err());
            assert_eq!(c.epoch().policy, if stop >= 6 { 5 } else { 3 });
        } else {
            assert_eq!(c.epoch().policy, 5);
            assert!(c.window(6, 8).is_err());
        }
    }
}

#[test]
fn deadline_overflow_and_stale_commit() {
    let mut c = active();
    let w = c.window(5, 10).unwrap();
    assert_eq!(c.check(w, 9), Ok(()));
    assert_eq!(c.check(w, 10), Err(Fault::Expired));
    assert!(c.renew(c.operation(6).unwrap(), 10, 12).is_err());
    c = active();
    let key = c.operation(6).unwrap();
    for (step, _) in &STEPS[..4] {
        c.advance(key, *step, 3, 4, 5, 6).unwrap();
    }
    assert!(c.advance(key, STEPS[4].0, 3, 5, 5, 6).is_err());
    assert!(c.window(6, 7).is_err());
    let mut c = Control::new(
        1,
        2,
        Epoch {
            policy: 3,
            network: u64::MAX,
        },
    );
    c.establish(1, 2, true).unwrap();
    assert_eq!(c.network_change(), Err(Fault::Overflow));
    assert!(c.establish(1, 3, true).is_err());
}

fn owner(birth: u64) -> ProcessKey {
    ProcessKey {
        boot: 1,
        pid: 9,
        birth,
    }
}
#[test]
fn stale_pid_and_full_tables() {
    let mut table = Processes::<1>::default();
    table.add(owner(1)).unwrap();
    assert_eq!(
        table.add(ProcessKey { pid: 8, ..owner(2) }),
        Err(Fault::Full)
    );
    table.add(owner(3)).unwrap();
    assert!(!table.exit(owner(1)));
    assert!(table.contains(owner(3)));
    assert!(!table.contains(owner(1)));
    assert!(table.add(owner(1)).is_err());
    assert!(table.exit(owner(3)));
    assert!(table.add(owner(1)).is_err());
}

#[test]
fn diagnostic_loss_cannot_change_rights() {
    let mut c = active();
    let w = c.window(6, 8).unwrap();
    let mut q = Diagnostics::<1>::default();
    q.record(Denial::Stale);
    q.record(Denial::VpnDown);
    assert_eq!(q.lost, 1);
    assert_eq!(q.pop(), Some(Denial::Stale));
    assert_eq!(c.check(w, 7), Ok(()));
    c.network_change().unwrap();
    assert_eq!(c.check(w, 7), Err(Fault::Stale));
    c.establish(7, 11, true).unwrap();
    assert!(c.check(w, 7).is_err());
}
use guard_policy::flow::*;
use std::net::{IpAddr, Ipv4Addr};
fn fixture(c: &Control) -> (Processes<1>, FlowProof<'static>) {
    let mut t = Processes::default();
    t.add(owner(1)).unwrap();
    let w = c.window(5, 9).unwrap();
    let f = FlowProof {
        window: w,
        owner: Identity {
            process: owner(1),
            image: ImageKey {
                path: "fixture",
                volume: 1,
                file: 2,
                sha256: [1; 32],
                publisher: [9; 32],
                signed: true,
            },
            principal: Principal {
                sid: &[1],
                service: None,
                session: 1,
                isolation: 1,
            },
        },
        link: LinkKey {
            device: 7,
            luid: 8,
            compartment: 1,
            index: 2,
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            prefix: 24,
            scope: 0,
            network: 4,
            role: Role::Physical,
        },
        endpoint: 12,
        source_port: 2000,
        peer: Peer {
            ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            port: 443,
            protocol: Protocol::Tcp,
        },
        outbound: true,
        class: Class::Direct,
    };
    (t, f)
}
fn observe(f: FlowProof<'_>) -> Observation<'_> {
    Observation {
        flow: f,
        dns_profile: Some(3),
        public_destination: true,
        dhcp_request_verified: false,
        unambiguous: true,
    }
}
#[test]
fn no_fallback_or_identity_transfer() {
    let c = active();
    let (t, f) = fixture(&c);
    let links = [f.link];
    let g = Grant::Direct(AppGrant {
        rule: 1,
        owner: f.owner,
        links: &links,
        dns_profile: 3,
        autonomous: false,
        window: f.window,
        ipv4: true,
        ipv6: false,
    });
    assert_eq!(c.authorize(8, &t, g, f, observe(f)), Ok(Class::Direct));
    assert_eq!(c.authorize(9, &t, g, f, observe(f)), Err(Fault::Expired));
    assert_eq!(
        c.authorize(
            6,
            &t,
            g,
            f,
            Observation {
                dns_profile: Some(4),
                ..observe(f)
            }
        ),
        Err(Fault::Dns)
    );
    for i in 0..6 {
        let mut a = f;
        match i {
            0 => a.owner.image.file += 1,
            1 => a.owner.principal.sid = &[2],
            2 => a.owner.process.birth += 1,
            3 => a.link.luid += 1,
            4 => a.link.device += 1,
            _ => a.link.role = Role::Tunnel,
        }
        assert_eq!(
            c.authorize(6, &t, g, a, observe(a)),
            Err(if i < 3 { Fault::Owner } else { Fault::Link })
        );
    }
    let mut moved = f;
    moved.peer.port += 1;
    assert_eq!(
        c.authorize(6, &t, g, f, observe(moved)),
        Err(Fault::Endpoint)
    );
}
#[test]
fn narrow_transport_before_tun() {
    let mut c = active();
    c.establish(5, 10, false).unwrap();
    let (t, mut f) = fixture(&c);
    f.class = Class::Transport;
    let g = Grant::Transport(TransportGrant {
        owner: f.owner,
        link: f.link,
        peer: f.peer,
        window: f.window,
    });
    assert_eq!(c.authorize(6, &t, g, f, observe(f)), Ok(Class::Transport));
    let mut changed = f;
    changed.owner.image.publisher[31] ^= 1;
    assert_eq!(
        c.authorize(6, &t, g, changed, observe(changed)),
        Err(Fault::Owner)
    );
    changed.owner.image.publisher = [0; 32];
    let empty = Grant::Transport(TransportGrant {
        owner: changed.owner,
        link: f.link,
        peer: f.peer,
        window: f.window,
    });
    assert_eq!(
        c.authorize(6, &t, empty, changed, observe(changed)),
        Err(Fault::Owner)
    );
    f.peer.port += 1;
    assert_eq!(c.authorize(6, &t, g, f, observe(f)), Err(Fault::Endpoint));
    f.link.role = Role::Tunnel;
    f.class = Class::Tunnel;
    let vpn = Grant::Tunnel {
        owner: f.owner,
        link: f.link,
        window: f.window,
    };
    assert_eq!(c.authorize(6, &t, vpn, f, observe(f)), Err(Fault::VpnDown));
}
#[test]
fn local_control_needs_message_and_service() {
    let c = active();
    let (t, mut f) = fixture(&c);
    f.owner.principal.service = Some(1);
    f.class = Class::Link;
    f.link.address = Ipv4Addr::UNSPECIFIED.into();
    f.peer = Peer {
        ip: Ipv4Addr::BROADCAST.into(),
        protocol: Protocol::Udp,
        port: 67,
    };
    f.source_port = 68;
    let g = Grant::Link(LinkGrant {
        owner: f.owner,
        link: f.link,
        window: f.window,
        server: None,
    });
    assert_eq!(c.authorize(6, &t, g, f, observe(f)), Err(Fault::Endpoint));
    let event = |flow| Observation {
        dhcp_request_verified: true,
        public_destination: false,
        ..observe(flow)
    };
    assert_eq!(c.authorize(6, &t, g, f, event(f)), Ok(Class::Link));
    f.peer.port = 53;
    assert_eq!(c.authorize(6, &t, g, f, event(f)), Err(Fault::Endpoint));
}
#[test]
fn sleep_and_lockdown_revoke_before_new_proof() {
    let mut c = active();
    let w = c.window(6, 9).unwrap();
    c.cancel();
    assert_eq!(c.check(w, 6), Err(Fault::Closed));
    c.establish(6, 12, true).unwrap();
    assert_eq!(c.check(w, 7), Err(Fault::Stale));
    let w = c.window(7, 11).unwrap();
    c.lockdown();
    assert!(c.check(w, 7).is_err());
    c.restart(3);
    assert!(c.establish(8, 15, true).is_err());
    c.admin_release();
    assert!(c.window(9, 12).is_err());
    c.establish(10, 15, false).unwrap();
    assert!(c.check(w, 10).is_err());
}
#[test]
fn prepare_cancel_and_late_ack_stay_closed() {
    let mut c = active();
    let key = c.operation(6).unwrap();
    for (step, _) in &STEPS[..4] {
        c.advance(key, *step, 3, 4, 5, 6).unwrap();
    }
    c.cancel();
    assert_eq!(c.advance(key, STEPS[4].0, 3, 4, 5, 6), Err(Fault::Stale));
    assert!(c.window(7, 9).is_err());
    assert_eq!(c.epoch().policy, 3);
    let mut c = active();
    let key = c.operation(6).unwrap();
    for (step, _) in &STEPS[..4] {
        c.advance(key, *step, 3, 4, 5, 6).unwrap();
    }
    assert!(c.advance(key, STEPS[4].0, 3, 4, 5, 10).is_err());
    assert_eq!(c.epoch().policy, 3);
}

#[test]
fn old_ack_must_not_advance_a_retry_at_the_same_revision() {
    let mut c = active();
    let original = c.operation(6).unwrap();
    for (step, _) in &STEPS[..4] {
        c.advance(original, *step, 3, 4, 5, 6).unwrap();
    }
    c.cancel();
    c.establish(6, 12, true).unwrap();
    let retry = c.operation(7).unwrap();
    for (step, _) in &STEPS[..4] {
        c.advance(retry, *step, 3, 4, 5, 7).unwrap();
    }
    // Delayed acknowledgement from the cancelled transaction.
    assert_eq!(
        c.advance(original, Step::FiltersChecked, 3, 4, 5, 8),
        Err(Fault::Stale)
    );
    assert_eq!(c.epoch().policy, 3);
    assert_eq!(c.phase(), 0);
    assert!(c.window(8, 9).is_err());
}

#[test]
fn prior_session_must_not_extend_the_replacement_lease() {
    let mut c = active();
    let previous = c.operation(6).unwrap();
    c.restart(3);
    c.establish(6, 12, true).unwrap();
    assert_eq!(c.renew(previous, 7, 15), Err(Fault::Stale));
    assert!(c.window(7, 13).is_err());
}

#[test]
fn one_renewal_consumes_its_original_deadline() {
    let mut c = active();
    let before = c.operation(6).unwrap();
    c.renew(before, 7, 12).unwrap();
    let after = c.operation(7).unwrap();
    assert_ne!(before, after);
    assert!(c.window(7, 12).is_ok());
    let mut replay = c;
    assert_eq!(replay.renew(before, 8, 14), Err(Fault::Stale));
    assert_eq!(replay.window(8, 10), Err(Fault::Closed));
    c.renew(after, 8, 14).unwrap();
    assert!(c.window(8, 14).is_ok());
}
