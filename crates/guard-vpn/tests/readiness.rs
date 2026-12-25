// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::Epoch;
use guard_policy::flow::*;
use guard_policy::transition::*;
use guard_vpn::*;
use std::net::{IpAddr, Ipv4Addr};
fn owner(birth: u64) -> ProcessKey {
    ProcessKey {
        boot: 1,
        pid: 9,
        birth,
    }
}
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

fn ready_fixture() -> (
    Control,
    Processes<1>,
    FlowProof<'static>,
    Profile<'static>,
    impl Fn() -> Evidence<'static>,
) {
    let mut c = Control::new(
        1,
        2,
        Epoch {
            policy: 3,
            network: 4,
        },
    );
    c.establish(5, 10, false).unwrap();
    let (t, mut f) = fixture(&c);
    f.class = Class::Transport;
    let link = LinkKey {
        device: 11,
        luid: 12,
        index: 13,
        role: Role::Tunnel,
        address: Ipv4Addr::new(192, 0, 2, 3).into(),
        ..f.link
    };
    let tun = Tun {
        link,
        driver_digest: [2; 32],
        creator: f.owner,
    };
    let p = Profile {
        transport: TransportGrant {
            owner: f.owner,
            window: f.window,
            peer: f.peer,
            link: f.link,
        },
        tun,
        pair: None,
    };
    let observed = move || Evidence {
        tun,
        pair: None,
        transport: observe(f),
        route: Some(link),
        probe: Some(link),
        dns: Some(link),
        barrier: true,
        conflict: false,
        window: f.window,
        observed_at: 5,
        valid_until: 12,
    };
    (c, t, f, p, observed)
}

#[test]
fn readiness_requires_all_channels_and_current_proofs() {
    let (mut c, t, f, p, observed) = ready_fixture();
    let tun = p.tun;
    assert_eq!(assess(6, &c, &t, p, f, observed()), Ok(()));
    for (i, reason) in [
        Reason::UnapprovedTun,
        Reason::Transport(Fault::Owner),
        Reason::Unreachable,
        Reason::CorePair,
        Reason::WrongRoute,
        Reason::Dns,
        Reason::Barrier,
        Reason::Conflict,
        Reason::Stale,
        Reason::UnapprovedTun,
        Reason::Transport(Fault::Endpoint),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = observed();
        match i {
            0 => e.tun.link.device += 1,
            1 => e.transport.flow.owner.process.pid += 1,
            2 => e.probe = None,
            3 => e.pair = Some((f.owner, f.owner)),
            4 => e.route = None,
            5 => e.dns = Some(f.link),
            6 => e.barrier = false,
            7 => e.conflict = true,
            8 => e.valid_until = 6,
            9 => e.tun.driver_digest = [3; 32],
            _ => e.transport.flow.peer.port += 1,
        }
        assert_eq!(assess(6, &c, &t, p, f, e), Err(reason));
    }
    assert_eq!(
        assess(9, &c, &t, p, f, observed()),
        Err(Reason::Transport(Fault::Expired))
    );
    // A replacement session may have the same topology and even the same PID.
    // Probe and DNS evidence must still belong to its own time window.
    let mut next = c;
    next.restart(3);
    next.establish(6, 12, false).unwrap();
    let mut fresh = f;
    fresh.window = next.window(7, 11).unwrap();
    let mut replacement = p;
    replacement.transport.window = fresh.window;
    let stale = Evidence {
        observed_at: 7,
        transport: observe(fresh),
        ..observed()
    };
    assert_eq!(
        assess(8, &next, &t, replacement, fresh, stale),
        Err(Reason::Stale)
    );
    for (timestamp, expected) in [
        (5, Err(Reason::Stale)),
        (6, Err(Reason::Stale)),
        (7, Ok(())),
        (8, Ok(())),
        (9, Err(Reason::Stale)),
    ] {
        let event = Evidence {
            window: fresh.window,
            observed_at: timestamp,
            transport: observe(fresh),
            ..observed()
        };
        assert_eq!(assess(8, &next, &t, replacement, fresh, event), expected);
    }
    let mut both = Processes::<2>::default();
    both.add(f.owner.process).unwrap();
    let mut creator = f.owner;
    creator.process = ProcessKey { pid: 8, ..owner(2) };
    creator.image.file += 1;
    both.add(creator.process).unwrap();
    let dual = Profile {
        tun: Tun { creator, ..tun },
        pair: Some((creator, f.owner)),
        ..p
    };
    let mut e = observed();
    e.tun = dual.tun;
    assert_eq!(assess(6, &c, &both, dual, f, e), Err(Reason::CorePair));
    let mut e = observed();
    e.tun = dual.tun;
    e.pair = dual.pair;
    assert_eq!(assess(6, &c, &both, dual, f, e), Ok(()));
    c.cancel();
    assert_eq!(
        assess(6, &c, &t, p, f, observed()),
        Err(Reason::Transport(Fault::Closed))
    );
}

#[test]
fn vpn_app_cannot_reuse_proof_after_route_or_dns_failure() {
    let mut c = Control::new(
        1,
        2,
        Epoch {
            policy: 3,
            network: 4,
        },
    );
    c.establish(5, 20, true).unwrap();
    let (_, mut transport) = fixture(&c);
    transport.class = Class::Transport;
    let mut app = transport.owner;
    app.process.pid = 10;
    app.image.file = 4;
    app.image.sha256 = [5; 32];
    let mut live = Processes::<2>::default();
    app.process.birth = 2;
    live.add(transport.owner.process).unwrap();
    live.add(app.process).unwrap();
    let link = LinkKey {
        device: 11,
        luid: 12,
        index: 13,
        role: Role::Tunnel,
        address: Ipv4Addr::new(192, 0, 2, 3).into(),
        ..transport.link
    };
    let tun = Tun {
        link,
        driver_digest: [2; 32],
        creator: transport.owner,
    };
    let mut previous = None;
    for round in 0..5 {
        let now = 6 + round;
        if round > 0 {
            c.establish(now, 20, true).unwrap()
        }
        let window = c.window(now, 18).unwrap();
        transport.window = window;
        let profile = Profile {
            transport: TransportGrant {
                owner: transport.owner,
                window,
                peer: transport.peer,
                link: transport.link,
            },
            tun,
            pair: None,
        };
        let evidence = || Evidence {
            tun,
            pair: None,
            transport: observe(transport),
            route: Some(link),
            probe: Some(link),
            dns: Some(link),
            barrier: true,
            conflict: false,
            window,
            observed_at: now,
            valid_until: 18,
        };
        let flow = FlowProof {
            class: Class::Tunnel,
            owner: app,
            endpoint: 19,
            link,
            ..transport
        };
        let rule = Application {
            rule: 1,
            owner: app,
            window,
            link,
            dns_profile: 3,
        };
        let event = |proof, packet| ApplicationEvent {
            rule,
            stored: flow,
            packet,
            transport,
            evidence: proof,
        };
        let check = |c: &mut Control, e| authorize_application(now, c, &live, profile, e);
        assert_eq!(
            check(&mut c, event(evidence(), observe(flow))),
            Ok(Class::Tunnel)
        );
        if let Some(old) = previous {
            assert!(check(&mut c, event(evidence(), observe(old))).is_err());
        }
        let mut wrong = observe(flow);
        wrong.dns_profile = Some(7);
        assert!(check(&mut c, event(evidence(), wrong)).is_err());
        let mut physical = flow;
        physical.link = transport.link;
        assert!(check(&mut c, event(evidence(), observe(physical))).is_err());
        let mut missing = evidence();
        match round {
            0 => missing.route = None,
            1 => missing.dns = Some(transport.link),
            2 => missing.probe = None,
            3 => missing.tun.link.luid += 1,
            _ => {
                // A new instance of the same image must invalidate the lease.
                // Restoring the old identity afterwards cannot revive it.
                missing.tun.creator.process.birth += 2;
            }
        }
        assert!(check(&mut c, event(missing, observe(flow))).is_err());
        assert!(check(&mut c, event(evidence(), observe(flow))).is_err());
        previous = Some(flow);
    }
}

// These inputs are already qualified by the caller. Guard cannot infer
// WintunEndSession from an unchanged route. Exercise the explicit veto.
#[test]
fn cancelled_or_reopened_session_cannot_replay_identical_links_and_tcp() {
    let (mut c, live, f, p, sample) = ready_fixture();
    assert_eq!(assess(6, &c, &live, p, f, sample()), Ok(()));
    c.cancel();
    assert_eq!(
        assess(6, &c, &live, p, f, sample()),
        Err(Reason::Transport(Fault::Closed))
    );
    // Even the same device session may see another Start on the same link.
    c.establish(6, 10, false).unwrap();
    assert_eq!(
        assess(6, &c, &live, p, f, sample()),
        Err(Reason::Transport(Fault::Stale))
    );
    let window = c.window(6, 9).unwrap();
    let current = FlowProof { window, ..f };
    let next = Profile {
        transport: TransportGrant {
            window,
            ..p.transport
        },
        ..p
    };
    let mut stale = sample();
    stale.transport = observe(current);
    stale.observed_at = 6;
    assert_eq!(
        assess(6, &c, &live, next, current, stale),
        Err(Reason::Stale)
    );
    let refreshed = || Evidence {
        window,
        observed_at: 6,
        transport: observe(current),
        ..sample()
    };
    assert_eq!(assess(6, &c, &live, next, current, refreshed()), Ok(()));
    c.network_change().unwrap();
    c.establish(7, 10, false).unwrap();
    assert_eq!(
        assess(7, &c, &live, next, current, refreshed()),
        Err(Reason::UnapprovedTun)
    );
}

#[test]
fn matching_tun_and_tcp_cannot_replace_either_live_owner() {
    let (c, _, f, p, sample) = ready_fixture();
    let mut creator = f.owner;
    creator.process = ProcessKey { pid: 8, ..owner(2) };
    creator.image.file += 1;
    let tun = Tun { creator, ..p.tun };
    let pair = Some((creator, f.owner));
    let dual = Profile { tun, pair, ..p };
    let evidence = || Evidence {
        tun,
        pair,
        ..sample()
    };
    let mut live = Processes::<2>::default();
    live.add(f.owner.process).unwrap();
    live.add(creator.process).unwrap();
    assert_eq!(assess(6, &c, &live, dual, f, evidence()), Ok(()));
    // Keep the entire interface, route, DNS, probe and TCP proof unchanged.
    let mut substitute = evidence();
    substitute.tun.creator = f.owner;
    assert_eq!(
        assess(6, &c, &live, dual, f, substitute),
        Err(Reason::UnapprovedTun)
    );
    let mut carrier_replaced = Processes::<2>::default();
    carrier_replaced.add(creator.process).unwrap();
    carrier_replaced.add(owner(3)).unwrap();
    assert_eq!(
        assess(6, &c, &carrier_replaced, dual, f, evidence()),
        Err(Reason::Transport(Fault::Owner))
    );
    assert!(live.exit(creator.process));
    assert_eq!(
        assess(6, &c, &live, dual, f, evidence()),
        Err(Reason::CorePair)
    );
    let replacement = ProcessKey {
        birth: 3,
        ..creator.process
    };
    live.add(replacement).unwrap();
    assert!(!live.exit(creator.process));
    assert!(live.contains(replacement));
    assert_eq!(
        assess(6, &c, &live, dual, f, evidence()),
        Err(Reason::CorePair)
    );
}
