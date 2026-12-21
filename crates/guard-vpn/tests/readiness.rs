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
                publisher: 9,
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
fn readiness_requires_all_channels_and_current_proofs() {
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
    let observed = || Evidence {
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
