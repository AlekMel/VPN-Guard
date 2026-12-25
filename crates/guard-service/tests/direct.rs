// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::{AppRecord, FlowClass, LinkRecord, Records, Snapshot, sha256};
use guard_policy::{Epoch, flow::*, transition::*};
use guard_service::{Caller, Model};
use std::net::Ipv4Addr;

#[path = "support/vpn_transitions.rs"]
mod vpn_transitions;

fn records() -> Records {
    Records {
        apps: vec![AppRecord {
            image_hash: [1; 32],
            sid_hash: sha256(b"fixture"),
            class: FlowClass::Direct,
            autonomy: true,
        }],
        links: vec![LinkRecord {
            interface_guid: 42u128.to_le_bytes(),
            family: 4,
            priority: 0,
        }],
        endpoints: vec![],
    }
}
fn model(r: Records, steps: usize) -> Model {
    let mut m = Model::new(
        1,
        3,
        4,
        7,
        Snapshot {
            id: 9,
            revision: 5,
            apps: r.apps.len() as u16,
            links: r.links.len() as u16,
            endpoints: r.endpoints.len() as u16,
        },
    )
    .unwrap()
    .with_records(r);
    m.submit(
        Caller {
            local: true,
            principal: 7,
            administrator: true,
        },
        3,
    )
    .unwrap();
    for _ in 0..steps {
        m.step(1).unwrap()
    }
    m
}
fn check(
    m: &mut Model,
    now: u64,
    session: u64,
    dns: Option<u64>,
    luid: u64,
) -> Result<Class, Fault> {
    check_event(m, now, session, dns, luid, 1, |_| {})
}
fn check_event(
    m: &mut Model,
    now: u64,
    session: u64,
    dns: Option<u64>,
    luid: u64,
    generation: u64,
    change: impl FnOnce(&mut guard_dns::Evidence),
) -> Result<Class, Fault> {
    let mut c = Control::new(
        1,
        session,
        Epoch {
            policy: 5,
            network: 4,
        },
    );
    for _ in 0..generation {
        c.establish(1, 12, false).unwrap();
    }
    let window = c.window(1, 10).unwrap();
    let process = ProcessKey {
        boot: 1,
        pid: 6,
        birth: 2,
    };
    let mut live = Processes::<1>::default();
    live.add(process).unwrap();
    let owner = Identity {
        process,
        image: ImageKey {
            path: "fixture",
            file: 3,
            volume: 2,
            sha256: [1; 32],
            publisher: [1; 32],
            signed: true,
        },
        principal: Principal {
            sid: b"fixture",
            service: None,
            session: 1,
            isolation: 1,
        },
    };
    let link = LinkKey {
        device: 42,
        luid: 7,
        compartment: 1,
        index: 3,
        address: Ipv4Addr::new(192, 0, 2, 7).into(),
        prefix: 24,
        scope: 0,
        network: 4,
        role: Role::Physical,
    };
    let grant = AppGrant {
        rule: 1,
        owner,
        links: &[link],
        dns_profile: 8,
        autonomous: true,
        window,
        ipv4: true,
        ipv6: false,
    };
    let stored = FlowProof {
        window,
        owner,
        link,
        endpoint: 1,
        source_port: 44000,
        peer: Peer {
            ip: Ipv4Addr::new(203, 0, 113, 7).into(),
            port: 443,
            protocol: Protocol::Tcp,
        },
        outbound: true,
        class: Class::Direct,
    };
    let mut flow = stored;
    flow.link.luid = luid;
    let key = guard_dns::Key {
        browser: [1; 32],
        network_image: owner.image.sha256,
        sid: sha256(owner.principal.sid),
        settings: [3; 32],
        os_build: 42,
        adapter: link.device,
        profile: grant.dns_profile,
    };
    let audit = guard_dns::Audit {
        key,
        report: [5; 32],
        cold_bootstrap: true,
        answers_isolated: true,
        tls_failure_closed: true,
        outage_closed: true,
        no_shared_queries: true,
        valid_until: 9,
    };
    m.authorize_direct(
        now,
        &c,
        &live,
        grant,
        stored,
        guard_service::DirectEvent {
            dns: dns.map(|_| {
                let mut e = guard_dns::Evidence {
                    audit,
                    current: key,
                    kind: guard_dns::Resolver::AppDohSecure,
                    process,
                    link,
                    window,
                    observed_at: 1,
                    valid_until: 3,
                };
                change(&mut e);
                e
            }),
            packet: Observation {
                flow,
                dns_profile: dns,
                public_destination: true,
                dhcp_request_verified: false,
                unambiguous: true,
            },
        },
    )
}
#[test]
fn only_reconciled_live_catalog_and_session() {
    for step in 0..4 {
        assert_eq!(
            check(&mut model(records(), step), 1, 1, Some(8), 7),
            Err(Fault::Closed)
        )
    }
    let mut m = model(records(), 4);
    assert_eq!(check(&mut m, 2, 1, Some(8), 7), Ok(Class::Direct));
    assert_eq!(check(&mut m, 2, 2, Some(8), 7), Err(Fault::Stale));
    assert_eq!(check(&mut m, 2, 1, None, 7), Err(Fault::Dns));
    assert!(check(&mut m, 2, 1, Some(8), 999).is_err());
    assert_eq!(check(&mut m, 3, 1, Some(8), 7), Err(Fault::Dns));
    assert_eq!(check(&mut m, 4, 1, Some(8), 7), Err(Fault::Closed));
    m.restart(2, 5).unwrap();
    assert_eq!(check(&mut m, 5, 2, Some(8), 7), Err(Fault::Closed));
}
#[test]
fn no_cross_profile_or_link_fallback() {
    for i in 0..7 {
        let mut r = records();
        match i {
            0 => r.links[0].interface_guid = [8; 16],
            1 => r.links[0].family = 6,
            2 => r.apps[0].sid_hash = [2; 32],
            3 => r.apps[0].image_hash = [3; 32],
            4 => r.apps[0].autonomy = false,
            5 => r.apps[0].class = FlowClass::VpnOnly,
            _ => r.apps.push(r.apps[0]),
        }
        assert_eq!(
            check(&mut model(r, 4), 2, 1, Some(8), 7),
            Err(if i < 2 { Fault::Link } else { Fault::Owner })
        );
    }
    let mut m = model(records(), 4).with_records(records());
    assert_eq!(check(&mut m, 2, 1, Some(8), 7), Err(Fault::Closed));
}

#[test]
fn backwards_time_never_revives_a_direct_grant() {
    for t in [3, 4] {
        let mut m = model(records(), 4);
        let _ = check(&mut m, t, 1, Some(8), 7);
        assert_eq!(check(&mut m, 2, 1, Some(8), 7), Err(Fault::Closed));
        assert_eq!(check(&mut m, 3, 1, Some(8), 7), Err(Fault::Closed));
    }
}

// Two real UDP sockets on loopback. Only a fixed lab name and a single
// zero-TTL A record are supported. No system resolver, search or fallback.
fn marker(server: &std::net::UdpSocket, id: u16, answer: Option<[u8; 4]>) -> bool {
    marker_reply(server, id, id, answer)
}

fn marker_reply(
    server: &std::net::UdpSocket,
    id: u16,
    reply_id: u16,
    answer: Option<[u8; 4]>,
) -> bool {
    use std::{net::UdpSocket, time::Duration};
    let ip = server.local_addr().unwrap().ip();
    assert!(ip.is_loopback());
    let client = UdpSocket::bind((ip, 0)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    client.connect(server.local_addr().unwrap()).unwrap();
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(b"\x01\0\0\x01\0\0\0\0\0\0\x05guard\x04test\0\0\x01\0\x01");
    client.send(&query).unwrap();
    let mut buf = [0; 512];
    let (n, from) = server
        .recv_from(&mut buf)
        .unwrap_or_else(|e| panic!("loopback {ip} query {id}: {e}"));
    assert_eq!(from, client.local_addr().unwrap());
    assert_eq!(&buf[..n], query);
    let mut expected = query;
    expected[2] = 0x81;
    expected[3] = 0x80;
    expected[7] = 1;
    expected.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04");
    if let Some(ip) = answer {
        expected[..2].copy_from_slice(&reply_id.to_be_bytes());
        expected.extend(ip);
        assert_eq!(server.send_to(&expected, from).unwrap(), expected.len());
    }

    match client.recv(&mut buf) {
        Ok(n) => {
            assert!(answer.is_some());
            assert_eq!(&buf[..n], expected);
            guard_dns::marker_matches(id, [192, 0, 2, 7], &buf[..n])
        }
        Err(e)
            if answer.is_none()
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
        {
            false
        }
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn vpn_catalog_and_controlled_resolvers_never_fall_back() {
    use guard_vpn::*;
    let a = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let b = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let r = vpn_records();
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    let (mut c, live, app, owner, link, carrier) = vpn_fixture();
    let check = |m: &mut Model, c: &mut Control, dns: bool| {
        let window = c.window(1, 10).unwrap();
        let peer = Peer {
            ip: ip.into(),
            port: 443,
            protocol: Protocol::Tcp,
        };
        let transport = FlowProof {
            class: Class::Transport,
            window,
            owner,
            link: carrier,
            peer,
            endpoint: 2,
            outbound: true,
            source_port: 44000,
        };
        let stored = FlowProof {
            class: Class::Tunnel,
            owner: app,
            endpoint: 3,
            link,
            source_port: 44001,
            ..transport
        };
        let tun = Tun {
            link,
            driver_digest: [3; 32],
            creator: owner,
        };
        let observe = |flow| Observation {
            flow,
            dns_profile: Some(3),
            public_destination: true,
            dhcp_request_verified: false,
            unambiguous: true,
        };
        let profile = Profile {
            transport: TransportGrant {
                owner,
                window,
                link: carrier,
                peer,
            },
            tun,
            pair: None,
        };
        let event = ApplicationEvent {
            rule: Application {
                rule: 7,
                link,
                owner: app,
                window,
                dns_profile: 3,
            },
            stored,
            packet: observe(stored),
            transport,
            evidence: Evidence {
                tun,
                pair: None,
                transport: observe(transport),
                route: Some(link),
                probe: Some(link),
                dns: dns.then_some(link),
                barrier: true,
                conflict: false,
                window,
                observed_at: 1,
                valid_until: 9,
            },
        };
        m.authorize_vpn(2, c, &live, profile, event)
    };
    for i in 0..5 {
        let mut bad = r.clone();
        match i {
            0 => bad.apps[0].sid_hash = [4; 32],
            1 => bad.apps[0].class = FlowClass::Direct,
            2 => bad.endpoints[0].port = 80,
            3 => bad.links[0].family = 6,
            _ => bad.apps[0].image_hash = [7; 32],
        }
        assert!(check(&mut model(bad, 4), &mut c, true).is_err());
    }
    let mut m = model(r, 4);
    let good = Some([192, 0, 2, 7]);
    assert_eq!(
        check(&mut m, &mut c, marker(&a, 1, good)),
        Ok(Class::Tunnel)
    );
    assert_eq!(
        check(&mut m, &mut c, marker(&b, 2, Some([192, 0, 2, 9]))),
        Err(Reason::Dns)
    );
    assert!(c.window(1, 10).is_err());
    c.establish(1, 12, true).unwrap();
    assert_eq!(check(&mut m, &mut c, marker(&a, 3, None)), Err(Reason::Dns));
    assert!(c.window(1, 10).is_err());
    c.establish(1, 12, true).unwrap();
    assert_eq!(
        check(&mut m, &mut c, marker(&a, 4, good)),
        Ok(Class::Tunnel)
    );
}

#[test]
fn tunnel_admission_requires_a_complete_snapshot() {
    use guard_vpn::admission::*;
    let (mut c, live, plan) = dual_fixture();
    let mut m = dual_model();
    let mut driver = MemoryDriver::default();
    let mut gate = Gate::new(&mut driver);
    let mut s = sample(plan);
    s.paths[1].route = None;
    assert!(gate.install(&mut m, &mut c, &live, plan, s).is_err());
    assert!(c.window(1, 10).is_err());
    drop(gate);
    assert!(driver.entry.is_none());
}
fn vpn_records() -> Records {
    let mut r = records();
    r.apps[0].class = FlowClass::VpnOnly;
    r.apps[0].autonomy = false;
    let ip = Ipv4Addr::new(192, 0, 2, 10);
    r.endpoints.push(guard_driver_api::EndpointRecord {
        family: 4,
        address: ip.to_ipv6_mapped().octets(),
        protocol: 6,
        port: 443,
    });
    r
}
fn vpn_fixture() -> (
    Control,
    Processes<2>,
    Identity<'static>,
    Identity<'static>,
    LinkKey,
    LinkKey,
) {
    let mut c = Control::new(
        1,
        1,
        Epoch {
            policy: 5,
            network: 4,
        },
    );
    c.establish(1, 12, true).unwrap();
    let mut live = Processes::<2>::default();
    let mut owner = Identity {
        process: ProcessKey {
            boot: 1,
            pid: 6,
            birth: 1,
        },
        image: ImageKey {
            path: "app",
            file: 3,
            volume: 2,
            sha256: [1; 32],
            publisher: [1; 32],
            signed: true,
        },
        principal: Principal {
            sid: b"fixture",
            service: None,
            session: 1,
            isolation: 1,
        },
    };
    live.add(owner.process).unwrap();
    let app = owner;
    owner.process = ProcessKey {
        boot: 1,
        pid: 7,
        birth: 2,
    };
    owner.image.file = 5;
    owner.image.sha256 = [2; 32];
    owner.image.path = "core";
    live.add(owner.process).unwrap();
    let link = LinkKey {
        device: 42,
        luid: 7,
        compartment: 1,
        index: 3,
        address: Ipv4Addr::new(192, 0, 2, 7).into(),
        prefix: 24,
        scope: 0,
        network: 4,
        role: Role::Tunnel,
    };
    let carrier = LinkKey {
        device: 55,
        luid: 9,
        index: 4,
        role: Role::Physical,
        address: Ipv4Addr::new(192, 0, 2, 8).into(),
        ..link
    };
    (c, live, app, owner, link, carrier)
}
use guard_vpn::admission::{Device, Failure, Gate, Plan, Sample};
use guard_vpn::{Evidence, Reason, Tun};

#[derive(Default)]
struct MemoryDriver {
    entry: Option<Plan<'static>>,
    pending: Option<Plan<'static>>,
    fault: u8,
    clock: std::rc::Rc<std::cell::Cell<u64>>,
}
impl Device<'static> for MemoryDriver {
    fn now(&self) -> u64 {
        self.clock.get().max(2)
    }
    fn revoke(&mut self) -> bool {
        if self.fault == 4 && self.entry.is_some() {
            return false;
        }
        self.entry = None;
        self.pending = None;
        true
    }
    fn stage(&mut self, plan: Plan<'static>, checked_at: u64) -> bool {
        assert_eq!(self.now(), checked_at);
        self.pending = Some(plan);
        self.fault != 1
    }
    fn commit(&mut self) -> bool {
        self.entry = self.pending.take();
        if self.fault == 3 {
            self.entry.as_mut().unwrap().tun[1].link.luid += 1
        }
        if self.fault == 5 {
            self.clock.set(3)
        }
        !matches!(self.fault, 2 | 4)
    }
    fn inspect(&mut self) -> Option<Option<Plan<'static>>> {
        if self.fault == 6 && self.entry.is_some() {
            None
        } else {
            Some(self.entry)
        }
    }
}
fn dual_model() -> Model {
    let mut r = vpn_records();
    r.links.push(LinkRecord {
        family: 6,
        priority: 1,
        ..r.links[0]
    });
    model(r, 4)
}
fn dual_fixture() -> (Control, Processes<2>, Plan<'static>) {
    let (c, live, app, owner, link, physical) = vpn_fixture();
    let window = c.window(1, 10).unwrap();
    let carrier = FlowProof {
        class: Class::Transport,
        window,
        owner,
        link: physical,
        peer: Peer {
            ip: Ipv4Addr::new(192, 0, 2, 10).into(),
            port: 443,
            protocol: Protocol::Tcp,
        },
        endpoint: 2,
        outbound: true,
        source_port: 44000,
    };
    let v4 = Tun {
        link,
        creator: owner,
        driver_digest: [3; 32],
    };
    let v6 = Tun {
        link: LinkKey {
            address: "2001:db8::7".parse().unwrap(),
            prefix: 64,
            ..link
        },
        ..v4
    };
    (
        c,
        live,
        Plan {
            rule: 7,
            owner: app,
            carrier,
            tun: [v4, v6],
            dns_profile: 3,
            dns_digest: [7; 32],
        },
    )
}
fn observe_dual(flow: FlowProof<'static>) -> Observation<'static> {
    Observation {
        flow,
        dns_profile: Some(3),
        public_destination: true,
        dhcp_request_verified: false,
        unambiguous: true,
    }
}
fn sample(p: Plan<'static>) -> Sample<'static> {
    Sample {
        paths: p.tun.map(|tun| Evidence {
            tun,
            pair: None,
            transport: observe_dual(p.carrier),
            route: Some(tun.link),
            probe: Some(tun.link),
            dns: Some(tun.link),
            barrier: true,
            conflict: false,
            window: p.carrier.window,
            observed_at: 1,
            valid_until: 3,
        }),
        exclusive_dns: true,
        dns_digest: p.dns_digest,
    }
}
fn flow(p: Plan<'static>, v6: bool) -> FlowProof<'static> {
    FlowProof {
        owner: p.owner,
        class: Class::Tunnel,
        link: p.tun[usize::from(v6)].link,
        endpoint: 27,
        source_port: 44001,
        peer: Peer {
            ip: if v6 { "2001:db8::80" } else { "198.51.100.80" }
                .parse()
                .unwrap(),
            port: 443,
            protocol: if v6 { Protocol::Udp } else { Protocol::Tcp },
        },
        ..p.carrier
    }
}
#[test]
fn tunnel_admission_rolls_back_partial_commit_and_lost_ack() {
    for fault in 1..=6 {
        let (mut c, live, p) = dual_fixture();
        let mut m = dual_model();
        let mut driver = MemoryDriver {
            fault,
            ..Default::default()
        };
        let mut g = Gate::new(&mut driver);
        let err = g.install(&mut m, &mut c, &live, p, sample(p)).unwrap_err();
        assert_eq!(
            err,
            match fault {
                4 => Failure::Uncertain,
                5 => Failure::Trust(Reason::Stale),
                _ => Failure::Apply,
            }
        );
        assert_eq!(
            g.refresh(&mut m, &mut c, &live, sample(p)),
            Err(Failure::Closed)
        );
        assert!(c.window(1, 10).is_err());
        drop(g);
        assert_eq!(driver.entry.is_some(), fault == 4);
        assert!(driver.pending.is_none());
    }
}
#[test]
fn tunnel_admission_checks_every_family_and_invalidates_the_pair() {
    for failure in 0..16 {
        let (mut c, mut live, p) = dual_fixture();
        let before_claim = c;
        let mut m = dual_model();
        let mut d = MemoryDriver::default();
        let clock = d.clock.clone();
        let mut g = Gate::new(&mut d);
        g.install(&mut m, &mut c, &live, p, sample(p)).unwrap();
        for family in [false, true] {
            let f = flow(p, family);
            assert_eq!(
                g.packet(&mut m, &mut c, &live, sample(p), f, observe_dual(f)),
                Ok(Class::Tunnel)
            );
            let other = FlowProof {
                link: p.carrier.link,
                ..f
            };
            assert!(
                g.packet(&mut m, &mut c, &live, sample(p), other, observe_dual(other))
                    .is_err()
            );
            let mut bad = observe_dual(f);
            bad.dns_profile = Some(99);
            assert!(g.packet(&mut m, &mut c, &live, sample(p), f, bad).is_err());
        }
        let mut s = sample(p);
        match failure {
            0 => s.paths[0].dns = None,
            1 => s.paths[1].probe = None,
            2 => s.paths[1].tun.link.index += 1,
            3 => s.paths[0].tun.link.luid += 1,
            4 => s.dns_digest = [9; 32],
            5 => s.exclusive_dns = false,
            6 => s.paths[0].conflict = true,
            7 => s.paths[1].barrier = false,
            8 => c.network_change().unwrap(),
            9 => m.restart(2, 2).unwrap(),
            10 => {
                assert!(live.exit(p.owner.process));
            }
            11 => clock.set(3),
            12 => s.paths[1].transport.flow.peer.port += 1,
            13 => s.paths[0].route = Some(p.carrier.link),
            14 => s.paths[0].valid_until += 1,
            _ => c = before_claim,
        }
        let f = flow(p, false);
        assert!(
            g.packet(&mut m, &mut c, &live, s, f, observe_dual(f))
                .is_err()
        );
        assert_eq!(
            g.packet(&mut m, &mut c, &live, sample(p), f, observe_dual(f)),
            Err(Failure::Closed)
        );
        drop(g);
        assert!(d.entry.is_none());
    }
}
#[test]
fn tunnel_admission_requires_fresh_plan_for_recovery() {
    let (mut c, live, mut p) = dual_fixture();
    let mut m = dual_model();
    let mut d = MemoryDriver::default();
    let mut g = Gate::new(&mut d);
    g.install(&mut m, &mut c, &live, p, sample(p)).unwrap();
    let old = flow(p, true);
    g.close(&mut c).unwrap();
    c.establish(1, 12, true).unwrap();
    assert!(g.install(&mut m, &mut c, &live, p, sample(p)).is_err());
    c.establish(1, 12, true).unwrap();
    p.carrier.window = c.window(1, 10).unwrap();
    g.install(&mut m, &mut c, &live, p, sample(p)).unwrap();
    assert!(
        g.packet(&mut m, &mut c, &live, sample(p), old, observe_dual(old))
            .is_err()
    );
    let fresh = flow(p, true);
    assert_eq!(
        g.packet(&mut m, &mut c, &live, sample(p), fresh, observe_dual(fresh)),
        Ok(Class::Tunnel)
    );
    drop(g);
    assert!(d.entry.is_none());
}

#[test]
fn tunnel_admission_cannot_replay_after_gate_drop_or_arm_a_split_tun() {
    for case in 0..5 {
        let (mut c, live, mut p) = dual_fixture();
        let mut m = dual_model();
        let mut d = MemoryDriver::default();
        match case {
            0 => Gate::new(&mut d)
                .install(&mut m, &mut c, &live, p, sample(p))
                .unwrap(),
            1 => p.tun[1].link.luid += 1,
            2 => p.tun[1].driver_digest = [9; 32],
            3 => p.tun[1].link.address = "::ffff:192.0.2.7".parse().unwrap(),
            _ => p.tun[1].link.compartment += 1,
        }
        assert!(
            Gate::new(&mut d)
                .install(&mut m, &mut c, &live, p, sample(p))
                .is_err()
        );
        assert!(d.entry.is_none());
    }
}

// Use the driver sources only in this host-side VG01 contract test.
#[cfg(windows)]
extern crate self as protocol;
#[cfg(windows)]
#[allow(dead_code, unused_imports, clippy::chunks_exact_to_as_chunks, clippy::collapsible_if)]
#[rustfmt::skip]
#[path = "../../../kernel/protocol/src/abi/mod.rs"]
mod abi;
#[cfg(windows)]
#[allow(dead_code, unexpected_cfgs)]
#[rustfmt::skip]
#[path = "../../../kernel/driver/src/device_gate.rs"]
mod device_gate;
#[cfg(windows)]
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../../../kernel/driver/src/instance.rs"]
mod instance;
#[cfg(windows)]
#[allow(dead_code, unexpected_cfgs, clippy::chunks_exact_to_as_chunks)]
#[rustfmt::skip]
#[path = "../../../kernel/driver/src/policy.rs"]
mod policy;
#[cfg(windows)]
#[path = "support/session.rs"]
mod session;

#[cfg(windows)]
#[test]
fn tunnel_admission_vg01_adapter_with_independent_evidence() {
    use guard_runtime::device::{Binding, Fault as IoFault, Phase, Session, Transport};
    struct Wire {
        kernel: guard_driver_api::Mock,
        expected: Plan<'static>,
        digest: [u8; 32],
        deny: Option<Phase>,
        corrupt: u16,
        ops: std::rc::Rc<std::cell::RefCell<Vec<u16>>>,
    }
    impl Transport for Wire {
        fn probe_carrier(
            &mut self,
            carrier: Identity<'_>,
            q: guard_runtime::device::InstanceRequest,
        ) -> Option<u64> {
            assert_eq!(carrier, self.expected.carrier.owner);
            assert_ne!(carrier.process, self.expected.owner.process);
            assert_ne!(carrier.image.sha256, self.expected.owner.image.sha256);
            assert_eq!((q.session, q.network, q.revision, q.deadline), (1, 4, 5, 5));
            let ops = self.ops.borrow();
            assert_eq!(q.last, ops.len() as u64);
            match q.phase {
                Phase::BeforePrepare => {
                    assert_eq!(q.expected, 0);
                    assert!(ops.ends_with(&[4, 6, 6]));
                }
                Phase::BeforeCommit => {
                    assert_eq!(q.expected, 45);
                    assert_eq!(ops.last(), Some(&2));
                }
                Phase::Active => {
                    assert_eq!(q.expected, 45);
                    assert_eq!(ops.last(), Some(&6));
                }
            }
            Some(45)
        }
        fn bound_stamp(&mut self, plan: Plan<'_>, b: Binding, deadline: u64) -> Option<[u8; 32]> {
            assert_eq!(deadline, 5);
            assert_eq!(plan, self.expected);
            assert_eq!(
                b,
                Binding {
                    session: 1,
                    network: 4,
                    revision: 5,
                    digest: self.digest
                }
            );
            Some([1; 32])
        }
        fn now(&self) -> u64 {
            2
        }
        fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, IoFault> {
            let op = guard_driver_api::decode(frame).unwrap().command.opcode();
            self.ops.borrow_mut().push(op);
            let n = self
                .kernel
                .call(frame, 2, out)
                .map_err(|_| IoFault::Io)?
                .len();
            if op == self.corrupt {
                if op == 3 {
                    return Err(IoFault::Io);
                }
                out[100] ^= 1;
            }
            Ok(n)
        }
        fn probe_application(
            &mut self,
            owner: Identity<'_>,
            q: guard_runtime::device::InstanceRequest,
            b: Binding,
            carrier: u64,
        ) -> Option<u64> {
            assert_eq!(owner, self.expected.owner);
            assert_eq!(carrier, 45);
            assert_eq!(b.digest, self.digest);
            assert_eq!(q.last, self.ops.borrow().len() as u64);
            Some(57)
        }
        fn attest(&mut self, b: Binding, plan: Plan<'_>, phase: Phase) -> bool {
            assert_eq!(
                b,
                Binding {
                    session: 1,
                    network: 4,
                    revision: 5,
                    digest: self.digest
                }
            );
            assert_eq!(plan, self.expected);
            self.deny != Some(phase)
        }
    }
    for (deny, corrupt) in [
        (Some(Phase::BeforePrepare), 0),
        (Some(Phase::BeforeCommit), 0),
        (Some(Phase::Active), 0),
        (None, 2),
        (None, 3),
        (None, 0),
    ] {
        let (mut c, live, p) = dual_fixture();
        let mut m = dual_model();
        let mut rec = vpn_records();
        rec.links.push(LinkRecord {
            family: 6,
            priority: 1,
            ..rec.links[0]
        });
        let digest = rec.digest();
        let mut kernel = guard_driver_api::Mock::new(
            1,
            4,
            4,
            Snapshot {
                id: p.rule,
                revision: 5,
                apps: 1,
                links: 2,
                endpoints: 1,
            },
        );
        kernel.trust_records(rec);
        let ops = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let wire = Wire {
            kernel,
            expected: p,
            digest,
            deny,
            corrupt,
            ops: ops.clone(),
        };
        let mut session = Session::open(wire).unwrap();
        let mut g = Gate::new(&mut session);
        let result = g.install(&mut m, &mut c, &live, p, sample(p));
        if corrupt != 0 {
            assert_eq!(result, Err(Failure::Uncertain));
            assert_eq!(
                g.refresh(&mut m, &mut c, &live, sample(p)),
                Err(Failure::Closed)
            );
            drop(g);
            assert_eq!(session.empty(), Err(IoFault::Closed));
            assert_eq!(ops.borrow().last(), Some(&corrupt));
            continue;
        }
        assert_eq!(
            ops.borrow().contains(&2),
            deny != Some(Phase::BeforePrepare)
        );
        assert_eq!(
            ops.borrow().contains(&3),
            matches!(deny, None | Some(Phase::Active))
        );
        assert_eq!(result.is_ok(), deny.is_none(), "{deny:?} {result:?}");
        if deny.is_none() {
            let f = flow(p, true);
            assert_eq!(
                g.packet(&mut m, &mut c, &live, sample(p), f, observe_dual(f)),
                Ok(Class::Tunnel)
            );
            c.network_change().unwrap();
            assert!(g.refresh(&mut m, &mut c, &live, sample(p)).is_err());
        }
        drop(g);
        assert!(session.empty().unwrap());
    }
}
#[test]
fn direct_dns_loss_cannot_be_undone_by_an_old_success() {
    let mut m = model(records(), 4);
    assert_eq!(check(&mut m, 2, 1, Some(8), 7), Ok(Class::Direct));
    assert_eq!(check(&mut m, 2, 1, None, 7), Err(Fault::Dns));
    assert_eq!(check(&mut m, 2, 1, Some(8), 7), Err(Fault::Dns));
}

#[test]
fn tunnel_rejects_late_catalog_completion() {
    use guard_vpn::admission::Catalog;
    struct Slow {
        model: Model,
        clock: std::rc::Rc<std::cell::Cell<u64>>,
        remaining: usize,
    }
    impl Catalog for Slow {
        fn check(&mut self, now: u64, c: &Control, p: &Plan<'_>) -> Result<(), Reason> {
            self.model.check(now, c, p)?;
            self.remaining -= 1;
            if self.remaining == 0 {
                self.clock.set(3);
            }
            Ok(())
        }
    }
    for remaining in [2, 3] {
        let (mut c, live, p) = dual_fixture();
        let mut d = MemoryDriver::default();
        let mut m = Slow {
            model: dual_model(),
            clock: d.clock.clone(),
            remaining,
        };
        let mut g = Gate::new(&mut d);
        let installed = g.install(&mut m, &mut c, &live, p, sample(p));
        if remaining == 2 {
            assert_eq!(installed, Err(Failure::Trust(Reason::Stale)));
        } else {
            installed.unwrap();
            let f = flow(p, true);
            assert_eq!(
                g.packet(&mut m, &mut c, &live, sample(p), f, observe_dual(f)),
                Err(Failure::Trust(Reason::Stale))
            );
        }
        assert!(c.window(2, 10).is_err());
        assert_eq!(
            g.refresh(&mut m, &mut c, &live, sample(p)),
            Err(Failure::Closed)
        );
    }
}

#[test]
fn tunnel_revokes_both_families_on_late_or_changed_evidence() {
    for i in [0, 1] {
        for case in 0..5 {
            let (mut c, live, p) = dual_fixture();
            let mut d = MemoryDriver::default();
            let mut m = dual_model();
            let mut g = Gate::new(&mut d);
            let mut fresh = sample(p);
            fresh.paths[i].observed_at = 2;
            g.install(&mut m, &mut c, &live, p, fresh).unwrap();
            let mut next = sample(p);
            next.paths[i].observed_at = 2;
            match case {
                0 => next.paths[i].observed_at = 1,
                1 => next.paths[i].route = None,
                2 => next.paths[i].dns = Some(p.carrier.link),
                3 => next.paths[i].tun.link.device += 1,
                _ => c.restart(2),
            }
            let f = flow(p, i == 0);
            assert!(
                g.packet(&mut m, &mut c, &live, next, f, observe_dual(f))
                    .is_err()
            );
            assert_eq!(
                g.refresh(&mut m, &mut c, &live, sample(p)),
                Err(Failure::Closed)
            );
            assert!(c.window(2, 10).is_err());
        }
    }
}

#[test]
fn direct_requires_new_generation_after_dns_or_link_change() {
    for case in 0..5 {
        let mut m = model(records(), 4);
        let run = |m: &mut Model, generation, change: fn(&mut guard_dns::Evidence)| {
            check_event(m, 2, 1, Some(8), 7, generation, change)
        };
        assert_eq!(run(&mut m, 1, |e| e.observed_at = 2), Ok(Class::Direct));
        let changed = match case {
            0 => run(&mut m, 1, |_| {}),
            1 => run(&mut m, 1, |e| {
                e.observed_at = 2;
                e.valid_until += 1;
            }),
            2 => run(&mut m, 1, |e| {
                e.observed_at = 2;
                e.current.settings = [4; 32];
                e.audit.key = e.current;
            }),
            3 => run(&mut m, 1, |e| e.kind = guard_dns::Resolver::Automatic),
            _ => check(&mut m, 2, 1, Some(8), 99),
        };
        assert!(changed.is_err());
        assert_eq!(run(&mut m, 1, |e| e.observed_at = 2), Err(Fault::Dns));
        assert_eq!(run(&mut m, 2, |e| e.observed_at = 2), Ok(Class::Direct));
        assert_eq!(run(&mut m, 1, |_| {}), Err(Fault::Stale));
    }
}
#[cfg(windows)]
#[test]
fn vg01_rejects_foreign_proof_late_writes_and_unsolicited_renewal() {
    use guard_runtime::device::{Binding, Fault as IoFault, Phase, Session, Transport};
    use std::{cell::RefCell, rc::Rc};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Change {
        SessionId,
        Network,
        Policy,
        SlowPrepare,
        SlowAttestation(Phase),
        ForeignClock,
        LateFirstDeadline,
        ZeroLocal,
        RollbackDuringRead,
        MissingLocal,
        ChangedLocal(Phase),
        ExpiredDuringRead,
        LostOnRefresh,
        MissingIoctl,
        EmptyStartKey,
        AppLost(Phase),
        SameRole,
        AppReplaced,
        KeyChanged(Phase),
        LostProbeOnRefresh,
        ProbeExpired,
        UnrequestedRenewal,
    }
    use Change::*;
    struct Channel {
        kernel: guard_driver_api::Mock,
        tick: u64,
        change: Change,
        ops: Rc<RefCell<Vec<u16>>>,
        reads: usize,
        phase: Option<Phase>,
    }
    impl Transport for Channel {
        fn probe_carrier(
            &mut self,
            carrier: Identity<'_>,
            q: guard_runtime::device::InstanceRequest,
        ) -> Option<u64> {
            assert_eq!(carrier.process.pid, 7);
            assert_eq!(carrier.image.sha256, [2; 32]);
            assert_eq!(q.last, self.ops.borrow().len() as u64);
            match self.change {
                MissingIoctl => None,
                EmptyStartKey => Some(0),
                ProbeExpired => {
                    self.tick = 5;
                    Some(45)
                }
                KeyChanged(phase) if phase == q.phase => Some(46),
                LostProbeOnRefresh if self.reads > 1 => None,
                _ => Some(45),
            }
        }
        fn bound_stamp(&mut self, _: Plan<'_>, b: Binding, deadline: u64) -> Option<[u8; 32]> {
            assert_eq!((b.session, b.network, b.revision, deadline), (1, 4, 5, 5));
            match self.change {
                MissingLocal => None,
                LostOnRefresh if self.reads > 1 => None,
                ZeroLocal => Some([0; 32]),
                RollbackDuringRead if self.reads > 1 => {
                    self.tick = if self.tick == 2 { 3 } else { 2 };
                    Some([1; 32])
                }
                ChangedLocal(p) if self.phase == Some(p) => Some([2; 32]),
                ExpiredDuringRead if self.reads > 1 => {
                    self.tick = 5;
                    Some([1; 32])
                }
                _ => Some([1; 32]),
            }
        }
        fn now(&self) -> u64 {
            self.tick
        }
        fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, IoFault> {
            let op = guard_driver_api::decode(frame).unwrap().command.opcode();
            self.ops.borrow_mut().push(op);
            let n = self
                .kernel
                .call(frame, self.tick, out)
                .map_err(|_| IoFault::Io)?
                .len();
            if op == 2 && self.change == SlowPrepare {
                self.tick = 3;
            }
            if op == 6 && out[60] == 1 {
                self.reads += 1;
                match self.change {
                    ForeignClock => out[52..60].copy_from_slice(&13_400_000_000u64.to_le_bytes()),
                    LateFirstDeadline => out[52..60].copy_from_slice(&6u64.to_le_bytes()),
                    UnrequestedRenewal if self.reads > 1 => {
                        out[52..60].copy_from_slice(&6u64.to_le_bytes())
                    }
                    _ => {}
                }
            }
            Ok(n)
        }
        fn probe_application(
            &mut self,
            _: Identity<'_>,
            q: guard_runtime::device::InstanceRequest,
            _: Binding,
            carrier: u64,
        ) -> Option<u64> {
            match self.change {
                SameRole => Some(carrier),
                AppLost(phase) if phase == q.phase => None,
                AppReplaced if q.phase == Phase::BeforeCommit => Some(58),
                _ => Some(57),
            }
        }
        // Deliberately over-permissive test attester. The adapter must independently
        // reject contradictions visible in the protocol, even with this callback.
        fn attest(&mut self, _: Binding, _: Plan<'_>, phase: Phase) -> bool {
            self.phase = Some(phase);
            if self.change == SlowAttestation(phase) {
                self.tick = 3;
            }
            true
        }
    }

    for change in [
        SessionId,
        Network,
        Policy,
        SlowPrepare,
        SlowAttestation(Phase::BeforePrepare),
        SlowAttestation(Phase::BeforeCommit),
        ForeignClock,
        LateFirstDeadline,
        ZeroLocal,
        RollbackDuringRead,
        MissingLocal,
        ChangedLocal(Phase::BeforePrepare),
        ChangedLocal(Phase::BeforeCommit),
        ChangedLocal(Phase::Active),
        ExpiredDuringRead,
        LostOnRefresh,
        MissingIoctl,
        EmptyStartKey,
        SameRole,
        AppLost(Phase::BeforePrepare),
        AppLost(Phase::BeforeCommit),
        AppLost(Phase::Active),
        AppReplaced,
        KeyChanged(Phase::BeforeCommit),
        KeyChanged(Phase::Active),
        LostProbeOnRefresh,
        ProbeExpired,
        UnrequestedRenewal,
    ] {
        let (mut c, live, p) = dual_fixture();
        let mut m = dual_model();
        let mut rec = vpn_records();
        rec.links.push(LinkRecord {
            family: 6,
            priority: 1,
            ..rec.links[0]
        });
        let revision = if change == Policy { 8 } else { 4 };
        let mut kernel = guard_driver_api::Mock::new(
            if change == SessionId { 2 } else { 1 },
            revision,
            if change == Network { 9 } else { 4 },
            Snapshot {
                id: p.rule,
                revision: revision + 1,
                apps: 1,
                links: 2,
                endpoints: 1,
            },
        );
        kernel.trust_records(rec);
        let ops = Rc::new(RefCell::new(Vec::new()));
        let mut session = Session::open(Channel {
            kernel,
            change,
            tick: 2,
            ops: ops.clone(),
            reads: 0,
            phase: None,
        })
        .unwrap();
        let mut gate = Gate::new(&mut session);
        let result = gate.install(&mut m, &mut c, &live, p, sample(p));
        let denied = if matches!(
            change,
            UnrequestedRenewal
                | ExpiredDuringRead
                | RollbackDuringRead
                | LostOnRefresh
                | LostProbeOnRefresh
        ) {
            result.unwrap();
            gate.refresh(&mut m, &mut c, &live, sample(p)).is_err()
        } else {
            result.is_err()
        };
        let unexpected_write = match change {
            SessionId
            | Network
            | Policy
            | ZeroLocal
            | MissingLocal
            | MissingIoctl
            | EmptyStartKey
            | SameRole
            | AppLost(Phase::BeforePrepare)
            | ProbeExpired
            | ChangedLocal(Phase::BeforePrepare)
            | SlowAttestation(Phase::BeforePrepare) => ops.borrow().contains(&2),
            SlowPrepare
            | AppLost(Phase::BeforeCommit)
            | AppReplaced
            | KeyChanged(Phase::BeforeCommit)
            | ChangedLocal(Phase::BeforeCommit)
            | SlowAttestation(Phase::BeforeCommit) => ops.borrow().contains(&3),
            _ => false,
        };
        assert!(denied, "{change:?}");
        assert!(!unexpected_write, "{change:?}: {:?}", ops.borrow());
        assert!(c.window(2, 10).is_err(), "{change:?}");
        assert_eq!(
            gate.refresh(&mut m, &mut c, &live, sample(p)),
            Err(Failure::Closed)
        );
        // RevokeAll, the session's empty readback and the Gate's independent check.
        assert!(
            ops.borrow().ends_with(&[4, 6, 6]),
            "{change:?}: {:?}",
            ops.borrow()
        );
    }
}
#[cfg(windows)]
#[test]
fn gate_owner_needs_independent_dns_before_claim_and_withdraws_on_gap() {
    use guard_runtime::device::supervise;
    use std::sync::Mutex;
    for loss in 0..5 {
        let (c, _, plan) = dual_fixture();
        let owner = Mutex::new(c);
        // If a missing DNS proof ever reaches stage, return Apply instead
        // of Trust(Dns) so the test catches the ordering regression.
        let mut driver = MemoryDriver {
            fault: u8::from(loss < 4),
            ..Default::default()
        };
        let mut catalog = dual_model();
        let mut calls = 0;
        let mut published = 0;
        let result = supervise(
            &mut driver,
            &owner,
            plan,
            &mut catalog,
            || {
                calls += 1;
                if calls == 2 {
                    assert!(
                        owner
                            .try_lock()
                            .unwrap()
                            .check_claim(plan.carrier.window, 2)
                            .is_ok()
                    );
                    return None;
                }
                let (_, live, _) = dual_fixture();
                let mut s = sample(plan);
                match loss {
                    0 => s.dns_digest = [0; 32],
                    1 => s.exclusive_dns = false,
                    2 | 3 => s.paths[loss - 2].dns = None,
                    _ => (),
                }
                Some((live, s))
            },
            |until| {
                if let Some(deadline) = until {
                    assert!(owner.try_lock().is_err());
                    assert_eq!(deadline, 3);
                    published += 1;
                }
                true
            },
        );
        assert_eq!(
            result,
            Err(if loss < 4 {
                Failure::Trust(Reason::Dns)
            } else {
                Failure::Closed
            })
        );
        assert_eq!(published, usize::from(loss == 4));
        assert_eq!(calls, 1 + usize::from(loss == 4));
        assert!(driver.entry.is_none() && driver.pending.is_none());
        assert!(
            owner
                .lock()
                .unwrap()
                .check_claim(plan.carrier.window, 2)
                .is_err()
        );
    }
}

#[cfg(windows)]
#[test]
fn gate_owner_revokes_on_lost_context_and_reports_uncertain_cleanup() {
    use guard_runtime::device::supervise;
    use std::sync::Mutex;
    for fault in [0, 4] {
        let (c, _, plan) = dual_fixture();
        let owner = Mutex::new(c);
        let mut driver = MemoryDriver {
            fault,
            ..Default::default()
        };
        let mut samples = 0;
        let result = supervise(
            &mut driver,
            &owner,
            plan,
            &mut dual_model(),
            || {
                samples += 1;
                assert_eq!(samples, 1);
                Some((dual_fixture().1, sample(plan)))
            },
            |until| until.is_none(),
        );
        assert_eq!(
            result,
            Err(if fault == 4 {
                Failure::Uncertain
            } else {
                Failure::Closed
            })
        );
        assert_eq!(driver.entry.is_some(), fault == 4);
        assert!(
            owner
                .lock()
                .unwrap()
                .check_claim(plan.carrier.window, 2)
                .is_err()
        );
    }
}

include!("../../../lab/vgap/order.rs");
