// SPDX-License-Identifier: GPL-3.0-only
//! Synthetic Gate transitions and separate loopback DNS controls.
//! No application, OS power state, TUN, WFP or physical packet is exercised.
use super::*;
use std::net::{IpAddr, Ipv6Addr, UdpSocket};

fn packets(p: Plan<'static>) -> impl Iterator<Item = FlowProof<'static>> {
    [false, true].into_iter().flat_map(move |v6| {
        let tcp = FlowProof {
            peer: Peer {
                protocol: Protocol::Tcp,
                ..flow(p, v6).peer
            },
            ..flow(p, v6)
        };
        [
            tcp,
            FlowProof {
                endpoint: 28,
                source_port: 44002,
                ..tcp
            },
            FlowProof {
                endpoint: 29,
                source_port: 44003,
                peer: Peer {
                    protocol: Protocol::Udp,
                    port: 53,
                    ..tcp.peer
                },
                ..tcp
            },
        ]
    })
}

#[derive(Clone, Copy, Debug)]
enum Loss {
    TunOff,
    VpnStop,
    CarrierRestart,
    CreatorRestart,
    Probe,
    Route4,
    Route6,
    Adapter,
    Address,
    NetworkEpoch,
    Suspend,
    ServiceStop,
    Session,
    Deadline,
    Channel,
}

#[test]
fn t10_to_t15_model_old_flows_and_new_attempts() {
    use Loss::*;
    for loss in [
        TunOff,
        VpnStop,
        CarrierRestart,
        CreatorRestart,
        Probe,
        Route4,
        Route6,
        Adapter,
        Address,
        NetworkEpoch,
        Suspend,
        ServiceStop,
        Session,
        Deadline,
        Channel,
    ] {
        for round in 0..200 {
            let (mut c, _, mut p) = dual_fixture();
            let mut live = Processes::<3>::default();
            live.add(p.owner.process).unwrap();
            live.add(p.carrier.owner.process).unwrap();
            if matches!(loss, CreatorRestart) {
                for tun in &mut p.tun {
                    tun.creator.process = ProcessKey {
                        pid: 8,
                        birth: 3,
                        boot: 1,
                    };
                    tun.creator.image.file = 6;
                    tun.creator.image.sha256 = [6; 32];
                    tun.creator.image.path = "creator";
                }
                live.add(p.tun[0].creator.process).unwrap();
            }
            let proof = || {
                let mut s = sample(p);
                for e in &mut s.paths {
                    if e.tun.creator != p.carrier.owner {
                        e.pair = Some((e.tun.creator, p.carrier.owner));
                    }
                }
                s
            };
            let mut m = dual_model();
            let mut d = MemoryDriver::default();
            let clock = d.clock.clone();
            let mut g = Gate::new(&mut d);
            g.install(&mut m, &mut c, &live, p, proof()).unwrap();
            for f in packets(p) {
                assert_eq!(
                    g.packet(&mut m, &mut c, &live, proof(), f, observe_dual(f)),
                    Ok(Class::Tunnel)
                );
            }
            let mut s = proof();
            let i = round % 2;
            match loss {
                TunOff => s.paths.iter_mut().for_each(|e| e.route = None),
                VpnStop => c.establish(2, 12, false).unwrap(),
                CarrierRestart | CreatorRestart => {
                    let old = if matches!(loss, CreatorRestart) {
                        p.tun[0].creator.process
                    } else {
                        p.carrier.owner.process
                    };
                    assert!(live.exit(old));
                    live.add(ProcessKey { birth: 4, ..old }).unwrap();
                    assert!(!live.exit(old));
                }
                Probe => s.paths[i].probe = None,
                Route4 => s.paths[0].route = Some(p.carrier.link),
                Route6 => s.paths[1].route = None,
                Adapter => s.paths[i].tun.link.luid += 1,
                Address => {
                    s.paths[i].tun.link.address = if i == 0 { "192.0.2.33" } else { "2001:db8::33" }
                        .parse()
                        .unwrap()
                }
                NetworkEpoch => c.network_change().unwrap(),
                Suspend => c.lockdown(),
                ServiceStop => g.close(&mut c).unwrap(),
                Session => m.restart(2, 2).unwrap(),
                Deadline => clock.set(3),
                Channel => s.paths[i].barrier = false,
            }
            let first = flow(p, i == 0);
            let denial = g.packet(&mut m, &mut c, &live, s, first, observe_dual(first));
            assert!(denial.is_err(), "{loss:?} {round}");
            if matches!(loss, Probe) {
                assert_eq!(denial, Err(Failure::Trust(Reason::Unreachable)));
            }
            assert!(c.window(2, 10).is_err());
            for mut f in packets(p) {
                // Keep one established TCP flow and also attempt unseen endpoints.
                if f.endpoint != 27 {
                    f.endpoint += 10;
                    f.source_port += 10;
                }
                for link in [f.link, p.carrier.link] {
                    f.link = link;
                    assert_eq!(
                        g.packet(&mut m, &mut c, &live, proof(), f, observe_dual(f)),
                        Err(Failure::Closed)
                    );
                }
            }
        }
    }
}

#[test]
fn loopback_ipv4_dns_loss_and_fresh_recovery() {
    resolver_cycles(IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[test]
#[ignore = "requires working UDP on ::1; run explicitly before dual-stack trials"]
fn loopback_ipv6_dns_loss_and_fresh_recovery() {
    resolver_cycles(IpAddr::V6(Ipv6Addr::LOCALHOST));
}

fn resolver_cycles(ip: IpAddr) {
    let good = Some([192, 0, 2, 7]);
    let vpn = UdpSocket::bind((ip, 0)).unwrap();
    let other = UdpSocket::bind((ip, 0)).unwrap();
    assert_ne!(vpn.local_addr().unwrap(), other.local_addr().unwrap());
    for round in 0..200u16 {
        let id = 4 * round + 1;
        let (mut c, live, mut p) = dual_fixture();
        let mut m = dual_model();
        let mut d = MemoryDriver::default();
        let mut g = Gate::new(&mut d);
        assert!(marker(&vpn, id, good));
        g.install(&mut m, &mut c, &live, p, sample(p)).unwrap();
        let old = flow(p, ip.is_ipv4());
        assert_eq!(
            g.packet(&mut m, &mut c, &live, sample(p), old, observe_dual(old)),
            Ok(Class::Tunnel)
        );
        let valid = if round % 2 == 0 {
            marker(&other, id + 1, Some([192, 0, 2, 9]))
        } else {
            marker_reply(&vpn, id + 2, id, good)
        };
        assert!(!valid);
        let mut s = sample(p);
        if !valid {
            s.paths[usize::from(ip.is_ipv6())].dns = None;
        }
        assert_eq!(
            g.packet(&mut m, &mut c, &live, s, old, observe_dual(old)),
            Err(Failure::Trust(Reason::Dns))
        );
        assert!(marker(&vpn, id + 3, good));
        assert_eq!(
            g.refresh(&mut m, &mut c, &live, sample(p)),
            Err(Failure::Closed)
        );
        c.establish(2, 12, true).unwrap();
        p.carrier.window = c.window(2, 10).unwrap();
        let recovered = || {
            let mut s = sample(p);
            for path in &mut s.paths {
                path.observed_at = 2;
            }
            s
        };
        g.install(&mut m, &mut c, &live, p, recovered()).unwrap();
        assert!(
            g.packet(&mut m, &mut c, &live, recovered(), old, observe_dual(old))
                .is_err()
        );
        for f in packets(p) {
            assert_eq!(
                g.packet(&mut m, &mut c, &live, recovered(), f, observe_dual(f)),
                Ok(Class::Tunnel)
            );
        }
    }
}

#[test]
fn t10_autonomy_requires_current_physical_link_even_without_tun() {
    for autonomous in [false, true] {
        let (mut c, live, p) = dual_fixture();
        c.establish(2, 12, false).unwrap();
        let window = c.window(2, 10).unwrap();
        let link = p.carrier.link;
        let direct = FlowProof {
            class: Class::Direct,
            window,
            link,
            ..flow(p, false)
        };
        let grant = Grant::Direct(AppGrant {
            rule: p.rule,
            owner: p.owner,
            links: &[link],
            dns_profile: p.dns_profile,
            autonomous,
            window,
            ipv4: true,
            ipv6: false,
        });
        let check = |c: &Control| c.authorize(2, &live, grant, direct, observe_dual(direct));
        assert_eq!(
            check(&c),
            if autonomous {
                Ok(Class::Direct)
            } else {
                Err(Fault::VpnDown)
            }
        );
        c.network_change().unwrap();
        assert_eq!(check(&c), Err(Fault::Stale));
    }
}
