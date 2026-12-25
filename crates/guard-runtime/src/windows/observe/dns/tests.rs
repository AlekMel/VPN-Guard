// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_policy::Epoch;
use std::thread;

pub(super) fn fixture() -> (Control, Snapshot, Probe) {
    let mut control = Control::new(
        1,
        2,
        Epoch {
            network: 3,
            policy: 4,
        },
    );
    control.establish(1, 20, true).unwrap();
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
    let servers = [(a, "192.0.2.53:53"), (b, "[2001:db8::53]:53")].map(|(l, s)| ResolverPath {
        server: s.parse().unwrap(),
        selected: Some(l),
        bound: Some(l),
    });
    let probe = Probe {
        peer: servers[0].server,
        id: 7,
        answer: [192, 0, 2, 7],
        deadline: 10,
    };
    (
        control,
        Snapshot {
            epoch: 11,
            digest: [12; 32],
            tunnel: [a, b],
            servers: servers.to_vec(),
            alternate: false,
        },
        probe,
    )
}
fn fixture_socket(ip: IpAddr) -> UdpSocket {
    assert!(ip.is_loopback());
    let s = UdpSocket::bind((ip, 0)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s
}
fn receive(server: &UdpSocket) -> (SocketAddr, Vec<u8>) {
    let mut buf = [0; 512];
    let (n, from) = server.recv_from(&mut buf).unwrap();
    assert!(from.ip().is_loopback());
    assert_eq!(
        &buf[..n],
        b"\x00\x07\x01\0\0\x01\0\0\0\0\0\0\x05guard\x04test\0\0\x01\0\x01"
    );
    let mut answer = buf[..n].to_vec();
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer[7] = 1;
    answer.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04\xc0\0\x02\x07");
    (from, answer)
}

#[test]
fn same_id_in_flight_has_distinct_clients_and_no_cross_delivery() {
    concurrent("127.0.0.1");
}
#[test]
#[ignore = "requires working UDP on ::1; run explicitly before dual-stack trials"]
fn ipv6_concurrent_loopback() {
    concurrent("::1");
}
fn concurrent(ip: &str) {
    let server = fixture_socket(ip.parse().unwrap());
    let peer = server.local_addr().unwrap();
    let spawn = || {
        thread::spawn(move || {
            let (c, s, mut p) = fixture();
            p.peer = s.servers[usize::from(peer.is_ipv6())].server;
            exchange(p, Target::Loopback(peer), || Some((c, 2, s.clone())))
        })
    };
    let first = spawn();
    let (one, mut bad) = receive(&server);
    let second = spawn();
    let (two, good) = receive(&server);
    assert_ne!(one, two);
    bad[1] = 9;
    server.send_to(&good, two).unwrap();
    server.send_to(&bad, one).unwrap();
    assert!(!first.join().unwrap());
    assert!(second.join().unwrap());
}

#[test]
fn queued_reply_requires_fresh_complete_route_and_generation() {
    for change in 0..10 {
        let server = fixture_socket("127.0.0.1".parse().unwrap());
        let peer = server.local_addr().unwrap();
        let (mut c, mut s, p) = fixture();
        let worker = thread::spawn(move || {
            let (from, packet) = receive(&server);
            server.send_to(&packet, from).unwrap();
        });
        let mut reads = 0;
        let accepted = exchange(p, Target::Loopback(peer), || {
            reads += 1;
            let mut now = 2;
            if reads >= 3 {
                match change {
                    0 => (),
                    1 => s.epoch += 1,
                    2 => s.digest[0] ^= 1,
                    3 => s.servers[1].selected = None,
                    4 => s.alternate = true,
                    5 => s.tunnel[1].luid += 1,
                    6 => return None,
                    7 => c.network_change().unwrap(),
                    8 => c.establish(2, 20, true).unwrap(),
                    _ => now = 10,
                }
            }
            Some((c, now, s.clone()))
        });
        worker.join().unwrap();
        assert_eq!(accepted, change == 0, "case {change}");
    }
}

#[test]
fn route_gap_before_send_leaves_loopback_empty() {
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, mut s, p) = fixture();
    let mut reads = 0;
    assert!(!exchange(p, Target::Loopback(peer), || {
        reads += 1;
        if reads == 2 {
            s.servers[0].bound = None;
        }
        Some((c, 2, s.clone()))
    }));
    assert_eq!(reads, 2);
    server.set_nonblocking(true).unwrap();
    assert_eq!(
        server.recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn timeout_never_resends_or_falls_back() {
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, s, p) = fixture();
    assert!(!exchange(p, Target::Loopback(peer), || Some((
        c,
        2,
        s.clone()
    ))));
    let _ = receive(&server);
    server.set_nonblocking(true).unwrap();
    assert_eq!(
        server.recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn pinned_ipv4_socket_is_local_and_connected() {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let mut key = fixture().1.tunnel[0];
    key.address = peer.ip();
    // SAFETY: local route lookup only, the output DWORD lives through the call.
    assert_eq!(
        unsafe { GetBestInterface(u32::from_ne_bytes([127, 0, 0, 1]), &mut key.index) },
        0
    );
    assert_ne!(key.index, 0);
    let socket = Target::Tunnel.connect(key, peer).unwrap();
    socket.send(b"local").unwrap();
    let mut data = [0; 32];
    let (len, source) = server.recv_from(&mut data).unwrap();
    assert_eq!(source, socket.local_addr().unwrap());
    assert_eq!(&data[..len], b"local");
}

#[test]
fn different_udp_sender_cannot_supply_a_valid_answer() {
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let other = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, s, p) = fixture();
    let worker = thread::spawn(move || {
        let (from, mut reply) = receive(&server);
        other.send_to(&reply, from).unwrap();
        reply[1] ^= 1;
        server.send_to(&reply, from).unwrap();
    });
    assert!(!exchange(p, Target::Loopback(peer), || Some((
        c,
        2,
        s.clone()
    ))));
    worker.join().unwrap();
}

#[test]
#[ignore = "read-only Windows subscription, run alone"]
fn standalone_subscription_drops_epoch_and_rejects_missing_tunnel() {
    let owner = subscribe().expect("Windows IP Helper subscription");
    let epoch = watch::epoch().unwrap();
    assert!(subscribe().is_none());
    assert_eq!(watch::epoch(), Some(epoch));
    let mut keys = fixture().1.tunnel;
    keys[0].device = 0;
    assert!(Snapshot::capture(keys).is_none());
    drop(owner);
    assert_eq!(watch::epoch(), None);
}

#[test]
fn silent_server_still_rechecks_cancellation() {
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, s, p) = fixture();
    let mut reads = 0;
    assert!(!exchange(p, Target::Loopback(peer), || {
        reads += 1;
        (reads < 3).then(|| (c, 2, s.clone()))
    }));
    assert_eq!(reads, 3);
}

#[test]
fn wait_budget_includes_snapshots_and_does_not_restart() {
    use std::cell::Cell;
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, s, p) = fixture();
    let elapsed = Cell::new(Duration::ZERO);
    let mut waits = Vec::new();
    assert!(!run(
        p,
        Target::Loopback(peer),
        || {
            if elapsed.get().is_zero() {
                elapsed.set(Duration::from_millis(875));
            }
            Some((c, 2, s.clone()))
        },
        || elapsed.get(),
        |d| {
            waits.push(d.as_millis());
            elapsed.set(elapsed.get() + d);
        }
    ));
    assert_eq!(waits, [50, 50, 25]);
    assert_eq!(elapsed.get(), LIMIT);
    let _ = receive(&server);
}

#[test]
fn snapshot_expiry_or_clock_reversal_before_send_leaves_no_packet() {
    use std::cell::Cell;
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    for end in [0, 1100, 1101] {
        let (c, s, p) = fixture();
        let clock = Cell::new(Duration::from_millis(100));
        let mut reads = 0;
        assert!(!run(
            p,
            Target::Loopback(peer),
            || {
                reads += 1;
                if reads == 2 {
                    clock.set(Duration::from_millis(end));
                }
                Some((c, 2, s.clone()))
            },
            || clock.get(),
            |_| panic!("expired send")
        ));
        assert_eq!(reads, 2);
    }
    server.set_nonblocking(true).unwrap();
    assert_eq!(
        server.recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn late_same_id_after_cancel_or_generation_change_is_discarded() {
    use std::cell::Cell;
    for change in 0..6 {
        let server = fixture_socket("127.0.0.1".parse().unwrap());
        let peer = server.local_addr().unwrap();
        let (mut c, mut s, p) = fixture();
        let elapsed = Cell::new(Duration::ZERO);
        let mut reads = 0;
        let result = run(
            p,
            Target::Loopback(peer),
            || {
                reads += 1;
                if reads == 3 {
                    match change {
                        0 => s.epoch += 1,
                        1 => c.cancel(),
                        2 => c.establish(2, 20, true).unwrap(),
                        3 => return None,
                        4 => s.digest[0] ^= 1,
                        _ => (),
                    }
                }
                if reads == 4 && change == 5 {
                    elapsed.set(LIMIT);
                }
                Some((c, 2, s.clone()))
            },
            || elapsed.get(),
            |d| {
                assert_eq!(elapsed.get(), Duration::ZERO);
                let (from, packet) = receive(&server);
                server.send_to(&packet, from).unwrap();
                elapsed.set(d);
            },
        );
        assert!(!result);
        assert_eq!(reads, if change == 5 { 4 } else { 3 });
    }
}

#[test]
fn timeout_in_one_logical_family_does_not_cancel_the_other() {
    // Both datagrams stay on IPv4 loopback. Only the supplied dual-stack
    // snapshot models the two resolver address families.
    for slow in 0..2 {
        independent(slow, None);
    }
}

#[test]
#[ignore = "requires an IPv6 loopback socket, no IPv6 reply required"]
fn silent_ipv6_socket_does_not_cancel_ipv4_reply() {
    independent(1, Some(fixture_socket("::1".parse().unwrap())));
}

fn independent(slow: usize, silent: Option<UdpSocket>) {
    use std::cell::Cell;
    let server = fixture_socket("127.0.0.1".parse().unwrap());
    let peer = server.local_addr().unwrap();
    let (c, s, mut p) = fixture();
    p.peer = s.servers[slow].server;
    let clock = Cell::new(Duration::ZERO);
    let mut completed = false;
    assert!(!run(
        p,
        Target::Loopback(silent.as_ref().map_or(peer, |v| v.local_addr().unwrap())),
        || Some((c, 2, s.clone())),
        || clock.get(),
        |d| {
            if !completed {
                let old = silent.is_none().then(|| receive(&server).0);
                let mut other = fixture().2;
                other.peer = s.servers[1 - slow].server;
                let other_time = Cell::new(Duration::ZERO);
                assert!(run(
                    other,
                    Target::Loopback(peer),
                    || Some((c, 2, s.clone())),
                    || other_time.get(),
                    |delay| {
                        let (fresh, reply) = receive(&server);
                        assert_ne!(old, Some(fresh));
                        server.send_to(&reply, fresh).unwrap();
                        other_time.set(other_time.get() + delay);
                    }
                ));
                completed = true;
            }
            clock.set(clock.get() + d);
        }
    ));
    assert!(completed);
    assert_eq!(clock.get(), LIMIT);
}
