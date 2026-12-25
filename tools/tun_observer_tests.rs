// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn packet(id: u16, i: usize, port: u16) -> Vec<u8> {
    let mut head = vec![0; if i == 0 { 20 } else { 40 }];
    head[0] = if i == 0 { 0x45 } else { 0x60 };
    tun::encode(
        head,
        i,
        50500,
        port,
        &tun::payload(i, port, id, false),
        false,
    )
}
#[test]
fn series_limits_and_private_pair() {
    assert!(Series::new(0).is_err());
    assert!(Series::new(65534).is_err());
    assert!(Series::new(65533).is_ok());
    assert!(pair("169.254.184.77", "169.254.79.45").is_ok());
    for bad in [
        "169.254.79.45",
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.2",
        "::1",
        "169.254.255.1",
    ] {
        assert!(pair(bad, "169.254.79.45").is_err());
    }
}
#[test]
fn silence_partial_duplicate_and_late_are_distinct() {
    let mut s = Series::new(301).unwrap();
    assert_eq!(s.result(), "NO_CONTROL");
    for id in [301, 303] {
        for bit in [1, 2, 4, 8] {
            s.record(id, bit);
        }
    }
    assert_eq!(s.result(), "NO_TARGET_RX");
    assert!(!s.record(302, 1));
    assert_eq!(s.result(), "OUT_OF_ORDER");
    let mut s = Series::new(301).unwrap();
    for bit in [1, 2, 4, 8] {
        s.record(301, bit);
    }
    s.record(302, 1);
    for bit in [1, 2, 4, 8] {
        s.record(303, bit);
    }
    assert_eq!(s.result(), "PARTIAL");
    assert!(!s.record(303, 8));
    assert_eq!(s.result(), "REPEAT");
}
#[test]
fn strict_wire_and_peer() {
    let mut s = Series::new(301).unwrap();
    let mut p = packet(301, 0, 53);
    assert_eq!(&p[12..16], &[192, 0, 2, 5]);
    p[15] = 1;
    assert!(s.receive(&p).is_none());
    assert!(s.receive(&packet(300, 0, 53)).is_none());
    assert_eq!(s.masks, [0; 3]);
    assert!(s.receive(&packet(301, 0, 53)).is_some());
    assert!(s.receive(&packet(301, 0, 53)).is_none());
    assert_eq!(s.result(), "REPEAT");
}
#[test]
fn real_loopback_four_paths_and_replay() {
    loopback(false);
    loopback(true);
}
fn loopback(replay: bool) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let worker = std::thread::spawn(move || {
        listen(
            socket,
            Ipv4Addr::LOCALHOST,
            Series::new(301).unwrap(),
            Duration::from_secs(5),
            Duration::from_millis(300),
        )
        .unwrap()
    });
    for id in 301..=303 {
        for i in 0..2 {
            for port in [53, tun::ECHO] {
                let p = packet(id, i, port);
                client.send_to(&p, addr).unwrap();
                let mut buf = [0; 512];
                let (n, from) = client.recv_from(&mut buf).unwrap();
                assert_eq!(from, addr);
                assert_eq!(buf[..n], tun::respond(&p).unwrap().0);
                if replay && id == 302 && i == 0 && port == 53 {
                    client.send_to(&p, addr).unwrap();
                }
            }
        }
    }
    let s = worker.join().unwrap();
    assert_eq!(s.masks, [15; 3]);
    assert_eq!(s.result(), if replay { "REPEAT" } else { "DELIVERED" });
}
