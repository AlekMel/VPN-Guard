// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn trial() -> Trial {
    Trial::new(401, "0123456789abcdef0123456789abcdef").unwrap()
}

#[test]
fn format_and_boundaries() {
    let t = trial();
    for family in 0..2 {
        assert_eq!(
            t.message(1, family, false),
            tun::payload(family, 53, 402, false)
        );
        assert_ne!(
            t.message(1, family, true),
            tun::payload(family, 53, 402, true)
        );
        assert_ne!(t.message(0, family, false), t.message(2, family, false));
    }
    assert!(Trial::new(65534, &t.token).is_err());
    assert!(Trial::new(0, &t.token).is_err());
    assert!(Trial::new(401, "abcd").is_err());
}

#[test]
fn lost_control_and_repeated_or_foreign_queries() {
    let mut t = trial();
    assert_eq!(t.status(), "NO_CONTROL");
    for i in 0..2 {
        t.receive(&t.message(0, i, false)).unwrap();
    }
    assert_eq!(t.status(), "NO_CONTROL");
    let wrong = Trial::new(401, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    assert!(t.receive(&wrong.message(2, 0, false)).is_none());
    assert_eq!(t.masks, [3, 0, 0]);
    let p = t.message(1, 0, false);
    t.receive(&p).unwrap();
    assert!(t.receive(&p).is_none());
    assert_eq!(t.status(), "CROSS_DELIVERY");
    assert_eq!(t.repeats, 1);
}

#[test]
fn loopback_control_duplicate_late_and_missing_close() {
    for mode in ["CALIBRATED", "CROSS_DELIVERY", "LATE", "NO_CONTROL"] {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server = receiver.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            watch(
                receiver,
                Ipv4Addr::LOCALHOST,
                trial(),
                Duration::from_secs(2),
                Duration::from_millis(300),
            )
            .unwrap()
        });
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(server).unwrap();
        let t = trial();
        probe(&client, &t, 0).unwrap();
        primary_exchange(&t);
        if mode == "CROSS_DELIVERY" {
            probe(&client, &t, 1).unwrap();
        }
        if mode != "NO_CONTROL" {
            probe(&client, &t, 2).unwrap();
        }
        if mode == "LATE" {
            probe(&client, &t, 1).unwrap();
        }
        let result = worker.join().unwrap();
        assert_eq!(result.status(), mode);
    }
}

// Separate UDP endpoint speaking the original VG94 encapsulation. Verify
// that the duplicate is the very same DNS message, without a second nonce.
fn primary_exchange(t: &Trial) {
    let primary = UdpSocket::bind("127.0.0.1:0").unwrap();
    let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
    for socket in [&primary, &tunnel] {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
    }
    tunnel.connect(primary.local_addr().unwrap()).unwrap();
    let mut buf = [0; 512];
    for i in 0..2 {
        let h = if i == 0 { 20 } else { 40 };
        let mut header = vec![0; h];
        header[0] = if i == 0 { 0x45 } else { 0x60 };
        let inner = tun::encode(header, i, 51001, 53, &t.message(1, i, false), false);
        tunnel.send(&inner).unwrap();
        let (n, from) = primary.recv_from(&mut buf).unwrap();
        assert_eq!(from, tunnel.local_addr().unwrap());
        let (reply, port, id) = tun::respond(&buf[..n]).unwrap();
        assert_eq!((port, id), (53, t.base + 1));
        primary.send_to(&reply, from).unwrap();
        let n = tunnel.recv(&mut buf).unwrap();
        assert_eq!(&buf[h + 8..n], tun::payload(i, 53, id, true));
    }
}

#[test]
fn silent_control_has_no_receipt() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.connect(silent.local_addr().unwrap()).unwrap();
    let err = probe(&client, &trial(), 0).unwrap_err();
    assert!(matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
}
