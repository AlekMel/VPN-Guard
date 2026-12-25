// SPDX-License-Identifier: GPL-3.0-only
use super::super::tests::fixture;
use super::signer::Signer;
use super::*;

#[test]
fn independent_reports_before_claim_only() {
    let a = Signer::new();
    let b = Signer::new();
    let (c, mut s, p) = fixture();
    s.servers.truncate(1);
    let config = Profile {
        fingerprint: [5; 32],
        resolver: p.peer.ip(),
        answer: p.answer,
        delivery: a.2,
        isolation: b.2,
    };
    let begin = || PendingPath::start(config, &c, 2, 10, s.clone());
    for case in 0..6 {
        let op = begin().unwrap();
        let r = [
            a.sign(op.challenge.delivery()),
            b.sign(op.challenge.isolation()),
        ];
        let marker = op.verify(Some(r), || Some((c, 4, s.clone()))).unwrap();
        let mut current = c;
        let mut latest = s.clone();
        let mut now = 5;
        match case {
            0 => (),
            1 => now = 3,
            2 => now = 10,
            3 => current.network_change().unwrap(),
            4 => latest.epoch += 1,
            _ => latest.tunnel[1].luid += 1,
        }
        assert_eq!(marker.finish((current, now, latest)).is_some(), case == 0);
    }
    let original = begin().unwrap();
    let reports = [
        a.sign(original.challenge.delivery()),
        b.sign(original.challenge.isolation()),
    ];
    for case in 0..15 {
        let op = begin().unwrap();
        let mut current = c;
        let mut after = s.clone();
        let mut time = 3;
        let mut r = [
            a.sign(op.challenge.delivery()),
            b.sign(op.challenge.isolation()),
        ];
        match case {
            0 => (),
            1 => r[0] = [0; 64],
            2 => r[1] = [0; 64],
            3 => r = reports,
            4 => r[1] = a.sign(op.challenge.isolation()),
            5 => time = 10,
            6 => time = 1,
            7 => current.network_change().unwrap(),
            8 => current.restart(9),
            9 => after.epoch += 1,
            10 => after.digest[0] ^= 1,
            11 => after.servers[0].bound = None,
            12 => after.alternate = true,
            13 => current.claim_tunnel(c.window(2, 10).unwrap(), 3).unwrap(),
            _ => current.establish(3, 20, true).unwrap(),
        }
        assert_eq!(
            op.verify(Some(r), || Some((current, time, after)))
                .is_some(),
            case == 0,
            "case {case}"
        );
    }
    assert!(original.verify(None, || Some((c, 3, s.clone()))).is_none());
    assert!(
        PendingPath::start(
            Profile {
                isolation: a.2,
                ..config
            },
            &c,
            2,
            10,
            s.clone()
        )
        .is_none()
    );
    assert!(PendingPath::start(config, &c, 2, 10, fixture().1).is_none());
}

// Two controlled loopback endpoints. The second is calibrated before the
// trial. This checks correlation and negative handling, not physical capture.
#[test]
fn controlled_resolvers_reject_cross_delivery() {
    use std::{net::UdpSocket, time::Duration};
    let bind = || {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
    };
    let (client, vpn, other) = (bind(), bind(), bind());
    let a = Signer::new();
    let b = Signer::new();
    let (c, mut s, p) = fixture();
    s.servers.truncate(1);
    let profile = Profile {
        fingerprint: [5; 32],
        resolver: p.peer.ip(),
        answer: p.answer,
        delivery: a.2,
        isolation: b.2,
    };
    for leak in [false, true] {
        let op = PendingPath::start(profile, &c, 2, 10, s.clone()).unwrap();
        let mut query = b"\x00\x07\x01\0\0\x01\0\0\0\0\0\0".to_vec();
        for label in op.challenge.name().split('.') {
            query.push(label.len() as u8);
            query.extend(label.as_bytes());
        }
        query.extend(b"\0\0\x01\0\x01");
        let mut captured = Vec::new();
        let mut resolve = |server: &UdpSocket, answer: [u8; 4], packet: &[u8]| {
            let addr = server.local_addr().unwrap();
            client.send_to(packet, addr).unwrap();
            let mut buf = [0; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            assert_eq!(from, client.local_addr().unwrap());
            assert_eq!(&buf[..n], packet);
            captured.push((addr, buf[..n].to_vec()));
            let mut response = buf[..n].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[7] = 1;
            response.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04");
            response.extend(answer);
            server.send_to(&response, from).unwrap();
            let (n, peer) = client.recv_from(&mut buf).unwrap();
            assert_eq!(peer, addr);
            assert_eq!(&buf[..n], response);
        };
        let mut calibration = query.clone();
        calibration[13] = b'x';
        resolve(&other, [192, 0, 2, 8], &calibration);
        resolve(&vpn, p.answer, &query);
        if leak {
            resolve(&other, [192, 0, 2, 8], &query);
        }
        let seen: Vec<_> = captured
            .iter()
            .filter(|(_, q)| q == &query)
            .map(|(addr, _)| *addr)
            .collect();
        let reports = (seen == [vpn.local_addr().unwrap()]).then(|| {
            [
                a.sign(op.challenge.delivery()),
                b.sign(op.challenge.isolation()),
            ]
        });
        assert_eq!(
            op.verify(reports, || Some((c, 3, s.clone()))).is_some(),
            !leak
        );
    }
}
