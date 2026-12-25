// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::*;

const DIGEST: [u8; 32] = [
    0x84, 0x32, 0x53, 0x35, 0xbc, 0xd9, 0x0e, 0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad,
    0xc5, 0x15, 0x40, 0x0b, 0x65, 0xc7, 0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f,
];
const SECTION: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];
const BODIES: [&[u8]; 7] = [
    &[
        0x01, 0x00, 0x01, 0x00, 3, 0, 128, 0, 32, 0, 64, 0, 0x00, 0x00, 0x01, 0x00, 1, 0, 0, 0,
    ],
    &[
        9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0x84, 0x32, 0x53, 0x35, 0xbc, 0xd9, 0x0e,
        0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad, 0xc5, 0x15, 0x40, 0x0b, 0x65, 0xc7,
        0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f, 0xe3, 0xb0, 0xc4, 0x42, 0x98,
        0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4,
        0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
    ],
    &[4, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0],
    &[1, 0, 0, 0, 0, 0, 0, 0],
    &[9, 0, 0, 0, 0, 0, 0, 0],
    &[9, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
    &[12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0xAB, 0xCD],
];
fn golden(op: u8) -> Vec<u8> {
    let mut b = vec![
        86, 71, 48, 49, 1, 0, 0, 0, op, 0, 1, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    b.extend(BODIES[op as usize - 1]);
    if op == 3 {
        b[32] = 4;
    }
    let len = b.len() as u32;
    b[12..16].copy_from_slice(&len.to_le_bytes());
    b
}
fn reply(op: u8) -> Reply<'static> {
    match op {
        1 => Reply::Capabilities {
            build: 0x0001_0001,
            families: 3,
            max_apps: 128,
            max_links: 32,
            max_endpoints: 64,
            max_frame: 65536,
            caps: 1,
        },
        2 => Reply::Prepared {
            snapshot: 9,
            revision: 4,
            checksum: DIGEST,
            section_digest: SECTION,
        },
        3 => Reply::Committed {
            revision: 4,
            revoked: 7,
        },
        4 => Reply::Revoked { number: 1 },
        5 => Reply::Renewed { deadline: 9 },
        6 => Reply::Status {
            deadline: 9,
            flags: 1,
        },
        _ => Reply::Events {
            next_cursor: 12,
            lost: 0,
            data: &[0xAB, 0xCD],
        },
    }
}
fn response(op: u8) -> Response<'static> {
    Response {
        opcode: u16::from(op),
        request_id: 9,
        session: 2,
        revision: if op == 3 { 4 } else { 3 },
        network: 4,
        outcome: Outcome::Ok(reply(op)),
    }
}
#[test]
fn vectors_and_truncation() {
    for op in 1..=7 {
        let b = golden(op);
        assert_eq!(decode_response(&b).unwrap(), response(op));
        let mut out = vec![0; 65536];
        assert_eq!(encode_response(&response(op), &mut out).unwrap(), b);
        for n in 0..b.len() {
            assert!(decode_response(&b[..n]).is_err());
            assert!(encode_response(&response(op), &mut out[..n]).is_err());
        }
        for i in [0, 4, 6, 8, 10, 12, 16, 24, 40] {
            let mut bad = b.clone();
            bad[i] = if bad[i] == 0 { 1 } else { 0 };
            assert!(decode_response(&bad).is_err());
        }
        if ![1, 6].contains(&op) {
            let mut bad = b.clone();
            bad[32] = 0;
            assert!(decode_response(&bad).is_err());
        }
    }
}
#[test]
fn zero_revision_before_first_commit() {
    for op in [1, 6] {
        let mut b = golden(op);
        b[32] = 0;
        let r = decode_response(&b).unwrap();
        assert_eq!(r.revision, 0);
        let mut out = [0; 76];
        assert_eq!(encode_response(&r, &mut out).unwrap(), b);
    }
}
#[test]
fn header_flags_and_opcode() {
    for op in 1..=7 {
        let mut b = golden(op);
        b[11] = 1;
        assert!(decode_response(&b).is_err());
        b = golden(op);
        b[8] = 8;
        assert!(decode_response(&b).is_err());
    }
}
#[test]
fn limits_and_reserved() {
    for (op, i, n) in [
        (1, 54, 2),
        (1, 56, 0),
        (1, 57, 4),
        (1, 58, 129),
        (1, 58, 0),
        (1, 60, 33),
        (1, 62, 65),
        (1, 69, 1),
        (2, 52, 0),
        (2, 60, 3),
        (2, 60, 0),
        (3, 52, 5),
        (3, 52, 0),
        (4, 52, 0),
        (5, 52, 0),
        (6, 60, 0),
        (6, 62, 1),
        (7, 64, 3),
    ] {
        let mut b = golden(op);
        b[i] = n;
        assert!(decode_response(&b).is_err(), "op {op} byte {i}");
    }
    for (op, i, v) in [(1, 64, 65537u32), (1, 64, 47), (7, 64, 65469)] {
        let mut b = golden(op);
        b[i..i + 4].copy_from_slice(&v.to_le_bytes());
        assert!(decode_response(&b).is_err());
    }
    let mut b = golden(6);
    b[52..60].copy_from_slice(&0u64.to_le_bytes());
    assert!(decode_response(&b).is_err());
}
#[test]
fn denied_frames() {
    for op in 1..=7 {
        for code in 1..=5u32 {
            let mut b = golden(op)[..48].to_vec();
            b.extend(code.to_le_bytes());
            let len = b.len() as u32;
            b[12..16].copy_from_slice(&len.to_le_bytes());
            let r = decode_response(&b).unwrap();
            assert_eq!(r.outcome, Outcome::Denied(code));
            let mut out = [0; 52];
            assert_eq!(encode_response(&r, &mut out).unwrap(), b);
            let mut extra = b.clone();
            extra.push(0);
            let len = extra.len() as u32;
            extra[12..16].copy_from_slice(&len.to_le_bytes());
            assert!(decode_response(&extra).is_err());
        }
        let mut b = golden(op)[..48].to_vec();
        b.extend(6u32.to_le_bytes());
        let len = b.len() as u32;
        b[12..16].copy_from_slice(&len.to_le_bytes());
        assert!(decode_response(&b).is_err());
    }
}
#[test]
fn requests_and_responses_cannot_be_confused() {
    let mut request = vec![
        86, 71, 48, 49, 1, 0, 0, 0, 6, 0, 0, 0, 48, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0,
        0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert!(decode(&request).is_ok());
    assert!(decode_response(&request).is_err());
    request[10] = 1;
    assert!(decode(&request).is_err());
    for op in 1..=7 {
        assert!(decode(&golden(op)).is_err());
    }
}
fn events(data: &[u8]) -> Vec<u8> {
    let mut b = golden(7)[..68].to_vec();
    b[64..68].copy_from_slice(&(data.len() as u32).to_le_bytes());
    b.extend(data);
    let len = b.len() as u32;
    b[12..16].copy_from_slice(&len.to_le_bytes());
    b
}
#[test]
fn events_boundaries() {
    for n in [0usize, 1, 65468] {
        let data = vec![0x5A; n];
        let b = events(&data);
        let r = decode_response(&b).unwrap();
        assert!(matches!(r.outcome, Outcome::Ok(Reply::Events { data: d, .. }) if d == data));
        let mut out = vec![0; 65536];
        assert_eq!(encode_response(&r, &mut out).unwrap(), b);
    }
    let b = events(&vec![0x5A; 65469]);
    assert!(decode_response(&b).is_err());
    let r = Response {
        outcome: Outcome::Ok(Reply::Events {
            next_cursor: 12,
            lost: 0,
            data: &[0x5A; 65469],
        }),
        ..response(7)
    };
    let mut out = vec![0; 65536];
    assert!(encode_response(&r, &mut out).is_err());
}
#[test]
fn encoder_rejects_invalid_replies() {
    let mut out = [0; 132];
    for (op, bad) in [
        (
            2u8,
            Reply::Prepared {
                snapshot: 9,
                revision: 3,
                checksum: DIGEST,
                section_digest: SECTION,
            },
        ),
        (
            3,
            Reply::Committed {
                revision: 5,
                revoked: 0,
            },
        ),
        (
            6,
            Reply::Status {
                deadline: 0,
                flags: 1,
            },
        ),
        (
            1,
            Reply::Capabilities {
                build: 0x0002_0000,
                families: 3,
                max_apps: 128,
                max_links: 32,
                max_endpoints: 64,
                max_frame: 65536,
                caps: 1,
            },
        ),
    ] {
        let r = Response {
            outcome: Outcome::Ok(bad),
            ..response(op)
        };
        assert!(encode_response(&r, &mut out).is_err());
    }
    for code in [0u32, 6] {
        let r = Response {
            outcome: Outcome::Denied(code),
            ..response(1)
        };
        assert!(encode_response(&r, &mut out).is_err());
    }
    let r = Response {
        opcode: 3,
        ..response(2)
    };
    assert!(encode_response(&r, &mut out).is_err());
}
