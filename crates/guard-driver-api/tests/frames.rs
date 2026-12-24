// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::*;

const EMPTY: &[u8] = &[];
const DIGEST: [u8; 32] = [
    0x84, 0x32, 0x53, 0x35, 0xbc, 0xd9, 0x0e, 0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad,
    0xc5, 0x15, 0x40, 0x0b, 0x65, 0xc7, 0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f,
];
const PREP: &[u8] = &[
    9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0x84, 0x32, 0x53, 0x35,
    0xbc, 0xd9, 0x0e, 0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad, 0xc5, 0x15, 0x40, 0x0b,
    0x65, 0xc7, 0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f, 0x84, 0x32, 0x53, 0x35,
    0xbc, 0xd9, 0x0e, 0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad, 0xc5, 0x15, 0x40, 0x0b,
    0x65, 0xc7, 0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
    0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 1, 1, 0x33, 0x33, 0x33,
    0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 4, 0, 0x44, 0x44,
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x66, 0x27,
    6, 4,
];
fn fixture_records() -> Records {
    Records {
        apps: vec![AppRecord {
            image_hash: DIGEST,
            sid_hash: [0x22; 32],
            class: FlowClass::Direct,
            autonomy: true,
        }],
        links: vec![LinkRecord {
            interface_guid: [0x33; 16],
            family: 4,
            priority: 0,
        }],
        endpoints: vec![EndpointRecord {
            address: [0x44; 16],
            port: 10086,
            protocol: 6,
            family: 4,
        }],
    }
}
const BODIES: [&[u8]; 7] = [
    EMPTY,
    PREP,
    &[9, 0, 0, 0, 0, 0, 0, 0],
    &[0; 8],
    &[9, 0, 0, 0, 0, 0, 0, 0],
    EMPTY,
    &[0, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0],
];
fn golden(op: u8) -> Vec<u8> {
    let mut b = vec![
        86, 71, 48, 49, 1, 0, 0, 0, op, 0, 0, 0, 48, 0, 0, 0, op, 0, 0, 0, 0, 0, 0, 0,
    ];
    b.extend([0; 24]);
    if op != 1 {
        b[24] = 2;
        b[32] = 3;
        b[40] = 4
    }
    b.extend(BODIES[op as usize - 1]);
    b[12] = b.len() as u8;
    b
}
fn enc(op: u8, q: Request, out: &mut [u8]) -> Result<&[u8], Error> {
    if op == 2 {
        encode_prepare(q, &fixture_records(), out)
    } else {
        encode(q, out)
    }
}
fn denied(code: u32) -> Error {
    match code {
        1 => Error::Header,
        2 => Error::Length,
        3 => Error::Payload,
        4 => Error::State,
        _ => Error::Access,
    }
}
fn call(d: &mut Mock, frame: &[u8], now: u64) -> Result<u64, Error> {
    let mut out = [0; 132];
    let f = d.call(frame, now, &mut out)?;
    let r = decode_response(f).unwrap();
    assert_eq!(r.network, 4);
    match r.outcome {
        Outcome::Ok(_) => Ok(if r.opcode == 1 { r.session } else { r.revision }),
        Outcome::Denied(code) => Err(denied(code)),
    }
}
fn read(d: &mut Mock, frame: &[u8], now: u64) -> Result<u64, Error> {
    let mut out = [0; 132];
    let f = d.read(frame, now, &mut out)?;
    let r = decode_response(f).unwrap();
    assert_eq!(r.network, 4);
    match r.outcome {
        Outcome::Ok(_) => Ok(if r.opcode == 1 { r.session } else { r.revision }),
        Outcome::Denied(code) => Err(denied(code)),
    }
}
#[test]
fn vectors_and_truncation() {
    for op in 1..=7 {
        let b = golden(op);
        let q = decode(&b).unwrap();
        let mut out = [0; 208];
        assert_eq!(enc(op, q, &mut out).unwrap(), b);
        for n in 0..b.len() {
            assert!(decode(&b[..n]).is_err());
            assert!(enc(op, q, &mut out[..n]).is_err());
        }
        for i in [0, 4, 6, 8, 10, 12, 16, 24, 32, 40] {
            let mut bad = b.clone();
            bad[i] = if bad[i] == 0 { 1 } else { 0 };
            assert!(decode(&bad).is_err());
        }
    }
}
#[test]
fn limits_and_reserved() {
    for (op, i, n) in [
        (2, 64, 129),
        (2, 66, 33),
        (2, 68, 65),
        (2, 70, 1),
        (4, 48, 1),
        (7, 60, 1),
        (7, 56, 0),
    ] {
        let mut b = golden(op);
        b[i] = n;
        assert!(decode(&b).is_err());
    }
    let mut b = golden(6);
    b.resize(65537, 0);
    b[12..16].copy_from_slice(&65537u32.to_le_bytes());
    assert!(decode(&b).is_err());
}

fn driver() -> Mock {
    let mut d = Mock::new(
        2,
        3,
        4,
        Snapshot {
            id: 9,
            revision: 4,
            apps: 1,
            links: 1,
            endpoints: 1,
        },
    );
    d.trust_records(fixture_records());
    d
}
#[test]
fn prepare_record_section_is_validated() {
    let b = golden(2);
    assert_eq!(prepare_records(&b).unwrap(), fixture_records());
    for i in [168, 186, 187, 206, 207] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert!(decode(&bad).is_err(), "byte {i}");
    }
    let mut bad = b.clone();
    bad[169] = 2;
    assert!(decode(&bad).is_err());
    let mut bad = b.clone();
    bad[204] = 0;
    bad[205] = 0;
    assert!(decode(&bad).is_err());
    let mut bad = b.clone();
    bad.truncate(207);
    bad[12..16].copy_from_slice(&207u32.to_le_bytes());
    assert!(decode(&bad).is_err());
    let mut bad = b.clone();
    bad[64] = 2;
    assert!(decode(&bad).is_err());
    let q = decode(&b).unwrap();
    let mut out = [0; 208];
    assert!(encode_prepare(q, &Records::default(), &mut out).is_err());
    assert!(encode(q, &mut out).is_err());
}
#[test]
fn control_loop() {
    let mut d = driver();
    assert!(call(&mut d, &golden(2), 1).is_err());
    call(&mut d, &golden(1), 1).unwrap();
    assert!(call(&mut d, &golden(1), 1).is_err());
    call(&mut d, &golden(2), 1).unwrap();
    assert!(!d.active(1));
    assert!(call(&mut d, &golden(2), 1).is_err());
    let mut replay = golden(6);
    replay[16] = 2;
    assert!(call(&mut d, &replay, 1).is_err());
    call(&mut d, &golden(3), 1).unwrap();
    assert!(d.active(1));
    let mut renew = golden(5);
    renew[32] = 4;
    call(&mut d, &renew, 2).unwrap();
    assert!(!d.active(9));
    renew[16] = 6;
    renew[48] = 20;
    assert!(call(&mut d, &renew, 9).is_err());
    d.restart(7).unwrap();
    assert!(!d.active(1));
    assert!(call(&mut d, &golden(6), 1).is_err());
}
#[test]
fn reader_and_forged_snapshot() {
    let mut d = driver();
    call(&mut d, &golden(1), 1).unwrap();
    assert!(read(&mut d, &golden(2), 1).is_err());
    let mut forged = golden(2);
    forged[64] = 2;
    assert!(call(&mut d, &forged, 1).is_err());
    assert!(call(&mut d, &golden(3), 1).is_err());
    assert_eq!(read(&mut d, &golden(1), 1), Ok(3));
    read(&mut d, &diagnostic(6), 1).unwrap();
    read(&mut d, &diagnostic(7), 1).unwrap();
    assert!(!d.active(1));
}

#[test]
fn revoke_and_restart_drop_rights() {
    let mut d = driver();
    for op in 1..=3 {
        call(&mut d, &golden(op), 1).unwrap();
    }
    let mut revoke = golden(4);
    revoke[32] = 4;
    call(&mut d, &revoke, 2).unwrap();
    assert!(!d.active(2));
    let mut d = driver();
    for op in 1..=3 {
        call(&mut d, &golden(op), 1).unwrap();
    }
    assert!(d.active(1));
    d.restart(3).unwrap();
    assert!(!d.active(1));
    assert!(call(&mut d, &golden(2), 2).is_err());
}

#[test]
fn diagnostics_cannot_consume_writer_ids() {
    let mut d = driver();
    call(&mut d, &golden(1), 1).unwrap();
    // The control session is never a valid diagnostic handle.
    assert_eq!(read(&mut d, &golden(6), 1), Err(Error::State));
    call(&mut d, &golden(2), 1).unwrap();
    call(&mut d, &golden(3), 1).unwrap();
    assert!(d.active(1));
}

#[test]
fn stale_diagnostic_frame_cannot_revoke_a_lease() {
    let mut d = driver();
    for op in 1..=3 {
        call(&mut d, &golden(op), 1).unwrap();
    }
    assert_eq!(read(&mut d, &golden(7), 2), Err(Error::State));
    assert!(d.active(2));
    assert_eq!(read(&mut d, &golden(6), 0), Err(Error::State));
    assert!(d.active(2));
    assert!(!d.active(4));
}

fn diagnostic(op: u8) -> Vec<u8> {
    let mut frame = golden(op);
    frame[24] = 3;
    frame
}

#[test]
fn separate_reader_replay_and_restart() {
    let mut d = driver();
    assert_eq!(read(&mut d, &golden(1), 1), Err(Error::State));
    call(&mut d, &golden(1), 1).unwrap();
    assert_eq!(read(&mut d, &golden(1), 1), Ok(3));
    assert_eq!(read(&mut d, &diagnostic(2), 1), Err(Error::Access));
    assert_eq!(read(&mut d, &diagnostic(6), 1), Ok(3));
    assert_eq!(read(&mut d, &diagnostic(6), 1), Err(Error::State));
    let mut changed = diagnostic(7);
    changed[16] = 6;
    assert_eq!(read(&mut d, &changed, 1), Err(Error::State));
    call(&mut d, &golden(2), 1).unwrap();
    call(&mut d, &golden(3), 1).unwrap();
    assert_eq!(read(&mut d, &diagnostic(7), 2), Err(Error::State));
    assert!(d.active(2));
    assert_eq!(d.restart(3), Err(Error::State));
    assert!(!d.active(2));
    d.restart(4).unwrap();
    call(&mut d, &golden(1), 3).unwrap();
    assert_eq!(read(&mut d, &golden(1), 3), Ok(5));
    assert_eq!(read(&mut d, &diagnostic(6), 3), Err(Error::State));
}

#[test]
fn reader_cannot_advance_writer_clock_or_exhaust_writer_ids() {
    let mut d = driver();
    call(&mut d, &golden(1), 1).unwrap();
    call(&mut d, &golden(2), 1).unwrap();
    assert_eq!(read(&mut d, &golden(1), 1), Ok(3));
    let mut status = diagnostic(6);
    status[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(read(&mut d, &status, u64::MAX), Ok(3));
    assert_eq!(call(&mut d, &golden(3), 2), Ok(4));
    assert!(d.active(2));
    assert!(!d.active(5));
}

#[test]
fn reader_session_cannot_wrap() {
    let mut d = driver();
    d.restart(u64::MAX).unwrap();
    assert_eq!(call(&mut d, &golden(1), 1), Ok(u64::MAX));
    assert_eq!(read(&mut d, &golden(1), 1), Err(Error::State));
    assert_eq!(read(&mut d, &diagnostic(6), 1), Err(Error::State));
}

#[test]
fn response_frames_carry_echoes_and_state() {
    let mut d = driver();
    let mut out = [0; 132];
    {
        let f = d.call(&golden(1), 1, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!(
            (r.opcode, r.request_id, r.session, r.revision, r.network),
            (1, 1, 2, 3, 4)
        );
        assert!(matches!(
            r.outcome,
            Outcome::Ok(Reply::Capabilities {
                build: 0x0001_0000,
                families: 3,
                max_apps: 128,
                max_links: 32,
                max_endpoints: 64,
                max_frame: 65536,
                caps: 1,
            })
        ));
    }
    {
        let f = d.call(&golden(2), 1, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!((r.opcode, r.request_id, r.revision), (2, 2, 3));
        assert_eq!(
            r.outcome,
            Outcome::Ok(Reply::Prepared {
                snapshot: 9,
                revision: 4,
                checksum: DIGEST,
                section_digest: fixture_records().digest(),
            })
        );
    }
    {
        let f = d.call(&golden(3), 1, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!((r.opcode, r.revision), (3, 4));
        assert_eq!(
            r.outcome,
            Outcome::Ok(Reply::Committed {
                revision: 4,
                revoked: 0,
            })
        );
    }
    {
        let mut status = golden(6);
        status[32] = 4;
        let f = d.call(&status, 1, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!(
            r.outcome,
            Outcome::Ok(Reply::Status {
                deadline: 4,
                flags: 1,
            })
        );
        status[16] = 7;
        let f = d.call(&status, 4, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!(
            r.outcome,
            Outcome::Ok(Reply::Status {
                deadline: 0,
                flags: 0,
            })
        );
    }
    {
        let mut revoke = golden(4);
        revoke[32] = 4;
        revoke[16] = 8;
        let f = d.call(&revoke, 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!(r.outcome, Outcome::Ok(Reply::Revoked { number: 1 }));
        revoke[16] = 10;
        let f = d.call(&revoke, 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!(r.outcome, Outcome::Ok(Reply::Revoked { number: 2 }));
    }
    {
        let mut stale = golden(7);
        stale[16] = 11;
        let f = d.call(&stale, 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!((r.opcode, r.request_id, r.session), (7, 11, 2));
        assert_eq!(r.outcome, Outcome::Denied(4));
    }
    {
        let mut events = golden(7);
        events[32] = 4;
        events[16] = 12;
        let f = d.call(&events, 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert!(matches!(
            r.outcome,
            Outcome::Ok(Reply::Events {
                next_cursor: 0,
                lost: 0,
                data: &[],
            })
        ));
    }
    {
        let f = d.read(&golden(1), 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!((r.opcode, r.session), (1, 3));
        let f = d.read(&diagnostic(6), 5, &mut out).unwrap();
        let r = decode_response(f).unwrap();
        assert_eq!((r.opcode, r.session, r.revision), (6, 3, 4));
    }
}
