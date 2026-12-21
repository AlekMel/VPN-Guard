// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::*;

const EMPTY: &[u8] = &[];
const PREP: &[u8] = &[
    9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0,
];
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
#[test]
fn vectors_and_truncation() {
    for op in 1..=7 {
        let b = golden(op);
        let q = decode(&b).unwrap();
        let mut out = [0; 72];
        assert_eq!(encode(q, &mut out).unwrap(), b);
        for n in 0..b.len() {
            assert!(decode(&b[..n]).is_err());
            assert!(encode(q, &mut out[..n]).is_err());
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
    Mock::new(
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
    )
}
#[test]
fn control_loop() {
    let mut d = driver();
    assert!(d.call(&golden(2), 1).is_err());
    d.call(&golden(1), 1).unwrap();
    assert!(d.call(&golden(1), 1).is_err());
    d.call(&golden(2), 1).unwrap();
    assert!(!d.active(1));
    assert!(d.call(&golden(2), 1).is_err());
    let mut replay = golden(6);
    replay[16] = 2;
    assert!(d.call(&replay, 1).is_err());
    d.call(&golden(3), 1).unwrap();
    assert!(d.active(1));
    let mut renew = golden(5);
    renew[32] = 4;
    d.call(&renew, 2).unwrap();
    assert!(!d.active(9));
    renew[16] = 6;
    renew[48] = 20;
    assert!(d.call(&renew, 9).is_err());
    d.restart(7).unwrap();
    assert!(!d.active(1));
    assert!(d.call(&golden(6), 1).is_err());
}
#[test]
fn reader_and_forged_snapshot() {
    let mut d = driver();
    d.call(&golden(1), 1).unwrap();
    assert!(d.read(&golden(2), 1).is_err());
    let mut forged = golden(2);
    forged[64] = 2;
    assert!(d.call(&forged, 1).is_err());
    assert!(d.call(&golden(3), 1).is_err());
    assert_eq!(d.read(&golden(1), 1), Ok(3));
    d.read(&diagnostic(6), 1).unwrap();
    d.read(&diagnostic(7), 1).unwrap();
    assert!(!d.active(1));
}

#[test]
fn revoke_and_restart_drop_rights() {
    let mut d = driver();
    for op in 1..=3 {
        d.call(&golden(op), 1).unwrap();
    }
    let mut revoke = golden(4);
    revoke[32] = 4;
    d.call(&revoke, 2).unwrap();
    assert!(!d.active(2));
    let mut d = driver();
    for op in 1..=3 {
        d.call(&golden(op), 1).unwrap();
    }
    assert!(d.active(1));
    d.restart(3).unwrap();
    assert!(!d.active(1));
    assert!(d.call(&golden(2), 2).is_err());
}

#[test]
fn diagnostics_cannot_consume_writer_ids() {
    let mut d = driver();
    d.call(&golden(1), 1).unwrap();
    // The control session is never a valid diagnostic handle.
    assert_eq!(d.read(&golden(6), 1), Err(Error::State));
    d.call(&golden(2), 1).unwrap();
    d.call(&golden(3), 1).unwrap();
    assert!(d.active(1));
}

#[test]
fn stale_diagnostic_frame_cannot_revoke_a_lease() {
    let mut d = driver();
    for op in 1..=3 {
        d.call(&golden(op), 1).unwrap();
    }
    assert_eq!(d.read(&golden(7), 2), Err(Error::State));
    assert!(d.active(2));
    assert_eq!(d.read(&golden(6), 0), Err(Error::State));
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
    assert_eq!(d.read(&golden(1), 1), Err(Error::State));
    d.call(&golden(1), 1).unwrap();
    assert_eq!(d.read(&golden(1), 1), Ok(3));
    assert_eq!(d.read(&diagnostic(2), 1), Err(Error::Access));
    assert_eq!(d.read(&diagnostic(6), 1), Ok(3));
    assert_eq!(d.read(&diagnostic(6), 1), Err(Error::State));
    let mut changed = diagnostic(7);
    changed[16] = 6;
    assert_eq!(d.read(&changed, 1), Err(Error::State));
    d.call(&golden(2), 1).unwrap();
    d.call(&golden(3), 1).unwrap();
    assert_eq!(d.read(&diagnostic(7), 2), Err(Error::State));
    assert!(d.active(2));
    assert_eq!(d.restart(3), Err(Error::State));
    assert!(!d.active(2));
    d.restart(4).unwrap();
    d.call(&golden(1), 3).unwrap();
    assert_eq!(d.read(&golden(1), 3), Ok(5));
    assert_eq!(d.read(&diagnostic(6), 3), Err(Error::State));
}

#[test]
fn reader_cannot_advance_writer_clock_or_exhaust_writer_ids() {
    let mut d = driver();
    d.call(&golden(1), 1).unwrap();
    d.call(&golden(2), 1).unwrap();
    assert_eq!(d.read(&golden(1), 1), Ok(3));
    let mut status = diagnostic(6);
    status[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(d.read(&status, u64::MAX), Ok(3));
    assert_eq!(d.call(&golden(3), 2), Ok(4));
    assert!(d.active(2));
    assert!(!d.active(5));
}

#[test]
fn reader_session_cannot_wrap() {
    let mut d = driver();
    d.restart(u64::MAX).unwrap();
    assert_eq!(d.call(&golden(1), 1), Ok(u64::MAX));
    assert_eq!(d.read(&golden(1), 1), Err(Error::State));
    assert_eq!(d.read(&diagnostic(6), 1), Err(Error::State));
}
