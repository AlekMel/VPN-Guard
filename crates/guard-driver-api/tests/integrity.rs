// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::*;

const SUM: [u8; 32] = [
    0x84, 0x32, 0x53, 0x35, 0xbc, 0xd9, 0x0e, 0x5c, 0xc7, 0xab, 0x3f, 0x71, 0xb9, 0x38, 0xb4, 0xad,
    0xc5, 0x15, 0x40, 0x0b, 0x65, 0xc7, 0xf0, 0x39, 0x8d, 0x36, 0x4b, 0x43, 0x49, 0xe3, 0x18, 0x2f,
];
fn hex(s: &str) -> [u8; 32] {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    o
}
#[test]
fn sha256_vectors() {
    assert_eq!(
        sha256(b""),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert_eq!(
        sha256(b"abc"),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
    );
    assert_eq!(
        sha256(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        hex("cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")
    );
}
fn fixture() -> Snapshot {
    Snapshot {
        id: 9,
        revision: 4,
        apps: 1,
        links: 1,
        endpoints: 1,
    }
}
#[test]
fn canonical_bytes_and_digest() {
    let c = fixture().canonical();
    assert_eq!(
        c,
        [
            0x56, 0x47, 0x53, 0x31, 9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1,
            0
        ]
    );
    assert_eq!(sha256(&c), SUM);
}
fn fixture_records() -> Records {
    Records {
        apps: vec![AppRecord {
            image_hash: SUM,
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
fn prepare() -> Vec<u8> {
    let mut b = vec![
        86, 71, 48, 49, 1, 0, 0, 0, 2, 0, 0, 0, 208, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
        0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
    ];
    b.extend([
        9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0,
    ]);
    b.extend(SUM);
    let rec = fixture_records();
    for a in &rec.apps {
        b.extend(a.canonical());
    }
    for l in &rec.links {
        b.extend(l.canonical());
    }
    for e in &rec.endpoints {
        b.extend(e.canonical());
    }
    b
}
#[test]
fn prepare_carries_a_verified_digest() {
    let b = prepare();
    let r = decode(&b).unwrap();
    assert_eq!(r.command, Command::Prepare(fixture()));
    let mut out = [0; 208];
    assert_eq!(encode_prepare(r, &fixture_records(), &mut out).unwrap(), b);
    for n in 0..b.len() {
        assert!(decode(&b[..n]).is_err());
    }
    for i in [72, 103] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert_eq!(decode(&bad), Err(Error::Payload));
    }
    let mut bad = b.clone();
    bad[64] = 2;
    assert_eq!(decode(&bad), Err(Error::Payload));
}
#[test]
fn prepared_response_returns_the_digest() {
    let mut b = vec![
        86, 71, 48, 49, 1, 0, 0, 0, 2, 0, 1, 0, 132, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
        0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    b.extend([9, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0]);
    b.extend(SUM);
    b.extend(sha256(b""));
    let r = decode_response(&b).unwrap();
    assert_eq!(
        r.outcome,
        Outcome::Ok(Reply::Prepared {
            snapshot: 9,
            revision: 4,
            checksum: SUM,
            section_digest: sha256(b""),
        })
    );
    let mut out = [0; 132];
    assert_eq!(encode_response(&r, &mut out).unwrap(), b);
    for n in 0..b.len() {
        assert!(decode_response(&b[..n]).is_err());
    }
}
