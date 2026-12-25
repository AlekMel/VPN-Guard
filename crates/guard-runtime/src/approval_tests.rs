// SPDX-License-Identifier: GPL-3.0-only
use super::*;

pub(crate) fn fixture() -> (Journal, Profile) {
    let image = |name: &str, n: u8| Image {
        path: format!(r"C:\Program Files\VPN\{name}.exe"),
        volume: 3,
        file: n.into(),
        sha256: [n; 32],
        publisher: [9; 32],
    };
    let app = image("app", 1);
    let core = image("core", 2);
    let journal = Journal {
        owner: [5; 32],
        revision: 1,
        current: Policy {
            adapter: [0; 16],
            rules: vec![Rule {
                mode: 1,
                path: sha256(app.path.to_ascii_lowercase().as_bytes()),
                file: 1,
                image: app.sha256,
            }],
        },
        previous: Policy::default(),
    };
    let profile = Profile {
        user: journal.owner,
        rule: 5,
        app,
        carrier: core.clone(),
        creator: core,
        peer: "93.184.216.34:443".parse().unwrap(),
        physical: 2,
        tun: 3,
        driver: [7; 32],
        dns_profile: 5,
        dns: [8; 32],
    };
    (journal, profile)
}

#[test]
fn approval_requires_exact_draft_elevation_and_fresh_session() {
    let (j, p) = fixture();
    let owner = j.owner;
    let admin = [4; 32];
    let next = |r: Record, action, who, elevated| r.next(&j, who, elevated, action);
    let empty = Record::default();
    let approve = Action::Approve(p.clone());
    assert!(next(empty, approve.clone(), admin, true).is_err());
    assert!(next(empty, Action::Draft(p.clone()), admin, true).is_err());
    let draft = next(empty, Action::Draft(p.clone()), owner, false).unwrap();
    assert!(!draft.allows(&j, &p, Some(draft)));
    assert!(next(draft, approve.clone(), owner, false).is_err());
    let mut renewed = p.clone();
    renewed.carrier.publisher[31] ^= 1;
    assert!(next(draft, Action::Approve(renewed.clone()), admin, true).is_err());
    let approved = next(draft, approve.clone(), admin, true).unwrap();
    assert!(approved.allows(&j, &p, Some(approved)));
    assert!(!approved.allows(&j, &renewed, Some(approved)));
    let restored = Record::decode(&approved.encode()).unwrap();
    assert!(!restored.allows(&j, &p, None));
    assert_ne!(restored.ticket(&j, [1; 32]), restored.ticket(&j, [2; 32]));
    assert_ne!(draft.ticket(&j, [1; 32]), approved.ticket(&j, [1; 32]));
    let revoked = next(approved, Action::Revoke, owner, false).unwrap();
    assert!(!revoked.allows(&j, &p, Some(approved)));
    assert!(next(revoked, approve, admin, true).is_err());
    let new = next(revoked, Action::Draft(renewed), owner, false).unwrap();
    assert!(!new.allows(&j, &p, Some(approved)));
    let mut changed = j.clone();
    changed.revision += 1;
    assert!(!approved.allows(&changed, &p, Some(approved)));
    changed.revision -= 1;
    changed.current.rules[0].file += 1;
    assert!(!approved.allows(&changed, &p, Some(approved)));
}

#[test]
fn legacy_or_corrupt_data_never_becomes_a_decision() {
    let (j, p) = fixture();
    let old = j.encode();
    let mut b = p.encode();
    assert!(Profile::decode(&b).unwrap() == p);
    b.truncate(b.len() - 24);
    assert!(Profile::decode(&b).is_err());
    let mut legacy = p.encode();
    legacy[..4].copy_from_slice(b"VGP1");
    assert!(Profile::decode(&legacy).is_err());
    let mut bad = p.clone();
    bad.creator.publisher = [0; 32];
    assert!(Profile::decode(&bad.encode()).is_err());
    let mut record = Record::default()
        .next(&j, j.owner, false, Action::Draft(p))
        .unwrap()
        .encode();
    for i in 0..record.len() {
        assert!(Record::decode(&record[..i]).is_err());
    }
    record[5] ^= 1;
    assert!(Record::decode(&record).is_err());
    assert!(Record::decode(&old).is_err());
    assert_eq!(Journal::decode(&old).unwrap().encode(), old);
}

#[test]
fn the_approved_scope_cannot_follow_another_transport_or_resolver() {
    use guard_policy::{Epoch, flow::*, transition::*};
    let (_, mut p) = fixture();
    p.user = sha256(&[1]);
    let identity = |image, pid| Identity {
        process: ProcessKey {
            boot: 1,
            pid,
            birth: pid.into(),
        },
        image,
        principal: Principal {
            sid: &[1],
            service: None,
            session: 1,
            isolation: 1,
        },
    };
    let link = LinkKey {
        device: p.physical,
        luid: 1,
        compartment: 1,
        index: 1,
        address: [192, 0, 2, 1].into(),
        prefix: 24,
        scope: 0,
        network: 4,
        role: Role::Physical,
    };
    let mut control = Control::new(
        1,
        2,
        Epoch {
            policy: 3,
            network: 4,
        },
    );
    control.establish(5, 10, false).unwrap();
    let carrier = FlowProof {
        owner: identity(p.carrier.key(), 2),
        window: control.window(5, 9).unwrap(),
        link,
        endpoint: 3,
        source_port: 4000,
        peer: Peer {
            ip: p.peer.ip(),
            port: p.peer.port(),
            protocol: Protocol::Tcp,
        },
        outbound: true,
        class: Class::Transport,
    };
    let tun = guard_vpn::Tun {
        creator: identity(p.creator.key(), 2),
        link: LinkKey {
            device: p.tun,
            role: Role::Tunnel,
            ..link
        },
        driver_digest: p.driver,
    };
    let plan = Plan {
        rule: p.rule,
        owner: identity(p.app.key(), 1),
        carrier,
        tun: [tun; 2],
        dns_profile: p.dns_profile,
        dns_digest: p.dns,
    };
    // Static fields only. This synthetic plan supplies no usable flow evidence.
    assert!(p.matches(plan));
    for n in 0..12 {
        let mut bad = plan;
        match n {
            0 => bad.carrier.owner.image.publisher[31] ^= 1,
            1 => bad.tun[1].creator.image.sha256[0] ^= 1,
            2 => bad.carrier.peer.port += 1,
            3 => bad.carrier.peer.protocol = Protocol::Udp,
            4 => bad.tun[0].link.device += 1,
            5 => bad.tun[1].driver_digest[31] ^= 1,
            6 => bad.dns_digest[31] ^= 1,
            7 => bad.carrier.owner.principal.sid = &[2],
            8 => bad.owner.image.signed = false,
            9 => bad.carrier.link.device += 1,
            10 => bad.rule += 1,
            _ => bad.dns_profile += 1,
        }
        assert!(!p.matches(bad), "{n}");
    }
}

#[test]
fn profile_roundtrip_is_exact_and_old_publisher_width_is_rejected() {
    let (j, p) = fixture();
    let full = p.encode();
    let end = 4 + 32 + 8 + 2 + p.app.path.len() + 8 + 16 + 32 + 32;
    let mut short = full.clone();
    short.drain(end - 24..end);
    assert!(Profile::decode(&short).is_err());
    for n in 0..full.len() {
        assert!(Profile::decode(&full[..n]).is_err());
    }
    let mut special = p.clone();
    special.peer = "192.0.2.1:443".parse().unwrap();
    assert!(special.fingerprint().is_err());
    let mut trailing = full;
    trailing.push(0);
    assert!(Profile::decode(&trailing).is_err());
    let exhausted = Record {
        seq: u64::MAX,
        ..Record::default()
    };
    assert!(matches!(
        exhausted.next(&j, j.owner, false, Action::Draft(p)),
        Err(Error::Conflict)
    ));
}
