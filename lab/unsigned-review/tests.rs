// SPDX-License-Identifier: GPL-3.0-only
use super::*;

pub(super) fn fixture() -> (Snapshot, Approval) {
    let image = Image {
        path: r"C:\Program Files\VG\xray.exe".into(),
        volume: 1,
        id: 2,
        changed: 3,
        length: 4,
        sha256: [5; 32],
    };
    let scope = Scope {
        image,
        engine: Engine::Xray,
        version: "26.12.22".into(),
        role: Role::Carrier,
        user: [6; 32],
    };
    let process = Process {
        pid: 1,
        birth: 5,
        boot: [7; 16],
        session: 2,
        user: scope.user,
    };
    let binding = Binding {
        process,
        volume: 1,
        id: 2,
        service: 1,
        generation: 1,
    };
    (
        Snapshot {
            scope: scope.clone(),
            signature: Signature::Absent,
            live: Some(process),
            driver: Some(binding),
            revision: 1,
            now: 10,
        },
        Approval {
            scope,
            admin: [9; 32],
            instance: binding,
            revision: 1,
            until: 20,
        },
    )
}

#[test]
fn no_implicit_enrollment() {
    let (s, a) = fixture();
    for d in [Decision::None, Decision::Draft(&a), Decision::Revoked] {
        assert!(Review::begin(&s, d).is_err());
    }
    let mut bad = a.clone();
    bad.admin = [0; 32];
    assert!(Review::begin(&s, Decision::Administrator(&bad)).is_err());
    assert!(Review::begin(&s, Decision::Administrator(&a)).is_ok());
}

#[test]
fn invalid_or_unknown_never_becomes_unsigned() {
    let (mut s, a) = fixture();
    for signature in [Signature::Invalid, Signature::Unknown, Signature::Signed] {
        s.signature = signature;
        assert!(Review::begin(&s, Decision::Administrator(&a)).is_err());
    }
}

#[test]
fn changes_latch_until_new_review() {
    let (s, a) = fixture();
    let mutations: &[fn(&mut Snapshot)] = &[
        |x| x.scope.image.id += 1,
        |x| x.scope.image.volume += 1,
        |x| x.scope.image.sha256[0] ^= 1,
        |x| x.scope.image.changed += 1,
        |x| x.scope.image.path.push('x'),
        |x| x.scope.role = Role::Creator,
        |x| x.scope.engine = Engine::SingBox,
        |x| x.scope.version.push('0'),
        |x| x.live = None,
        |x| x.driver = None,
        |x| x.live.as_mut().unwrap().birth += 1,
        |x| x.live.as_mut().unwrap().user = [8; 32],
        |x| x.driver.as_mut().unwrap().id += 1,
        |x| x.driver.as_mut().unwrap().generation += 1,
        |x| x.driver.as_mut().unwrap().service += 1,
        |x| x.revision += 1,
        |x| x.now = 20,
        |x| x.now = 9,
        |x| x.signature = Signature::Invalid,
        |x| {
            x.live.as_mut().unwrap().boot = [1; 16];
            x.driver.as_mut().unwrap().process = x.live.unwrap()
        },
        |x| {
            x.live.as_mut().unwrap().birth += 1;
            x.driver.as_mut().unwrap().process = x.live.unwrap()
        },
    ];
    for change in mutations {
        let d = Decision::Administrator(&a);
        let mut r = Review::begin(&s, d).unwrap();
        let mut changed = s.clone();
        change(&mut changed);
        assert!(r.observe(&changed, d).is_err());
        assert_eq!(r.observe(&s, d), Err(Stop::Retired));
    }
}

#[test]
fn no_renewal_or_restart_from_snapshot() {
    let (s, a) = fixture();
    let d = Decision::Administrator(&a);
    let mut r = Review::begin(&s, d).unwrap();
    let mut changed = a.clone();
    changed.until += 1;
    assert!(r.observe(&s, Decision::Administrator(&changed)).is_err());
    let mut r = Review::begin(&s, d).unwrap();
    assert!(r.observe(&s, Decision::Revoked).is_err());
    assert_eq!(r.observe(&s, d), Err(Stop::Retired));
    assert!(Review::begin(&s, Decision::None).is_err());
}

#[test]
fn explicit_but_incomplete_decision_is_insufficient() {
    for version in ["", "latest", "1.14.*", "26.12", "1.2.3 ", "v1.2.3"] {
        let (mut s, mut a) = fixture();
        s.scope.version = version.into();
        a.scope = s.scope.clone();
        assert!(matches!(
            Review::begin(&s, Decision::Administrator(&a)),
            Err(Stop::Incomplete)
        ));
    }
}

#[test]
fn local_match_only_and_no_role_inheritance() {
    let (mut s, mut a) = fixture();
    a.scope.engine = Engine::SingBox;
    a.scope.version = "1.14.3".into();
    a.scope.role = Role::Creator;
    a.scope.image.path = r"C:\Program Files\VG\sing-box.exe".into();
    s.scope = a.scope.clone();
    let d = Decision::Administrator(&a);
    let mut r = Review::begin(&s, d).unwrap();
    s.now += 1;
    assert_eq!(r.observe(&s, d), Ok(LocalComparisonOnly));
    s.scope.role = Role::CreatorAndCarrier;
    assert_eq!(r.observe(&s, d), Err(Stop::WrongScope));
    s.scope.role = Role::Creator;
    assert_eq!(r.observe(&s, d), Err(Stop::Retired));
}
