// SPDX-License-Identifier: GPL-3.0-only
use super::*;
#[test]
fn direct_requires_an_adapter_and_an_unambiguous_identity() {
    for i in 0..5 {
        let mut p = sample();
        match i {
            0 => p.adapter = [0; 16],
            1 => p.rules[0].file = 0,
            2 => p.rules[0].image = [0; 32],
            3 => p.rules[0].path = [0; 32],
            _ => p.rules[0].mode = 0,
        }
        assert_eq!(
            Request::decode(&Request::Save(0, p).encode()),
            Err(Error::Invalid)
        );
    }
}

#[cfg(windows)]
#[test]
fn reject_inconsistent_write_acknowledgements() {
    let s = Status {
        revision: 3,
        count: 1,
        writable: true,
        recoverable: false,
    };
    assert_eq!(acknowledge(&Request::Save(2, sample()), s), Ok(s));
    for req in [
        Request::Apply(2),
        Request::Save(1, sample()),
        Request::Revoke(2),
    ] {
        assert_eq!(acknowledge(&req, s), Err(Error::Unavailable));
    }
    let mut b = reply(Ok(s));
    b[16] = 1;
    assert!(response(&b).is_err());
}
fn sample() -> Policy {
    Policy {
        adapter: [3; 16],
        rules: vec![Rule {
            path: [1; 32],
            image: [2; 32],
            file: 3,
            mode: 2,
        }],
    }
}
#[test]
fn rejects_partial_invalid_and_ambiguous_frames() {
    let p = sample();
    let bytes = Request::Save(0, p.clone()).encode();
    for n in 0..bytes.len() {
        assert!(Request::decode(&bytes[..n]).is_err());
    }
    assert_eq!(Request::decode(&bytes), Ok(Request::Save(0, p.clone())));
    let mut p = p;
    p.rules.push(p.rules[0].clone());
    assert!(Request::decode(&Request::Save(0, p).encode()).is_err());
    for i in [0, 1, 2, 3, 4, 5, 6, 7, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[i] = 255;
        assert!(Request::decode(&bad).is_err());
    }
}
#[test]
fn access_revision_revocation_and_recovery() {
    let original = Journal::default();
    let save = Request::Save(0, sample());
    assert_eq!(original.change(&save, false, [1; 32]), Err(Error::Access));
    let staged = original.change(&save, true, [1; 32]).unwrap();
    assert_eq!(staged.change(&save, true, [1; 32]), Err(Error::Conflict));
    assert_eq!(
        staged.change(&Request::Revoke(1), true, [2; 32]),
        Err(Error::Access)
    );
    let revoked = staged.change(&Request::Revoke(1), true, [1; 32]).unwrap();
    assert!(revoked.current.rules.is_empty());
    let mut bytes = revoked.encode();
    let recovered = Journal::decode(&bytes)
        .unwrap()
        .change(&Request::Restore(2), true, [1; 32])
        .unwrap();
    assert_eq!(recovered.current, sample());
    assert_eq!(recovered.revision, 3);
    bytes[19] ^= 1;
    assert!(Journal::decode(&bytes).is_err());
}
#[test]
fn lab_frames_cannot_change_the_journal() {
    for action in [
        Barrier::Install,
        Barrier::Check,
        Barrier::Remove,
        Barrier::CheckEmpty,
    ] {
        let req = Request::Lab(0, action);
        let mut bytes = req.encode();
        assert_eq!(Request::decode(&bytes), Ok(req.clone()));
        bytes.push(0);
        assert_eq!(Request::decode(&bytes), Err(Error::Invalid));
        assert_eq!(
            Journal::default().change(&req, true, [1; 32]),
            Err(Error::Unsupported)
        );
        #[cfg(windows)]
        for err in [Error::Inventory, Error::Rollback] {
            assert_eq!(response(&reply(Err(err))), Err(err));
        }
    }
}
#[test]
fn application_block_requires_one_matching_block_rule() {
    let path = r"C:\Windows\System32\curl.exe";
    let mut p = sample();
    p.rules[0].path = sha256(path.to_ascii_lowercase().as_bytes());
    assert!(p.lock_rule(path, false).is_err());
    p.rules[0].mode = 3;
    assert!(p.lock_rule(path, false).is_ok());
    assert!(
        p.lock_rule(r"C:\Windows\System32\other.exe", false)
            .is_err()
    );
    for name in [
        r"\\example\share\app.exe",
        r"C:\Windows\System32\..\app.exe",
        r"C:\Windows\app.exe:alt.exe",
        r"C:\Windows\app. \app.exe",
        r"C:\Windows\a*.exe",
    ] {
        assert!(
            Request::decode(&Request::Block(1, Barrier::Install, name.into()).encode()).is_err()
        );
    }
    for op in [
        Barrier::Install,
        Barrier::Remove,
        Barrier::Check,
        Barrier::CheckEmpty,
    ] {
        let req = Request::Block(4, op, path.into());
        assert_eq!(Request::decode(&req.encode()), Ok(req));
    }
    p.rules.push(p.rules[0].clone());
    assert!(p.lock_rule(path, false).is_err());
}

#[test]
fn narrow_service_never_enables_global_deny() {
    for (flag, single, global) in [
        ("--block-only", true, false),
        (
            "--lab-wfp",
            cfg!(feature = "lab-wfp"),
            cfg!(feature = "lab-wfp"),
        ),
        ("", false, false),
        ("--console", false, false),
    ] {
        let mode = AccessMode::from_flag(flag);
        assert_eq!(mode.block(), single);
        assert_eq!(mode.global(), global);
    }
}

#[test]
fn vpn_lock_is_distinct_from_block_and_cannot_authorize() {
    let path = r"C:\Windows\System32\curl.exe";
    let mut p = sample();
    p.rules[0].path = sha256(path.to_ascii_lowercase().as_bytes());
    for mode in [1, 2, 3] {
        p.rules[0].mode = mode;
        assert_eq!(p.lock_rule(path, true).is_ok(), mode == 1);
        assert_eq!(p.lock_rule(path, false).is_ok(), mode == 3);
    }
    for op in [
        Barrier::Install,
        Barrier::Check,
        Barrier::Remove,
        Barrier::CheckEmpty,
    ] {
        let q = Request::VpnLock(0, op, path.into());
        assert_eq!(Request::decode(&q.encode()), Ok(q.clone()));
        assert!(Journal::default().change(&q, true, [1; 32]).is_err());
    }
    assert!(
        Request::decode(&Request::VpnLock(1, Barrier::Install, "bad".into()).encode()).is_err()
    );
}
