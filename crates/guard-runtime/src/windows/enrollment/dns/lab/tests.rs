// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_policy::Epoch;
fn config() -> Config {
    Config::parse(&format!("v1|{}|3|192.0.2.53|192.0.2.7", "09".repeat(32))).unwrap()
}
#[test]
fn explicit_config_is_exact_and_default_is_disabled() {
    let valid = format!("v1|{}|3|192.0.2.53|192.0.2.7", "09".repeat(32));
    for text in [
        "".into(),
        valid.replace("v1", "v2"),
        valid.replace("|3|", "|0|"),
        valid.replace("09", "00"),
        valid.replace("09", "g"),
        valid.replace("192.0.2.53", "localhost"),
        valid.replace("192.0.2.7", "0.0.0.0"),
        format!("{valid}|more"),
    ] {
        assert!(Config::parse(&text).is_none());
    }
    let state = Arc::new(Mutex::new(None));
    for mode in [AccessMode::Journal, AccessMode::Single] {
        assert!(source(mode, &state).is_none());
    }
    if !cfg!(feature = "lab-dns") {
        assert!(source(AccessMode::Lab, &state).is_none());
    }
}

#[test]
fn claim_is_live_not_a_saved_copy() {
    let c = super::super::tests::fixture();
    let owner = Arc::new(Mutex::new(c.control));
    let lease = Lease {
        owner: Arc::downgrade(&owner),
        window: c.control.window(2, 10).unwrap(),
        binding: Binding {
            session: 2,
            network: 3,
            revision: 4,
            digest: [1; 32],
        },
        deadline: 10,
        tunnel: c.profile.tunnel,
        epoch: c.epoch,
    };
    let read = |now, epoch| config().resolve(&lease, now, epoch);
    assert!(read(2, 11).is_some());
    assert!(read(10, 11).is_none());
    assert!(read(2, 12).is_none());
    {
        let mut current = owner.lock().unwrap();
        assert!(read(2, 11).is_none());
        current.cancel();
    }
    assert!(read(2, 11).is_none());
    let mut next = Control::new(
        1,
        3,
        Epoch {
            network: 4,
            policy: 4,
        },
    );
    next.establish(2, 20, true).unwrap();
    next.claim_tunnel(next.window(2, 10).unwrap(), 2).unwrap();
    *owner.lock().unwrap() = next;
    assert!(read(2, 11).is_none());
    drop(owner);
    assert!(read(2, 11).is_none());
}

#[test]
fn config_cannot_promote_a_draft_or_follow_reapproval() {
    let config = config();
    let mut r = crate::approval::Record::default();
    r.profile = config.fingerprint;
    r.seq = config.sequence;
    for phase in [Phase::Empty, Phase::Draft, Phase::Revoked] {
        r.phase = phase;
        assert!(!config.approved(r));
    }
    r.phase = Phase::Approved;
    assert!(config.approved(r));
    r.seq += 1;
    assert!(!config.approved(r));
    r.seq -= 1;
    r.profile[0] ^= 1;
    assert!(!config.approved(r));
}

#[test]
fn compiled_source_has_no_implicit_authority() {
    let state = Arc::new(Mutex::new(None));
    let configured =
        cfg!(feature = "lab-dns") && option_env!("VG_LAB_DNS").and_then(Config::parse).is_some();
    let provider = source(AccessMode::Lab, &state);
    assert_eq!(provider.is_some(), configured);
    if let Some(read) = provider {
        assert!(read().is_none());
        drop(state);
        assert!(read().is_none());
    }
}
