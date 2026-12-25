// SPDX-License-Identifier: GPL-3.0-only
use super::*;
fn key() -> Key {
    Key {
        browser: [1; 32],
        network_image: [2; 32],
        sid: [3; 32],
        settings: [4; 32],
        os_build: 5,
        adapter: 6,
        profile: 7,
    }
}
fn audit() -> Audit {
    Audit {
        key: key(),
        report: [8; 32],
        cold_bootstrap: true,
        answers_isolated: true,
        tls_failure_closed: true,
        outage_closed: true,
        no_shared_queries: true,
        valid_until: 100,
    }
}
#[test]
fn shared_automatic_unknown_and_expired_are_closed() {
    for kind in [
        Resolver::SharedSystemResolver,
        Resolver::Automatic,
        Resolver::Unknown,
    ] {
        assert_eq!(audit().check(1, key(), kind), Err(Reason::Resolver));
    }
    assert_eq!(audit().check(99, key(), Resolver::AppDohSecure), Ok(()));
    assert_eq!(
        audit().check(100, key(), Resolver::AppDohSecure),
        Err(Reason::Expired)
    );
}
#[test]
fn every_change_invalidates_qualification() {
    for i in 0..7 {
        let mut k = key();
        match i {
            0 => k.browser[0] += 1,
            1 => k.network_image[0] += 1,
            2 => k.sid[0] += 1,
            3 => k.settings[0] += 1,
            4 => k.os_build += 1,
            5 => k.adapter += 1,
            _ => k.profile += 1,
        }
        assert_eq!(
            audit().check(1, k, Resolver::AppDohSecure),
            Err(Reason::Changed)
        );
    }
}
#[test]
fn one_missing_or_failed_observation_is_enough() {
    for i in 0..6 {
        let mut a = audit();
        match i {
            0 => a.cold_bootstrap = false,
            1 => a.answers_isolated = false,
            2 => a.tls_failure_closed = false,
            3 => a.outage_closed = false,
            4 => a.no_shared_queries = false,
            _ => a.report = [0; 32],
        }
        assert_eq!(
            a.check(1, key(), Resolver::AppDohSecure),
            Err(Reason::Unproven)
        );
    }
}
#[test]
fn yandex_machine_policy_is_never_an_audit() {
    use crate::{PolicyHint::*, yandex};
    let t = "https://dns.example.test/dns-query{?dns}";
    assert_eq!(yandex(None, None), Missing);
    assert_eq!(yandex(Some("off"), Some(t)), Off);
    assert_eq!(yandex(Some("automatic"), Some(t)), Fallback);
    assert_eq!(yandex(Some("secure"), Some(t)), SecureTemplate);
    for value in [
        "",
        "http://dns.test/",
        "https://u@dns.test/x",
        "https://x#y/dns",
        "https://",
        "https://bad host/dns",
        "https://x/{bad}",
    ] {
        assert_eq!(yandex(Some("secure"), Some(value)), Invalid);
    }
    assert_eq!(yandex(Some("Secure"), Some(t)), Invalid);
}

#[test]
fn lab_marker_rejects_replay_truncation_and_other_answers() {
    let packet=b"\x00\x07\x81\x80\0\x01\0\x01\0\0\0\0\x05guard\x04test\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04\xc0\0\x02\x07";
    let check = |bytes: &[u8]| marker_matches(7, [192, 0, 2, 7], bytes);
    assert!(check(packet));
    assert!(!marker_matches(8, [192, 0, 2, 7], packet));
    for n in 0..packet.len() {
        assert!(!check(&packet[..n]));
        let mut corrupt = *packet;
        corrupt[n] ^= 1;
        assert!(!check(&corrupt));
    }
}
