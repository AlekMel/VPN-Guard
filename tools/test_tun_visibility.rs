// SPDX-License-Identifier: GPL-3.0-only
//! Standalone harness for the actual passive classifier and VGQ2 codec.
//! Only the two error variants used by network.rs are needed here.
#![allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Conflict,
    Unavailable,
}
type Result<T> = std::result::Result<T, Error>;
#[path = "../crates/guard-runtime/src/network.rs"]
mod network;

#[test]
fn candidate_is_not_an_owner() {
    use guard_vpn::monitor::{Binding, Event, Path, classify};
    use network::*;
    let x = Binding {
        guid: [1; 16],
        luid: 3,
        index: 5,
        compartment: 1,
        kind: 53,
    };
    let v = classify(Some(x), Some(x));
    assert_eq!(v, Path::Virtual);
    for pair in [Pair::Same, Pair::Replaced] {
        let n = Network {
            revision: 1,
            serial: 3,
            event: Event::Interfaces,
            v4: v,
            v6: v,
            wifi: Wifi::Both,
            doh: guard_dns::PolicyHint::SecureTemplate,
            cores: 3,
            virtual_dns: 3,
            dns_routes: 3,
            pair,
            vpn_rules: 1,
            alternate_dns: false,
            changes: Changes::default(),
        };
        let r = Review {
            network: n,
            image_matches: true,
            wfp_block: Some(true),
            driver: Driver::Named,
            process_seen: true,
        };
        let view = Review::decode(&r.encode(), 1).unwrap();
        assert_eq!(view, r);
        let j = view.json();
        assert!(j.contains("\"tun_verified\":false"));
        assert!(j.contains("PROCESS_PROOF_MISSING"));
        assert!(j.contains("TRANSPORT_UNVERIFIED"));
        assert!(!j.contains("\"vpn_permit\":true"));
    }
}
