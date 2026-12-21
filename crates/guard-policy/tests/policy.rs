// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::*;
const LIVE: Snapshot = Snapshot {
    epoch: Epoch {
        policy: 1,
        network: 2,
    },
    healthy: true,
    tunnel_ready: true,
    lockdown: false,
};
const WIFI: Route = Route::ApprovedPhysical(7);
const YANDEX: Subject = Subject::Direct {
    adapter: 7,
    allow_without_vpn: true,
    dns_verified: true,
};
fn attempt(subject: Subject, observed: Route) -> Attempt {
    Attempt {
        subject,
        observed,
        epoch: LIVE.epoch,
        family_permitted: true,
    }
}
fn check(who: Subject, where_to: Route) -> Decision {
    decide(LIVE, attempt(who, where_to))
}
#[test]
fn browser_uses_wifi() {
    assert_eq!(check(YANDEX, WIFI), Decision::ViaPhysical(7));
}
#[test]
fn browser_cannot_fall_back() {
    for r in [
        Route::Unknown,
        Route::VerifiedTunnel,
        Route::ApprovedPhysical(8),
    ] {
        assert_eq!(check(YANDEX, r), Decision::Deny(Denial::WrongPath))
    }
}
#[test]
fn child_exe_classified_separately() {
    assert_eq!(
        check(Subject::VpnOnly, WIFI),
        Decision::Deny(Denial::WrongPath)
    );
}
#[test]
fn system_dns_never_direct() {
    assert_eq!(
        check(Subject::SystemDns, WIFI),
        Decision::Deny(Denial::WrongPath)
    );
    assert_eq!(
        check(Subject::SystemDns, Route::VerifiedTunnel),
        Decision::ViaTunnel
    )
}
#[test]
fn dns_proof_is_required() {
    let who = Subject::Direct {
        adapter: 7,
        allow_without_vpn: true,
        dns_verified: false,
    };
    assert_eq!(check(who, WIFI), Decision::Deny(Denial::DnsUnverified))
}
#[test]
fn revoked_generation() {
    for epoch in [
        Epoch {
            policy: 2,
            network: 2,
        },
        Epoch {
            policy: 1,
            network: 3,
        },
    ] {
        assert_eq!(
            decide(Snapshot { epoch, ..LIVE }, attempt(YANDEX, WIFI)),
            Decision::Deny(Denial::Stale)
        )
    }
}
#[test]
fn disabled_family() {
    assert_eq!(
        decide(
            LIVE,
            Attempt {
                family_permitted: false,
                ..attempt(YANDEX, WIFI)
            }
        ),
        Decision::Deny(Denial::Family)
    )
}
#[test]
fn vpn_outage() {
    let s = Snapshot {
        tunnel_ready: false,
        ..LIVE
    };
    assert_eq!(decide(s, attempt(YANDEX, WIFI)), Decision::ViaPhysical(7));
    let restricted = Subject::Direct {
        adapter: 7,
        allow_without_vpn: false,
        dns_verified: true,
    };
    assert_eq!(
        decide(s, attempt(restricted, WIFI)),
        Decision::Deny(Denial::VpnDown)
    );
    for who in [Subject::VpnOnly, Subject::SystemDns] {
        assert_eq!(
            decide(s, attempt(who, Route::VerifiedTunnel)),
            Decision::Deny(Denial::VpnDown)
        )
    }
}
#[test]
fn update_keeps_app_in_quarantine() {
    assert_eq!(
        check(Subject::Quarantined, WIFI),
        Decision::Deny(Denial::Quarantine)
    )
}
#[test]
fn missing_or_forbidden_subject() {
    for r in [Route::VerifiedTunnel, WIFI, Route::Unknown] {
        for w in [Subject::Blocked, Subject::Quarantined, Subject::Unknown] {
            assert!(matches!(check(w, r), Decision::Deny(_)))
        }
    }
}
#[test]
fn no_zero_interface() {
    let who = Subject::Direct {
        adapter: 0,
        allow_without_vpn: true,
        dns_verified: true,
    };
    assert_eq!(
        check(who, Route::ApprovedPhysical(0)),
        Decision::Deny(Denial::WrongPath)
    )
}
#[test]
fn exhaustive_route_invariants() {
    for bits in 0..64 {
        let s = Snapshot {
            healthy: bits & 1 != 0,
            tunnel_ready: bits & 2 != 0,
            lockdown: bits & 4 != 0,
            ..LIVE
        };
        for who in [
            Subject::Blocked,
            Subject::Quarantined,
            Subject::Unknown,
            Subject::SystemDns,
            Subject::VpnOnly,
            YANDEX,
        ] {
            for r in [
                Route::Unknown,
                Route::VerifiedTunnel,
                WIFI,
                Route::ApprovedPhysical(8),
            ] {
                let mut a = attempt(who, r);
                a.family_permitted = bits & 8 != 0;
                if bits & 16 != 0 {
                    a.epoch.network += 1;
                }
                if bits & 32 != 0 {
                    a.epoch.policy += 1;
                }
                let valid = bits & 1 != 0 && bits & 4 == 0 && bits & 8 != 0 && bits & 48 == 0;
                let expect_direct = valid && who == YANDEX && r == WIFI;
                let expect_vpn = valid
                    && bits & 2 != 0
                    && matches!(who, Subject::SystemDns | Subject::VpnOnly)
                    && r == Route::VerifiedTunnel;
                let got = decide(s, a);
                assert_eq!(got == Decision::ViaPhysical(7), expect_direct);
                assert_eq!(got == Decision::ViaTunnel, expect_vpn);
                assert_eq!(
                    matches!(got, Decision::Deny(_)),
                    !expect_direct && !expect_vpn
                );
            }
        }
    }
}
