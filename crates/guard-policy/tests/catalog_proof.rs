// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::catalog::{DirectFacts, ImageProof, direct_subject};
use guard_policy::{Attempt, Decision, Denial, Epoch, Route, Snapshot, Subject, decide};

fn facts() -> DirectFacts {
    DirectFacts {
        image: ImageProof::Match,
        sid_match: true,
        instance_ok: true,
        dns_verified: true,
        allow_without_vpn: true,
        adapter: 7,
    }
}
fn snap(tunnel_ready: bool) -> Snapshot {
    Snapshot {
        epoch: Epoch {
            policy: 2,
            network: 3,
        },
        healthy: true,
        tunnel_ready,
        lockdown: false,
    }
}
fn attempt(subject: Subject, observed: Route) -> Attempt {
    Attempt {
        epoch: Epoch {
            policy: 2,
            network: 3,
        },
        subject,
        observed,
        family_permitted: true,
    }
}

#[test]
fn full_proofs_establish_direct() {
    assert_eq!(
        direct_subject(facts()),
        Subject::Direct {
            adapter: 7,
            allow_without_vpn: true,
            dns_verified: true
        }
    );
}

#[test]
fn wrong_image_or_sid_is_not_the_subject() {
    let mut f = facts();
    f.image = ImageProof::Unknown;
    assert_eq!(direct_subject(f), Subject::Unknown);
    let mut f = facts();
    f.sid_match = false;
    assert_eq!(direct_subject(f), Subject::Unknown);
}

#[test]
fn replaced_direct_image_is_quarantined_on_both_paths() {
    let mut f = facts();
    f.image = ImageProof::Replaced;
    let subject = direct_subject(f);
    for ready in [true, false] {
        for route in [Route::ApprovedPhysical(7), Route::VerifiedTunnel] {
            assert_eq!(
                decide(snap(ready), attempt(subject, route)),
                Decision::Deny(Denial::Quarantine)
            );
        }
    }
}

#[test]
fn reused_pid_quarantines() {
    let mut f = facts();
    f.instance_ok = false;
    assert_eq!(direct_subject(f), Subject::Quarantined);
    let d = decide(
        snap(true),
        attempt(direct_subject(f), Route::ApprovedPhysical(7)),
    );
    assert_eq!(d, Decision::Deny(Denial::Quarantine));
}

#[test]
fn autonomy_survives_outage_only_on_approved_adapter() {
    let subject = direct_subject(facts());
    let d = decide(snap(false), attempt(subject, Route::ApprovedPhysical(7)));
    assert_eq!(d, Decision::ViaPhysical(7));
    let d = decide(snap(false), attempt(subject, Route::ApprovedPhysical(8)));
    assert_eq!(d, Decision::Deny(Denial::WrongPath));
    let d = decide(snap(false), attempt(subject, Route::VerifiedTunnel));
    assert_eq!(d, Decision::Deny(Denial::WrongPath));
}

#[test]
fn no_autonomy_denies_during_outage() {
    let mut f = facts();
    f.allow_without_vpn = false;
    let subject = direct_subject(f);
    let d = decide(snap(false), attempt(subject, Route::ApprovedPhysical(7)));
    assert_eq!(d, Decision::Deny(Denial::VpnDown));
    let d = decide(snap(true), attempt(subject, Route::ApprovedPhysical(7)));
    assert_eq!(d, Decision::ViaPhysical(7));
}

#[test]
fn unverified_dns_and_zero_adapter_deny() {
    let mut f = facts();
    f.dns_verified = false;
    let d = decide(
        snap(true),
        attempt(direct_subject(f), Route::ApprovedPhysical(7)),
    );
    assert_eq!(d, Decision::Deny(Denial::DnsUnverified));
    let mut f = facts();
    f.adapter = 0;
    let d = decide(
        snap(true),
        attempt(direct_subject(f), Route::ApprovedPhysical(0)),
    );
    assert_eq!(d, Decision::Deny(Denial::WrongPath));
}

#[test]
fn lockdown_and_stale_epoch_override_direct() {
    let subject = direct_subject(facts());
    let mut s = snap(true);
    s.lockdown = true;
    assert_eq!(
        decide(s, attempt(subject, Route::ApprovedPhysical(7))),
        Decision::Deny(Denial::Lockdown)
    );
    let mut a = attempt(subject, Route::ApprovedPhysical(7));
    a.epoch.network = 9;
    assert_eq!(decide(snap(true), a), Decision::Deny(Denial::Stale));
}
