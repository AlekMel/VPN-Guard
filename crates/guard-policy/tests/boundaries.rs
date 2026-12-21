// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::*;

const ACTIVE: Snapshot = Snapshot {
    epoch: Epoch {
        policy: 3,
        network: 4,
    },
    healthy: true,
    tunnel_ready: true,
    lockdown: false,
};

fn direct(adapter: u64, allow_without_vpn: bool) -> Subject {
    Subject::Direct {
        adapter,
        allow_without_vpn,
        dns_verified: true,
    }
}

fn probe(snapshot: Snapshot, subject: Subject, observed: Route) -> Decision {
    decide(
        snapshot,
        Attempt {
            epoch: snapshot.epoch,
            subject,
            observed,
            family_permitted: true,
        },
    )
}

#[test]
fn matching_zero_network_is_stale() {
    let mut s = ACTIVE;
    s.epoch.network = 0;
    assert_eq!(
        probe(s, direct(7, true), Route::ApprovedPhysical(7)),
        Decision::Deny(Denial::Stale)
    );
}

#[test]
fn matching_zero_revision_is_stale() {
    let mut s = ACTIVE;
    s.epoch.policy = 0;
    assert_eq!(
        probe(s, Subject::VpnOnly, Route::VerifiedTunnel),
        Decision::Deny(Denial::Stale)
    );
}

#[test]
fn direct_requires_explicit_autonomy_during_outage() {
    let s = Snapshot {
        tunnel_ready: false,
        ..ACTIVE
    };
    assert_eq!(
        probe(s, direct(7, false), Route::ApprovedPhysical(7)),
        Decision::Deny(Denial::VpnDown)
    );
}

#[test]
fn another_nonzero_adapter_is_not_a_match() {
    for (approved, actual) in [(7, 8), (8, 7)] {
        assert_eq!(
            probe(
                ACTIVE,
                direct(approved, true),
                Route::ApprovedPhysical(actual)
            ),
            Decision::Deny(Denial::WrongPath)
        );
    }
}

#[test]
fn ordinary_program_needs_an_observed_tunnel() {
    assert_eq!(
        probe(ACTIVE, Subject::VpnOnly, Route::Unknown),
        Decision::Deny(Denial::WrongPath)
    );
}

#[test]
fn lockdown_preempts_every_permit() {
    for (subject, route, permit) in [
        (
            direct(7, true),
            Route::ApprovedPhysical(7),
            Decision::ViaPhysical(7),
        ),
        (
            direct(7, false),
            Route::ApprovedPhysical(7),
            Decision::ViaPhysical(7),
        ),
        (Subject::VpnOnly, Route::VerifiedTunnel, Decision::ViaTunnel),
        (
            Subject::SystemDns,
            Route::VerifiedTunnel,
            Decision::ViaTunnel,
        ),
    ] {
        assert_eq!(probe(ACTIVE, subject, route), permit);
        for healthy in [true, false] {
            for tunnel_ready in [true, false] {
                assert_eq!(
                    probe(
                        Snapshot {
                            lockdown: true,
                            healthy,
                            tunnel_ready,
                            ..ACTIVE
                        },
                        subject,
                        route
                    ),
                    Decision::Deny(Denial::Lockdown)
                );
            }
        }
    }
}
