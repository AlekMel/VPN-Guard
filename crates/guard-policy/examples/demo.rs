// SPDX-License-Identifier: GPL-3.0-only
use guard_policy::*;
fn main() {
    println!("SIMULATION ONLY. Network settings are unchanged.");
    for up in [true, false] {
        let snap = Snapshot {
            epoch: Epoch {
                policy: 1,
                network: 1,
            },
            healthy: true,
            tunnel_ready: up,
            lockdown: false,
        };
        for (label, subject) in [
            (
                "browser.exe",
                Subject::Direct {
                    adapter: 7,
                    allow_without_vpn: true,
                    dns_verified: true,
                },
            ),
            ("Chrome", Subject::VpnOnly),
            ("System DNS", Subject::SystemDns),
        ] {
            for observed in [Route::ApprovedPhysical(7), Route::VerifiedTunnel] {
                let verdict = decide(
                    snap,
                    Attempt {
                        subject,
                        observed,
                        epoch: snap.epoch,
                        family_permitted: true,
                    },
                );
                println!("VPN={up:<5} {label:<12} {observed:?} -> {verdict:?}");
            }
        }
    }
}
