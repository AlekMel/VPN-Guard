// SPDX-License-Identifier: GPL-3.0-only
//! Pure model for public internet traffic. No OS access, sockets, policy installation or DNS.
//! Inputs are trusted *test facts*. A Windows adapter must independently obtain these facts.
//! V (VPN transport) and L (link control) are intentionally outside this model.
#![no_std]
#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// A positively identified non-excluded application. Includes a different child executable.
    VpnOnly,
    /// An exact image + subject match. The caller has already checked path, signature and hash.
    Direct {
        adapter: u64,
        allow_without_vpn: bool,
        dns_verified: bool,
    },
    SystemDns,
    Blocked,
    Unknown,
    Quarantined,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Epoch {
    pub policy: u64,
    pub network: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub epoch: Epoch,
    /// Includes an intact deny baseline and a valid control lease.
    pub healthy: bool,
    pub tunnel_ready: bool,
    pub lockdown: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    VerifiedTunnel,
    ApprovedPhysical(u64),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt {
    pub epoch: Epoch,
    pub subject: Subject,
    pub observed: Route,
    pub family_permitted: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Lockdown,
    Unhealthy,
    Stale,
    Blocked,
    Unknown,
    Quarantine,
    Family,
    VpnDown,
    DnsUnverified,
    WrongPath,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Deny(Denial),
    ViaTunnel,
    ViaPhysical(u64),
}

/// Authorize only the observed path. A denial never selects a fallback path.
#[must_use]
pub fn decide(s: Snapshot, a: Attempt) -> Decision {
    use Decision::Deny;
    if s.lockdown {
        return Deny(Denial::Lockdown);
    }
    if !s.healthy {
        return Deny(Denial::Unhealthy);
    }
    if s.epoch != a.epoch || s.epoch.policy == 0 || s.epoch.network == 0 {
        return Deny(Denial::Stale);
    }
    if !a.family_permitted {
        return Deny(Denial::Family);
    }
    match a.subject {
        Subject::Blocked => Deny(Denial::Blocked),
        Subject::Unknown => Deny(Denial::Unknown),
        Subject::Quarantined => Deny(Denial::Quarantine),
        Subject::SystemDns | Subject::VpnOnly => {
            if !s.tunnel_ready {
                Deny(Denial::VpnDown)
            } else if a.observed == Route::VerifiedTunnel {
                Decision::ViaTunnel
            } else {
                Deny(Denial::WrongPath)
            }
        }
        Subject::Direct {
            adapter,
            allow_without_vpn,
            dns_verified,
        } => {
            if !dns_verified {
                Deny(Denial::DnsUnverified)
            } else if !s.tunnel_ready && !allow_without_vpn {
                Deny(Denial::VpnDown)
            } else if adapter != 0 && a.observed == Route::ApprovedPhysical(adapter) {
                Decision::ViaPhysical(adapter)
            } else {
                Deny(Denial::WrongPath)
            }
        }
    }
}

pub mod catalog;
pub mod flow;
pub mod transition;
