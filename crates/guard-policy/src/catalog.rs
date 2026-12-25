// SPDX-License-Identifier: GPL-3.0-only
//! Catalog proof prerequisites for class D. The adapter obtains the facts
//! (image hash, SID hash, live instance, resolver); this module only decides
//! which subject those facts establish. A changed image never becomes Direct.
use crate::Subject;

/// Evidence from the trusted adapter for this candidate and Direct profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageProof {
    /// The approved image identity and hash match.
    Match,
    /// The adapter established that a previously approved profile changed image.
    Replaced,
    /// Unrelated executable or insufficient evidence to identify the profile.
    Unknown,
}

/// Facts measured by the Windows adapter for a catalog candidate process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectFacts {
    pub image: ImageProof,
    /// SHA-256 of the process token SID equals the record SID hash.
    pub sid_match: bool,
    /// Creation time matches the per-PID baseline (no PID reuse).
    pub instance_ok: bool,
    /// The resolver used by the subject is the verified one.
    pub dns_verified: bool,
    /// Catalog autonomy flag: direct access survives a VPN outage.
    pub allow_without_vpn: bool,
    /// Approved physical adapter identifier; 0 means none approved.
    pub adapter: u64,
}

/// A confirmed replacement or a reused PID cannot inherit a Direct grant.
#[must_use]
pub fn direct_subject(f: DirectFacts) -> Subject {
    match f.image {
        ImageProof::Replaced => return Subject::Quarantined,
        ImageProof::Unknown => return Subject::Unknown,
        ImageProof::Match => {}
    }
    if !f.sid_match {
        return Subject::Unknown;
    }
    if !f.instance_ok {
        return Subject::Quarantined;
    }
    Subject::Direct {
        adapter: f.adapter,
        allow_without_vpn: f.allow_without_vpn,
        dns_verified: f.dns_verified,
    }
}
