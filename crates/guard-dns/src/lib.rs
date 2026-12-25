// SPDX-License-Identifier: GPL-3.0-only
//! Pure model. The lab report and live observations come from independent trusted
//! sources. Neither is an IPC request nor a user configuration field.
#![no_std]
#![forbid(unsafe_code)]
use guard_policy::{
    flow::LinkKey,
    transition::{ProcessKey, ProofWindow},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub browser: [u8; 32],
    pub network_image: [u8; 32],
    pub sid: [u8; 32],
    /// Digest of version, channel, effective policy, resolver template and extensions.
    pub settings: [u8; 32],
    pub os_build: u32,
    pub adapter: u128,
    pub profile: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolver {
    AppDohSecure,
    SharedSystemResolver,
    Automatic,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    Expired,
    Resolver,
    Changed,
    Unproven,
}
#[derive(Debug, Clone, Copy)]
pub struct Audit {
    pub key: Key,
    pub report: [u8; 32],
    pub cold_bootstrap: bool,
    pub answers_isolated: bool,
    pub tls_failure_closed: bool,
    pub outage_closed: bool,
    pub no_shared_queries: bool,
    pub valid_until: u64,
}
impl Audit {
    pub fn check(&self, now: u64, current: Key, kind: Resolver) -> Result<(), Reason> {
        if now >= self.valid_until {
            return Err(Reason::Expired);
        }
        if kind != Resolver::AppDohSecure {
            return Err(Reason::Resolver);
        }
        if current != self.key {
            return Err(Reason::Changed);
        }
        if current.os_build == 0
            || current.adapter == 0
            || current.profile == 0
            || [
                current.browser,
                current.network_image,
                current.sid,
                current.settings,
                self.report,
            ]
            .contains(&[0; 32])
            || !(self.cold_bootstrap
                && self.answers_isolated
                && self.tls_failure_closed
                && self.outage_closed
                && self.no_shared_queries)
        {
            return Err(Reason::Unproven);
        }
        Ok(())
    }
}
/// Fresh process-bound observation. Changing the link or proof window requires
/// another observation even if the laboratory record still matches.
#[derive(Debug, Clone, Copy)]
pub struct Evidence {
    pub audit: Audit,
    pub current: Key,
    pub kind: Resolver,
    pub process: ProcessKey,
    pub link: LinkKey,
    pub window: ProofWindow,
    pub observed_at: u64,
    pub valid_until: u64,
}
#[cfg(test)]
mod tests;
pub mod tunnel;
/// Read-only hint from configured machine policies. This never produces a Resolver or Audit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PolicyHint {
    Unknown,
    Missing,
    Off,
    Fallback,
    Invalid,
    SecureTemplate,
}
pub fn yandex(mode: Option<&str>, template: Option<&str>) -> PolicyHint {
    use PolicyHint::*;
    match mode {
        None => Missing,
        Some("off") => Off,
        Some("automatic") => Fallback,
        Some("secure") => {
            let Some(url) = template.and_then(|t| t.strip_prefix("https://")) else {
                return Invalid;
            };
            let url = url.strip_suffix("{?dns}").unwrap_or(url);
            let Some((host, path)) = url.split_once('/') else {
                return Invalid;
            };
            // Deliberately narrow subset of templates. Never contact the configured host.
            if path.is_empty()
                || host.len() > 253
                || host.split('.').any(|label| {
                    label.is_empty()
                        || label.len() > 63
                        || label.starts_with('-')
                        || label.ends_with('-')
                        || !label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
                || !path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
            {
                Invalid
            } else {
                SecureTemplate
            }
        }
        _ => Invalid,
    }
}

/// Strict comparison for the private guard.test fixture with one zero-TTL
/// A record. This is a negative check, never authentication or a DNS grant.
/// This byte comparison accepts identical replays. Use [tunnel::Pending]
/// for tunnel marker correlation and check process ownership separately.
pub fn marker_matches(id: u16, expected: [u8; 4], packet: &[u8]) -> bool {
    const BODY:&[u8]=b"\x81\x80\0\x01\0\x01\0\0\0\0\x05guard\x04test\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04";
    packet.len() == BODY.len() + 6
        && packet.starts_with(&id.to_be_bytes())
        && &packet[2..2 + BODY.len()] == BODY
        && packet.ends_with(&expected)
}
