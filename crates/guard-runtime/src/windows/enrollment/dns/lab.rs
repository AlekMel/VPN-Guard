// SPDX-License-Identifier: GPL-3.0-only
//! Explicit lab build configuration. Trusted identity, links, approval and
//! deadlines come only from the live service and the inspected device plan.
use super::{
    AccessMode, Arc, Control, IpAddr, LabProfile, LinkKey, Mutex, Ordering, ProofWindow, STOP,
    Source, State, kext, watch,
};
use crate::{approval::Phase, device::Binding};
use std::{net::Ipv4Addr, sync::Weak};
#[cfg(test)]
mod tests;

struct Config {
    fingerprint: [u8; 32],
    sequence: u64,
    resolver: IpAddr,
    answer: Ipv4Addr,
}

// The owner holds the mutex across Gate installation, refresh and revoke.
// Never retain a copy of Control in this slot or wait for its owner.
pub(in crate::windows::enrollment) struct Lease {
    pub(in crate::windows::enrollment) owner: Weak<Mutex<Control>>,
    pub(in crate::windows::enrollment) binding: Binding,
    pub(in crate::windows::enrollment) window: ProofWindow,
    pub(in crate::windows::enrollment) deadline: u64,
    pub(in crate::windows::enrollment) tunnel: [LinkKey; 2],
    pub(in crate::windows::enrollment) epoch: u64,
}
impl Config {
    fn parse(raw: &str) -> Option<Self> {
        let mut fields = raw.split('|');
        if fields.next()? != "v1" {
            return None;
        }
        let hex = fields.next()?;
        if hex.len() != 64 || !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let mut fingerprint = [0; 32];
        for (i, b) in fingerprint.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        }
        let seq = fields.next()?;
        let sequence = seq.parse::<u64>().ok()?;
        let resolver = fields.next()?.parse::<IpAddr>().ok()?;
        let answer = fields.next()?.parse::<Ipv4Addr>().ok()?;
        if fields.next().is_some()
            || fingerprint == [0; 32]
            || sequence == 0
            || sequence.to_string() != seq
            || resolver.is_unspecified()
            || resolver.is_multicast()
            || resolver.is_loopback()
            || answer.is_unspecified()
            || answer.is_multicast()
            || answer.is_broadcast()
            || answer.is_loopback()
        {
            return None;
        }
        Some(Self {
            fingerprint,
            sequence,
            resolver,
            answer,
        })
    }
    fn approved(&self, record: crate::approval::Record) -> bool {
        record.phase == Phase::Approved
            && record.profile == self.fingerprint
            && record.seq == self.sequence
    }
    fn resolve(&self, lease: &Lease, now: u64, epoch: u64) -> Option<(LabProfile, Control)> {
        let control = *lease.owner.upgrade()?.try_lock().ok()?;
        let b = lease.binding;
        if epoch != lease.epoch
            || !lease
                .window
                .matches_device(b.session, b.network, b.revision, now)
            || !lease.window.covers_lease(now, lease.deadline)
            || lease.tunnel.iter().any(|t| t.network != b.network)
            || control.check_claim(lease.window, now).is_err()
        {
            return None;
        }
        Some((
            LabProfile {
                fingerprint: self.fingerprint,
                sequence: self.sequence,
                generation: control.generation(),
                tunnel: lease.tunnel,
                resolver: self.resolver,
                answer: self.answer.octets(),
                deadline: lease.deadline,
            },
            control,
        ))
    }
}
pub(in crate::windows::enrollment) fn source(mode: AccessMode, state: &State) -> Option<Source> {
    if !cfg!(feature = "lab-dns") || !mode.global() {
        return None;
    }
    let config = Config::parse(option_env!("VG_LAB_DNS")?)?;
    let state = Arc::downgrade(state);
    Some(Arc::new(move || {
        if STOP.load(Ordering::Acquire) {
            return None;
        }
        let state = state.upgrade()?;
        let slot = state.lock().ok()?;
        let c = slot.as_ref()?;
        if !config.approved(c.record) || c.observation.is_none() {
            return None;
        }
        config.resolve(
            c.dns_lease.as_ref()?,
            kext::interrupt_seconds(),
            watch::epoch()?,
        )
    }))
}
