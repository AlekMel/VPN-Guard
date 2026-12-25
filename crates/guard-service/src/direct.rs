// SPDX-License-Identifier: GPL-3.0-only
//! Pure service-side check for a trusted per-profile grant and an observed packet.
//! The catalog narrows the grant. It cannot itself establish a process, DNS or link.
use super::Model;
use guard_driver_api::{FlowClass, sha256};
use guard_policy::{
    flow::{AppGrant, Class, FlowProof, Grant, Observation},
    transition::{Control, Fault, Processes},
};

/// One slot per committed app. Losing DNS invalidates both families until
/// a new trusted generation, even when an older success arrives afterwards.
#[derive(Clone, Copy, Default)]
pub(super) struct DnsState {
    generation: u64,
    revoked: bool,
    paths: [Option<guard_dns::Evidence>; 2],
}

impl DnsState {
    fn accept(&mut self, now: u64, dns: guard_dns::Evidence) -> bool {
        // IPv4 and IPv6 can have different addresses, but must describe
        // the same live process, resolver policy and adapter instance.
        for old in self.paths.iter().flatten() {
            if old.current != dns.current
                || old.process != dns.process
                || old.link.luid != dns.link.luid
                || old.link.index != dns.link.index
                || old.link.compartment != dns.link.compartment
                || now >= old.valid_until.min(old.audit.valid_until)
            {
                return false;
            }
        }
        let path = &mut self.paths[usize::from(dns.link.address.is_ipv6())];
        if path.is_some_and(|old| {
            old.link != dns.link
                || dns.observed_at < old.observed_at
                || (dns.observed_at == old.observed_at
                    && (dns.valid_until > old.valid_until
                        || dns.audit.valid_until > old.audit.valid_until
                        || dns.audit.report != old.audit.report))
        }) {
            return false;
        }
        *path = Some(dns);
        true
    }
}

pub struct DirectEvent<'a> {
    pub packet: Observation<'a>,
    pub dns: Option<guard_dns::Evidence>,
}

impl Model {
    /// Coordinator-only simulation. The grant must come from an independent
    /// profile authority. ABI v1 does not encode per-app DNS or link ownership.
    pub fn authorize_direct<const N: usize>(
        &mut self,
        now: u64,
        control: &Control,
        live: &Processes<N>,
        grant: AppGrant<'_>,
        stored: FlowProof<'_>,
        event: DirectEvent<'_>,
    ) -> Result<Class, Fault> {
        self.check_flow(now, control)?;
        let sid = sha256(grant.owner.principal.sid);
        let mut apps = self
            .records
            .apps
            .iter()
            .enumerate()
            .filter(|(_, a)| a.image_hash == grant.owner.image.sha256 && a.sid_hash == sid);
        let (index, app) = apps.next().ok_or(Fault::Owner)?;
        if apps.next().is_some()
            || app.class != FlowClass::Direct
            || (grant.autonomous && !app.autonomy)
        {
            return Err(Fault::Owner);
        }
        control.check(grant.window, now)?;
        let state = self.direct_dns.get_mut(index).ok_or(Fault::Closed)?;
        let generation = control.generation();
        if generation < state.generation {
            return Err(Fault::Stale);
        }
        if generation > state.generation {
            *state = DnsState {
                generation,
                ..Default::default()
            };
        }
        // Latch every failed link or resolver check before returning.
        let was_revoked = core::mem::replace(&mut state.revoked, true);
        let link = event.packet.flow.link;
        let family = if link.address.is_ipv4() { 4 } else { 6 };
        // LinkKey.device is the little-endian integer of the ABI GUID bytes.
        let matches = self
            .records
            .links
            .iter()
            .filter(|l| l.interface_guid == link.device.to_le_bytes() && l.family == family)
            .count();
        if matches != 1 {
            return Err(Fault::Link);
        }
        let dns = event.dns.ok_or(Fault::Dns)?;
        if was_revoked
            || dns.audit.check(now, dns.current, dns.kind).is_err()
            || dns.observed_at > now
            || now >= dns.valid_until
            || dns.window != grant.window
            || control.check(dns.window, dns.observed_at).is_err()
            || dns.process != grant.owner.process
            || dns.link != link
            || dns.current.adapter != link.device
            || dns.current.profile != grant.dns_profile
            || dns.current.sid != sid
            || dns.current.network_image != app.image_hash
            || !state.accept(now, dns)
        {
            return Err(Fault::Dns);
        }
        let result = control.authorize(now, live, Grant::Direct(grant), stored, event.packet);
        state.revoked = matches!(result, Err(Fault::Dns | Fault::Link | Fault::Owner));
        result
    }
}
