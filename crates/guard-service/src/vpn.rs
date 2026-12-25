// SPDX-License-Identifier: GPL-3.0-only
//! A committed service catalog narrows separately authenticated VPN evidence.
use super::Model;
use core::net::IpAddr;
use guard_driver_api::{EndpointRecord, FlowClass, sha256};
use guard_policy::{
    flow::{Class, Protocol},
    transition::{Control, Fault, Processes},
};
use guard_vpn::{ApplicationEvent, Profile, Reason};

impl Model {
    /// Single-flow evidence evaluation only. Final admission requires the dual-stack Gate.
    pub fn authorize_vpn<const N: usize>(
        &mut self,
        now: u64,
        c: &mut Control,
        live: &Processes<N>,
        profile: Profile<'_>,
        event: ApplicationEvent<'_>,
    ) -> Result<Class, Reason> {
        self.check_flow(now, c).map_err(Reason::Application)?;
        self.catalog_entry(event.rule.owner, profile.tun.link, profile.transport.peer)?;
        guard_vpn::authorize_application(now, c, live, profile, event)
    }
    fn catalog_entry(
        &self,
        owner: guard_policy::flow::Identity<'_>,
        link: guard_policy::flow::LinkKey,
        peer: guard_policy::flow::Peer,
    ) -> Result<(), Reason> {
        let sid = sha256(owner.principal.sid);
        let mut apps = self
            .records
            .apps
            .iter()
            .filter(|a| a.image_hash == owner.image.sha256 && a.sid_hash == sid);
        if !apps
            .next()
            .is_some_and(|a| a.class == FlowClass::VpnOnly && !a.autonomy)
            || apps.next().is_some()
        {
            return Err(Reason::Application(Fault::Owner));
        }

        let family = if link.address.is_ipv4() { 4 } else { 6 };
        if self
            .records
            .links
            .iter()
            .filter(|l| l.interface_guid == link.device.to_le_bytes() && l.family == family)
            .count()
            != 1
        {
            return Err(Reason::UnapprovedTun);
        }

        let (family, address) = match peer.ip {
            IpAddr::V4(v) => (4, v.to_ipv6_mapped().octets()),
            IpAddr::V6(v) if v.to_ipv4_mapped().is_none() => (6, v.octets()),
            _ => return Err(Reason::Transport(Fault::Endpoint)),
        };
        let endpoint = EndpointRecord {
            family,
            address,
            port: peer.port,
            protocol: match peer.protocol {
                Protocol::Tcp => 6,
                Protocol::Udp => 17,
            },
        };
        if self
            .records
            .endpoints
            .iter()
            .filter(|e| **e == endpoint)
            .count()
            != 1
        {
            return Err(Reason::Transport(Fault::Endpoint));
        }
        Ok(())
    }
}
impl guard_vpn::admission::Catalog for Model {
    fn check(
        &mut self,
        now: u64,
        c: &Control,
        plan: &guard_vpn::admission::Plan<'_>,
    ) -> Result<(), Reason> {
        self.check_flow(now, c).map_err(Reason::Application)?;
        for tun in plan.tun {
            self.catalog_entry(plan.owner, tun.link, plan.carrier.peer)?;
        }
        Ok(())
    }
}
