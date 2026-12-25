// SPDX-License-Identifier: GPL-3.0-only
//! Negative checks for a controlled DNS marker over a dual-stack tunnel.
//! Not a source of policy evidence, packet authorization or Direct DNS.
//! The observer supplies complete trusted snapshots and the original query
//! context. Never attach a delayed datagram to a new query by DNS ID alone.
use super::marker_matches;
use core::net::{IpAddr, SocketAddr};
use guard_policy::{
    flow::{LinkKey, Role},
    transition::{Control, ProofWindow},
};

/// One entry per configured resolver, including those with no known route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolverPath {
    pub server: SocketAddr,
    /// OS choice without specifying an interface.
    pub selected: Option<LinkKey>,
    /// Independent lookup constrained to the expected tunnel.
    pub bound: Option<LinkKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    /// Actual IPv4 and IPv6 tunnel paths, in that order.
    pub tunnel: [Option<LinkKey>; 2],
    pub resolvers: &'a [ResolverPath],
    pub alternate_dns: bool,
}

fn usable(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast() && !v.is_link_local(),
            IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
        }
}
impl Observation<'_> {
    /// Local configuration and route consistency only. No delivery evidence.
    pub fn matches(self, network: u64, peer: SocketAddr) -> bool {
        let [Some(a), Some(b)] = self.tunnel else {
            return false;
        };
        if self.alternate_dns
            || !a.address.is_ipv4()
            || !b.address.is_ipv6()
            || a.prefix > 32
            || b.prefix > 128
            || a.device == 0
            || a.luid == 0
            || a.index == 0
            || a.compartment == 0
            || (a.device, a.luid, a.index, a.compartment)
                != (b.device, b.luid, b.index, b.compartment)
            || [a, b].iter().any(|l| {
                l.network != network || l.role != Role::Tunnel || l.scope != 0 || !usable(l.address)
            })
        {
            return false;
        }
        // Both tunnel paths must survive. Do not invent a second DNS server
        // just because a single resolver can answer both A and AAAA.
        self.resolvers.iter().any(|r| r.server == peer) && self.resolvers.iter().all(|r| {
            let ip = r.server.ip();
            let expected = if ip.is_ipv4() { a } else { b };
            r.server.port() != 0
                && usable(ip)
                && !matches!(r.server, SocketAddr::V6(v) if v.scope_id() != 0 || v.flowinfo() != 0)
                && r.selected == Some(expected)
                && r.bound == Some(expected)
        })
    }
}

/// Retain with the original receive operation. This local context is not
/// part of the datagram and cannot authenticate a reused UDP socket.
pub struct Dispatch<'a>(Context<'a>);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Context<'a> {
    window: ProofWindow,
    snapshot: Observation<'a>,
    peer: SocketAddr,
    id: u16,
    answer: [u8; 4],
}

/// One outstanding private guard.test probe. Poll every change, including
/// gaps (None). A failed refresh permanently consumes the observation.
#[must_use]
pub struct Pending<'a> {
    last: u64,
    original: Option<Context<'a>>,
}
impl<'a> Pending<'a> {
    pub fn begin(
        control: &Control,
        now: u64,
        deadline: u64,
        sample: Observation<'a>,
        peer: SocketAddr,
        id: u16,
        answer: [u8; 4],
    ) -> Option<(Self, Dispatch<'a>)> {
        let window = control.window(now, deadline).ok()?;
        control.check_tunnel(window, now).ok()?;
        let context = Context {
            window,
            snapshot: sample,
            peer,
            id,
            answer,
        };
        sample.matches(control.epoch().network, peer).then_some((
            Self {
                last: now,
                original: Some(context),
            },
            Dispatch(context),
        ))
    }

    pub fn refresh(
        &mut self,
        control: &Control,
        now: u64,
        current: Option<Observation<'_>>,
    ) -> bool {
        let Some(original) = self.original else {
            return false;
        };
        if now < self.last
            || current != Some(original.snapshot)
            || control.check_tunnel(original.window, now).is_err()
        {
            self.original = None;
            return false;
        }
        self.last = now;
        true
    }

    /// Consume even on failure. Success indicates only a matching fixture.
    pub fn finish(
        mut self,
        control: &Control,
        now: u64,
        current: Option<Observation<'_>>,
        sent: Dispatch<'_>,
        source: SocketAddr,
        packet: &[u8],
    ) -> bool {
        self.refresh(control, now, current)
            && Some(sent.0) == self.original
            && source == sent.0.peer
            && marker_matches(sent.0.id, sent.0.answer, packet)
    }
}
