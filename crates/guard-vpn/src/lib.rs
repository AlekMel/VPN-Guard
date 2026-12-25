// SPDX-License-Identifier: GPL-3.0-only
//! Evaluate synthetic evidence. No subscriptions, interface names, probes or system calls.
#![no_std]
#![forbid(unsafe_code)]
use guard_policy::flow::{
    Class, FlowProof, Grant, Identity, LinkKey, Observation, Role, TransportGrant,
};
use guard_policy::transition::{Control, Fault, Processes, ProofWindow};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tun<'a> {
    pub link: LinkKey,
    pub driver_digest: [u8; 32],
    pub creator: Identity<'a>,
}
#[derive(Debug, Clone, Copy)]
pub struct Profile<'a> {
    pub transport: TransportGrant<'a>,
    pub tun: Tun<'a>,
    /// Required for a two-core topology. Only an authenticated local pair qualifies.
    pub pair: Option<(Identity<'a>, Identity<'a>)>,
}
pub struct Evidence<'a> {
    pub tun: Tun<'a>,
    pub pair: Option<(Identity<'a>, Identity<'a>)>,
    pub transport: Observation<'a>,
    pub route: Option<LinkKey>,
    pub probe: Option<LinkKey>,
    pub dns: Option<LinkKey>,
    pub barrier: bool,
    pub conflict: bool,
    /// Captured with route, probe and DNS results, independently of the current transport.
    pub window: ProofWindow,
    pub observed_at: u64,
    pub valid_until: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reason {
    Barrier,
    Conflict,
    Stale,
    UnapprovedTun,
    CorePair,
    WrongRoute,
    Unreachable,
    Dns,
    Transport(Fault),
    Application(Fault),
}

/// A result for the current observation only. The caller must revalidate every operation.
pub fn assess<const N: usize>(
    now: u64,
    c: &Control,
    table: &Processes<N>,
    p: Profile<'_>,
    stored: FlowProof<'_>,
    e: Evidence<'_>,
) -> Result<(), Reason> {
    if !e.barrier {
        return Err(Reason::Barrier);
    }
    if e.conflict {
        return Err(Reason::Conflict);
    }
    if now < e.observed_at || now >= e.valid_until {
        return Err(Reason::Stale);
    }
    let l = p.tun.link;
    if p.tun != e.tun
        || l.role != Role::Tunnel
        || l.network != c.epoch().network
        || p.tun.driver_digest == [0; 32]
        || l.device == 0
        || l.luid == 0
        || l.index == 0
        || l.compartment == 0
        || l.address.is_unspecified()
        || l.address.is_loopback()
        || l.address.is_multicast()
        || l.device == p.transport.link.device
        || l.luid == p.transport.link.luid
        || l.prefix > if l.address.is_ipv4() { 32 } else { 128 }
    {
        return Err(Reason::UnapprovedTun);
    }
    let creator = p.tun.creator;
    let owner = p.transport.owner;
    if !table.contains(creator.process)
        || creator.process.boot != owner.process.boot
        || !creator.image.signed
        || creator.image.file == 0
        || creator.image.volume == 0
        || creator.image.sha256 == [0; 32]
        || creator.principal.sid.is_empty()
        || creator.image.path.is_empty()
        || creator.image.publisher == [0; 32]
        || (creator.process == owner.process && creator != owner)
        || p.pair != e.pair
        || p.pair != (creator != owner).then_some((creator, owner))
    {
        return Err(Reason::CorePair);
    }
    let result = c
        .authorize(
            now,
            table,
            Grant::Transport(p.transport),
            stored,
            e.transport,
        )
        .map_err(Reason::Transport)?;
    if result != Class::Transport {
        return Err(Reason::Transport(Fault::Endpoint));
    }
    if e.window != p.transport.window || c.check(e.window, e.observed_at).is_err() {
        return Err(Reason::Stale);
    }
    if e.route != Some(l) {
        return Err(Reason::WrongRoute);
    }
    if e.probe != Some(l) {
        return Err(Reason::Unreachable);
    }
    if e.dns != Some(l) {
        return Err(Reason::Dns);
    }
    Ok(())
}
pub mod admission;
pub mod monitor;

/// Issued by a trusted coordinator for an identified live process. The
/// desktop policy and passive snapshots cannot construct this proof window.
#[derive(Clone, Copy)]
pub struct Application<'a> {
    pub rule: u64,
    pub owner: Identity<'a>,
    pub window: ProofWindow,
    pub link: LinkKey,
    pub dns_profile: u64,
}
pub struct ApplicationEvent<'a> {
    pub rule: Application<'a>,
    pub stored: FlowProof<'a>,
    pub packet: Observation<'a>,
    pub transport: FlowProof<'a>,
    pub evidence: Evidence<'a>,
}
/// Evaluate both the carrier and the application's packet on every use.
/// A failed carrier assessment invalidates the entire lease. A bad packet
/// only fails its own check and cannot be reclassified as physical traffic.
pub fn authorize_application<const N: usize>(
    now: u64,
    control: &mut Control,
    live: &Processes<N>,
    profile: Profile<'_>,
    event: ApplicationEvent<'_>,
) -> Result<Class, Reason> {
    if let Err(reason) = assess(now, control, live, profile, event.transport, event.evidence) {
        control.cancel();
        return Err(reason);
    }
    let rule = event.rule;
    if rule.rule == 0 || rule.window != profile.transport.window || rule.link != profile.tun.link {
        return Err(Reason::Stale);
    }
    if rule.dns_profile == 0 || event.packet.dns_profile != Some(rule.dns_profile) {
        return Err(Reason::Dns);
    }
    if rule.owner.process == profile.transport.owner.process
        || rule.owner.process == profile.tun.creator.process
    {
        return Err(Reason::Application(Fault::Owner));
    }
    control
        .authorize(
            now,
            live,
            Grant::Tunnel {
                owner: rule.owner,
                link: rule.link,
                window: rule.window,
            },
            event.stored,
            event.packet,
        )
        .map_err(Reason::Application)
}
