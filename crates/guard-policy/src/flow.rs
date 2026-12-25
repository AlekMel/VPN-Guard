// SPDX-License-Identifier: GPL-3.0-only
//! Only preclassified external flows. No automatic class changes.
use crate::transition::{Control, Fault, ProcessKey, Processes, ProofWindow};
use core::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageKey<'a> {
    pub path: &'a str,
    pub volume: u64,
    pub file: u128,
    pub sha256: [u8; 32],
    /// Full SHA-256 of the approved Authenticode leaf certificate DER.
    pub publisher: [u8; 32],
    pub signed: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal<'a> {
    pub sid: &'a [u8],
    pub service: Option<u64>,
    pub session: u32,
    pub isolation: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity<'a> {
    pub process: ProcessKey,
    pub image: ImageKey<'a>,
    pub principal: Principal<'a>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Physical,
    Tunnel,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkKey {
    pub device: u128,
    pub luid: u64,
    pub compartment: u32,
    pub index: u32,
    pub address: IpAddr,
    pub prefix: u8,
    pub scope: u32,
    pub network: u64,
    pub role: Role,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub ip: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowProof<'a> {
    pub window: ProofWindow,
    pub owner: Identity<'a>,
    pub link: LinkKey,
    pub endpoint: u64,
    pub source_port: u16,
    pub peer: Peer,
    pub outbound: bool,
    pub class: Class,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Direct,
    Transport,
    Tunnel,
    Link,
}
#[derive(Debug, Clone, Copy)]
pub struct AppGrant<'a> {
    pub rule: u64,
    pub owner: Identity<'a>,
    pub links: &'a [LinkKey],
    pub dns_profile: u64,
    pub autonomous: bool,
    pub window: ProofWindow,
    pub ipv4: bool,
    pub ipv6: bool,
}
#[derive(Debug, Clone, Copy)]
pub struct TransportGrant<'a> {
    pub owner: Identity<'a>,
    pub link: LinkKey,
    pub peer: Peer,
    pub window: ProofWindow,
}
#[derive(Debug, Clone, Copy)]
pub struct LinkGrant<'a> {
    pub owner: Identity<'a>,
    pub link: LinkKey,
    pub window: ProofWindow,
    pub server: Option<Ipv4Addr>,
}
#[derive(Debug, Clone, Copy)]
pub enum Grant<'a> {
    Direct(AppGrant<'a>),
    Transport(TransportGrant<'a>),
    Link(LinkGrant<'a>),
    Tunnel {
        owner: Identity<'a>,
        link: LinkKey,
        window: ProofWindow,
    },
}

pub struct Observation<'a> {
    pub flow: FlowProof<'a>,
    pub dns_profile: Option<u64>,
    pub public_destination: bool,
    pub dhcp_request_verified: bool,
    pub unambiguous: bool,
}
impl Control {
    /// The caller supplies exactly one active grant after block/quarantine checks.
    /// Both first transmission and retransmissions must pass this comparison.
    pub fn authorize<const N: usize>(
        &self,
        now: u64,
        table: &Processes<N>,
        grant: Grant<'_>,
        stored: FlowProof<'_>,
        event: Observation<'_>,
    ) -> Result<Class, Fault> {
        let f = event.flow;
        self.check(f.window, now)?;
        let (owner, w, class) = match grant {
            Grant::Direct(g) => (g.owner, g.window, Class::Direct),
            Grant::Transport(g) => (g.owner, g.window, Class::Transport),
            Grant::Link(g) => (g.owner, g.window, Class::Link),
            Grant::Tunnel { owner, window, .. } => (owner, window, Class::Tunnel),
        };
        if f.window != w {
            return Err(Fault::Stale);
        }
        if !self.same_boot(owner.process)
            || !table.contains(owner.process)
            || owner != f.owner
            || !owner.image.signed
            || owner.image.file == 0
            || owner.image.volume == 0
            || owner.image.publisher == [0; 32]
            || owner.image.sha256 == [0; 32]
            || owner.image.path.is_empty()
            || owner.principal.sid.is_empty()
        {
            return Err(Fault::Owner);
        }
        let l = f.link;
        let v4 = l.address.is_ipv4();
        if l.network != self.epoch().network
            || l.device == 0
            || l.luid == 0
            || l.index == 0
            || l.compartment == 0
            || l.prefix > if v4 { 32 } else { 128 }
            || v4 != f.peer.ip.is_ipv4()
            || l.address.is_loopback()
            || l.address.is_multicast()
            || (!matches!(grant, Grant::Link(_)) && l.address.is_unspecified())
            || (v4 && l.scope != 0)
        {
            return Err(Fault::Link);
        }
        if f != stored
            || !event.unambiguous
            || f.class != class
            || f.endpoint == 0
            || f.source_port == 0
            || f.peer.port == 0
            || !f.outbound
            || f.peer.ip.is_loopback()
            || f.peer.ip.is_unspecified()
            || f.peer.ip.is_multicast()
        {
            return Err(Fault::Endpoint);
        }
        match grant {
            Grant::Direct(g) => {
                if !event.public_destination
                    || g.rule == 0
                    || l.role != Role::Physical
                    || !g.links.contains(&l)
                    || !(if v4 { g.ipv4 } else { g.ipv6 })
                {
                    return Err(Fault::Link);
                }
                if !self.ready() && !g.autonomous {
                    return Err(Fault::VpnDown);
                }
                if g.dns_profile == 0 || event.dns_profile != Some(g.dns_profile) {
                    return Err(Fault::Dns);
                }
            }
            Grant::Tunnel { link, .. } => {
                if !self.ready() {
                    return Err(Fault::VpnDown);
                }
                if l.role != Role::Tunnel || l != link {
                    return Err(Fault::Link);
                }
            }
            Grant::Transport(g) => {
                if l.role != Role::Physical || g.link != l {
                    return Err(Fault::Link);
                }
                if !event.public_destination || g.peer != f.peer {
                    return Err(Fault::Endpoint);
                }
            }
            Grant::Link(g) => {
                if l.role != Role::Physical || g.link != l {
                    return Err(Fault::Link);
                }
                // Only DHCPv4 discovery/request and renewal. No blanket local-network grant.
                let Some(service) = owner.principal.service else {
                    return Err(Fault::Owner);
                };
                let target = match g.server {
                    Some(ip) if !ip.is_broadcast() && !l.address.is_unspecified() => ip,
                    None if l.address.is_unspecified() => Ipv4Addr::BROADCAST,
                    _ => return Err(Fault::Endpoint),
                };
                if service == 0
                    || !event.dhcp_request_verified
                    || f.source_port != 68
                    || f.peer
                        != (Peer {
                            ip: IpAddr::V4(target),
                            port: 67,
                            protocol: Protocol::Udp,
                        })
                {
                    return Err(Fault::Endpoint);
                }
            }
        }
        Ok(class)
    }
}
