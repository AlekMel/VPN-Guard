// SPDX-License-Identifier: GPL-3.0-only
//! Two-family, single-process authorization below a permanent deny barrier.
//! Only the per-packet result can authorize traffic. Publishing a plan never
//! opens a route and must never install a standalone WFP PERMIT.
use super::{Evidence, Profile, Reason, Tun, assess};
use guard_policy::{
    flow::{Class, FlowProof, Grant, Identity, Observation, TransportGrant},
    transition::{Control, Fault, Processes},
};

/// Trusted policy plus an independently authenticated carrier flow.
/// Both source addresses belong to the same interface and generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan<'a> {
    pub rule: u64,
    pub owner: Identity<'a>,
    pub carrier: FlowProof<'a>,
    pub tun: [Tun<'a>; 2],
    pub dns_profile: u64,
    /// Fingerprint of the qualified resolver set, policy and observed path.
    pub dns_digest: [u8; 32],
}
pub struct Sample<'a> {
    pub paths: [Evidence<'a>; 2],
    pub dns_digest: [u8; 32],
    pub exclusive_dns: bool,
}
pub trait Catalog {
    fn check(&mut self, now: u64, c: &Control, plan: &Plan<'_>) -> Result<(), Reason>;
}
/// A device session owns staged metadata. Crash/expiry must deny in the
/// driver even without close(). None means unknown, Some(None) means empty.
pub trait Device<'a> {
    fn now(&self) -> u64;
    fn revoke(&mut self) -> bool;
    /// The catalog and both DNS paths were checked at this tick. Reject
    /// elapsed validation before sending either Prepare or Commit.
    fn stage(&mut self, plan: Plan<'a>, checked_at: u64) -> bool;
    fn commit(&mut self) -> bool;
    fn inspect(&mut self) -> Option<Option<Plan<'a>>>;
}
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Closed,
    Trust(Reason),
    Apply,
    Uncertain,
    Packet(Fault),
}

pub struct Gate<'d, 'a, B: Device<'a>> {
    driver: &'d mut B,
    active: Option<Plan<'a>>,
    last: u64,
    until: u64,
    observed: [u64; 2],
    expires: [u64; 2],
    poisoned: bool,
}
impl<'d, 'a, B: Device<'a>> Gate<'d, 'a, B> {
    pub fn new(driver: &'d mut B) -> Self {
        Self {
            driver,
            active: None,
            last: 0,
            until: 0,
            observed: [0; 2],
            expires: [0; 2],
            poisoned: false,
        }
    }
    fn clear(&mut self) -> Result<(), Failure> {
        self.active = None;
        let ack = self.driver.revoke();
        if !ack || self.driver.inspect() != Some(None) {
            self.poisoned = true;
            return Err(Failure::Uncertain);
        }
        Ok(())
    }
    /// Stop, interface loss and service restart invalidate the whole lease.
    pub fn close(&mut self, c: &mut Control) -> Result<(), Failure> {
        c.cancel();
        self.clear()
    }
    fn fail<T>(&mut self, c: &mut Control, err: Failure) -> Result<T, Failure> {
        self.close(c)?;
        Err(err)
    }
    fn validate<const N: usize>(
        &mut self,
        m: &mut impl Catalog,
        c: &Control,
        live: &Processes<N>,
        plan: Plan<'a>,
        sample: Sample<'_>,
    ) -> Result<(), Reason> {
        let now = self.driver.now();
        if now < self.last || (self.active.is_some() && now >= self.until) {
            return Err(Reason::Stale);
        }
        self.last = now;
        m.check(now, c, &plan)?;
        // The catalog has its own lease. A result for an earlier tick
        // cannot establish that the catalog is still active at completion.
        if self.driver.now() != now {
            return Err(Reason::Stale);
        }
        let p = plan.owner;
        let f = plan.carrier;
        let [v4, v6] = plan.tun;
        let (a, b) = (v4.link, v6.link);
        if !a.address.is_ipv4()
            || !b.address.is_ipv6()
            || a.scope != 0
            || b.scope != 0
            || matches!(b.address,core::net::IpAddr::V6(v) if v.to_ipv4_mapped().is_some()||v.is_unicast_link_local())
            || a.device != b.device
            || a.index != b.index
            || a.luid != b.luid
            || a.compartment != b.compartment
            || v4.driver_digest != v6.driver_digest
            || v4.creator != v6.creator
        {
            return Err(Reason::UnapprovedTun);
        }
        if plan.rule == 0
            || !live.contains(p.process)
            || p.process.boot != f.owner.process.boot
            || p.process == f.owner.process
            || p.process == v4.creator.process
            || p.principal.sid.is_empty()
            || !p.image.signed
            || p.image.path.is_empty()
            || p.image.file == 0
            || p.image.volume == 0
            || p.image.publisher == [0; 32]
            || p.image.sha256 == [0; 32]
        {
            return Err(Reason::Application(Fault::Owner));
        }
        if plan.dns_profile == 0
            || plan.dns_digest == [0; 32]
            || sample.dns_digest != plan.dns_digest
            || !sample.exclusive_dns
        {
            return Err(Reason::Dns);
        }
        if self.active.is_some() {
            c.check_claim(f.window, now)
        } else {
            c.check_tunnel(f.window, now)
        }
        .map_err(Reason::Application)?;
        let observed = sample.paths.each_ref().map(|p| p.observed_at);
        let expires = sample.paths.each_ref().map(|p| p.valid_until);
        // Replaying the same observation must never extend its lifetime.
        if self.active.is_some()
            && (0..2).any(|i| {
                observed[i] < self.observed[i]
                    || (observed[i] == self.observed[i] && expires[i] > self.expires[i])
            })
        {
            return Err(Reason::Stale);
        }
        self.observed = observed;
        self.expires = expires;
        self.until = sample.paths[0].valid_until.min(sample.paths[1].valid_until);
        for (tun, e) in plan.tun.into_iter().zip(sample.paths) {
            let transport = TransportGrant {
                owner: f.owner,
                window: f.window,
                link: f.link,
                peer: f.peer,
            };
            let pair = (tun.creator != f.owner).then_some((tun.creator, f.owner));
            assess(
                now,
                c,
                live,
                Profile {
                    transport,
                    tun,
                    pair,
                },
                f,
                e,
            )?;
        }
        Ok(())
    }
    pub fn install<const N: usize>(
        &mut self,
        m: &mut impl Catalog,
        c: &mut Control,
        live: &Processes<N>,
        plan: Plan<'a>,
        sample: Sample<'_>,
    ) -> Result<(), Failure> {
        if self.poisoned {
            return Err(Failure::Uncertain);
        }
        if self.active.is_some() {
            return self.fail(c, Failure::Closed);
        }
        if let Err(e) = self.clear() {
            c.cancel();
            return Err(e);
        }
        if let Err(e) = self.validate(m, c, live, plan, sample) {
            return self.fail(c, Failure::Trust(e));
        }
        if let Err(e) = c.claim_tunnel(plan.carrier.window, self.last) {
            return self.fail(c, Failure::Trust(Reason::Application(e)));
        }
        if !self.driver.stage(plan, self.last) {
            return self.fail(c, Failure::Apply);
        }
        // The catalog has no independent validity interval. Never Commit
        // after a slow Prepare on the strength of the preceding tick.
        if self.driver.now() != self.last {
            return self.fail(c, Failure::Trust(Reason::Stale));
        }
        if !self.driver.commit() || self.driver.inspect() != Some(Some(plan)) {
            return self.fail(c, Failure::Apply);
        }
        let now = self.driver.now();
        if now < self.last
            || now >= self.until
            || c.check_claim(plan.carrier.window, now).is_err()
            || m.check(now, c, &plan).is_err()
            || self.driver.now() != now
        {
            return self.fail(c, Failure::Trust(Reason::Stale));
        }
        self.last = now;
        self.active = Some(plan);
        Ok(())
    }
    /// Revalidate both families even for a single-family flow.
    pub fn refresh<const N: usize>(
        &mut self,
        m: &mut impl Catalog,
        c: &mut Control,
        live: &Processes<N>,
        sample: Sample<'_>,
    ) -> Result<(), Failure> {
        let plan = self.active.ok_or(Failure::Closed)?;
        if self.driver.inspect() != Some(Some(plan)) {
            return self.fail(c, Failure::Apply);
        }
        if let Err(e) = self.validate(m, c, live, plan, sample) {
            return self.fail(c, Failure::Trust(e));
        }
        Ok(())
    }
    pub fn packet<const N: usize>(
        &mut self,
        m: &mut impl Catalog,
        c: &mut Control,
        live: &Processes<N>,
        sample: Sample<'_>,
        stored: FlowProof<'_>,
        packet: Observation<'_>,
    ) -> Result<Class, Failure> {
        self.refresh(m, c, live, sample)?;
        let plan = self.active.ok_or(Failure::Closed)?;
        if packet.dns_profile != Some(plan.dns_profile) {
            return Err(Failure::Packet(Fault::Dns));
        }
        let ip = packet.flow.peer.ip;
        if matches!(ip,core::net::IpAddr::V6(v) if v.to_ipv4_mapped().is_some()||v.is_unicast_link_local())
        {
            return Err(Failure::Packet(Fault::Endpoint));
        }
        let link = plan.tun[usize::from(ip.is_ipv6())].link;
        let grant = Grant::Tunnel {
            owner: plan.owner,
            link,
            window: plan.carrier.window,
        };
        c.authorize(self.last, live, grant, stored, packet)
            .map_err(Failure::Packet)
    }
}
impl<'a, B: Device<'a>> Drop for Gate<'_, 'a, B> {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}
