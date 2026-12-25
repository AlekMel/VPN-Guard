// SPDX-License-Identifier: GPL-3.0-only
//! Local inputs for the existing admission Plan, never packet evidence.
use super::{Active, Ordering, Plan, Profile, STOP, dns_policy, kext, watch};
use guard_policy::flow::{FlowProof, Identity};
use std::net::SocketAddr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::windows) enum Stop {
    NoApproval,
    ChangedApproval,
    NoManagedDns,
    MissingTcpObservation,
    MultipleApplications,
    ApplicationUnverified,
    NetworkChanged,
    StaleTcp,
    ResolverMismatch,
    IndependentEvidenceMissing,
    ReservationLost,
}

pub(in crate::windows) struct Input {
    pub profile: Profile,
    pub policy: dns_policy::Policy,
    pub local: SocketAddr,
    pub epoch: u64,
    pub session: [u8; 32],
    pub(super) until: u64,
}

impl Active {
    pub(super) fn plan_input(&self, policy: &dns_policy::State) -> Result<Input, Stop> {
        let state = self.0.lock().map_err(|_| Stop::ChangedApproval)?;
        let c = state.as_ref().ok_or(Stop::NoApproval)?;
        if c.session == [0; 32] || c.gate.is_some() || c.dns_salt != policy.salt {
            return Err(Stop::ChangedApproval);
        }
        let journal = c.current_journal().ok_or(Stop::ChangedApproval)?;
        let policy = policy
            .gate_policy(&journal, c.record, &c.profile)
            .ok_or(Stop::NoManagedDns)?;
        let observation = c.observation.as_ref().ok_or(Stop::MissingTcpObservation)?;
        let epoch = watch::epoch().ok_or(Stop::NetworkChanged)?;
        let (local, until) = observation.gate_input(policy, epoch)?;
        Ok(Input {
            profile: c.profile.clone(),
            policy,
            local,
            epoch,
            session: c.session,
            until,
        })
    }
}
impl Input {
    pub(in crate::windows) fn current(&self) -> Result<(), Stop> {
        if STOP.load(Ordering::Acquire) {
            return Err(Stop::ChangedApproval);
        }
        if watch::epoch() != Some(self.epoch) {
            return Err(Stop::NetworkChanged);
        }
        if kext::interrupt_seconds() >= self.until {
            return Err(Stop::StaleTcp);
        }
        Ok(())
    }

    pub(in crate::windows) fn matches_transport(&self, carrier: FlowProof<'_>) -> bool {
        carrier.outbound
            && carrier.class == guard_policy::flow::Class::Transport
            && carrier.endpoint != 0
            && self.local == SocketAddr::new(carrier.link.address, carrier.source_port)
            && self.profile.matches_carrier(carrier)
    }

    // Only the provider can supply the actual flow, principals and TUN
    // identities. Never derive endpoint IDs or process keys from a PID.
    pub(in crate::windows) fn assemble<'a>(
        &self,
        owner: Identity<'a>,
        carrier: FlowProof<'a>,
        tun: [guard_vpn::Tun<'a>; 2],
    ) -> Option<Plan<'a>> {
        let dns_policy::Policy::TunOnlyUdpTcp53 { number, .. } = self.policy;
        let plan = Plan {
            rule: self.profile.rule,
            owner,
            carrier,
            tun,
            dns_profile: number,
            dns_digest: self.profile.dns,
        };
        (self.current().is_ok()
            && self.local == SocketAddr::new(carrier.link.address, carrier.source_port)
            && carrier.outbound
            && self.profile.matches(plan))
        .then_some(plan)
    }
}

impl Active {
    // No extra storage I/O in the polling path. Revalidate the durable
    // approval, DNS binding and complete journal only for an authorized read.
    pub(in crate::windows) fn note_scope(
        &self,
        expected: Option<&crate::Journal>,
    ) -> Option<crate::windows::gate_note::Scope> {
        let state = self.0.try_lock().ok()?;
        let c = state.as_ref()?;
        if c.session == [0; 32] || c.gate.is_some() || STOP.load(Ordering::Acquire) {
            return None;
        }
        if let Some(j) = expected
            && &c.current_journal()? != j
        {
            return None;
        }
        Some(crate::windows::gate_note::Scope {
            owner: c.profile.user,
            profile: c.record.profile,
            path: crate::sha256(c.profile.app.path.to_ascii_lowercase().as_bytes()),
            session: c.session,
            epoch: watch::epoch()?,
        })
    }
}
