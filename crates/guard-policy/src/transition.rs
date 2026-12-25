// SPDX-License-Identifier: GPL-3.0-only
//! Trusted, synthetic inputs only. No clocks, devices, allocation or I/O.
use crate::{Denial, Epoch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Stale,
    Expired,
    Overflow,
    Closed,
    Full,
    Owner,
    Link,
    Dns,
    Endpoint,
    VpnDown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessKey {
    pub boot: u64,
    pub pid: u32,
    pub birth: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofWindow {
    boot: u64,
    session: u64,
    epoch: Epoch,
    generation: u64,
    issued: u64,
    deadline: u64,
}

impl ProofWindow {
    /// Correlation only. The live Control still has to check boot, generation
    /// and ownership of the tunnel claim before each authorization.
    pub fn matches_device(self, session: u64, network: u64, revision: u64, now: u64) -> bool {
        self.session == session
            && self.epoch.network == network
            && self.epoch.policy == revision
            && self.issued <= now
            && now < self.deadline
    }

    pub fn covers_lease(self, now: u64, deadline: u64) -> bool {
        self.issued <= now && now < deadline && deadline <= self.deadline
    }
}

pub struct Processes<const N: usize> {
    live: [Option<ProcessKey>; N],
    last_birth: u64,
}
impl<const N: usize> Default for Processes<N> {
    fn default() -> Self {
        Self {
            live: [None; N],
            last_birth: 0,
        }
    }
}
impl<const N: usize> Processes<N> {
    /// Ordered, unique creation sequence from one boot. Rebuild on event loss.
    pub fn add(&mut self, key: ProcessKey) -> Result<(), Fault> {
        if key.pid == 0 || key.boot == 0 || key.birth <= self.last_birth {
            return Err(Fault::Owner);
        }
        let i = self
            .live
            .iter()
            .position(|k| k.is_some_and(|x| x.pid == key.pid))
            .or_else(|| self.live.iter().position(Option::is_none))
            .ok_or(Fault::Full)?;
        self.live[i] = Some(key);
        self.last_birth = key.birth;
        Ok(())
    }
    pub fn exit(&mut self, key: ProcessKey) -> bool {
        if let Some(slot) = self.live.iter_mut().find(|k| **k == Some(key)) {
            *slot = None;
            true
        } else {
            false
        }
    }
    pub fn contains(&self, key: ProcessKey) -> bool {
        self.live.contains(&Some(key))
    }
}

pub struct Diagnostics<const N: usize> {
    entries: [Option<Denial>; N],
    pub lost: u64,
}
impl<const N: usize> Default for Diagnostics<N> {
    fn default() -> Self {
        Self {
            entries: [None; N],
            lost: 0,
        }
    }
}
impl<const N: usize> Diagnostics<N> {
    pub fn record(&mut self, d: Denial) {
        if let Some(slot) = self.entries.iter_mut().find(|v| v.is_none()) {
            *slot = Some(d)
        } else {
            self.lost = self.lost.saturating_add(1)
        }
    }
    pub fn pop(&mut self) -> Option<Denial> {
        let d = self.entries.first_mut()?.take();
        self.entries.rotate_left(1);
        d
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Verified,
    Journaled,
    Drained,
    Prepared,
    FiltersChecked,
    RevisionChecked,
    Persisted,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    WriteIntent,
    BlockAndRevoke,
    Prepare,
    CommitFilters,
    CommitRevision,
    Save,
    Revalidate,
}
pub const STEPS: [(Step, Effect); 7] = [
    (Step::Verified, Effect::WriteIntent),
    (Step::Journaled, Effect::BlockAndRevoke),
    (Step::Drained, Effect::Prepare),
    (Step::Prepared, Effect::CommitFilters),
    (Step::FiltersChecked, Effect::CommitRevision),
    (Step::RevisionChecked, Effect::Save),
    (Step::Persisted, Effect::Revalidate),
];

/// Echo the original key on completion. Never obtain a replacement for a late reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationKey {
    boot: u64,
    session: u64,
    generation: u64,
    lease_deadline: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Control {
    boot: u64,
    session: u64,
    epoch: Epoch,
    generation: u64,
    now: u64,
    deadline: u64,
    tunnel: bool,
    claimed: Option<u64>,
    locked: bool,
    tx_deadline: u64,
    phase: usize,
    pending: Option<(u64, u64, u64)>,
    exhausted: bool,
}
impl Control {
    pub fn new(boot: u64, session: u64, epoch: Epoch) -> Self {
        Self {
            boot,
            session,
            epoch,
            generation: 0,
            now: 0,
            deadline: 0,
            tunnel: false,
            claimed: None,
            locked: false,
            tx_deadline: 0,
            phase: 0,
            pending: None,
            exhausted: false,
        }
    }
    pub(crate) fn same_boot(&self, p: ProcessKey) -> bool {
        p.boot == self.boot
    }
    /// One installation per authenticated generation. A dropped or failed
    /// device session cannot be rebuilt from the same observation.
    pub fn claim_tunnel(&mut self, window: ProofWindow, now: u64) -> Result<(), Fault> {
        self.check_tunnel(window, now)?;
        if self.claimed == Some(self.generation) {
            return Err(Fault::Stale);
        }
        self.claimed = Some(self.generation);
        Ok(())
    }
    /// A snapshot taken before installation cannot maintain an active plan.
    pub fn check_claim(&self, window: ProofWindow, now: u64) -> Result<(), Fault> {
        self.check_tunnel(window, now)?;
        if self.claimed != Some(self.generation) {
            return Err(Fault::Stale);
        }
        Ok(())
    }
    pub fn check_tunnel(&self, window: ProofWindow, now: u64) -> Result<(), Fault> {
        self.check(window, now)?;
        if !self.ready() {
            return Err(Fault::VpnDown);
        }
        Ok(())
    }
    pub(crate) fn ready(&self) -> bool {
        self.tunnel
    }
    pub fn phase(&self) -> usize {
        self.phase
    }
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }
    /// Correlation with the separately authenticated coordinator session.
    pub fn session(&self) -> u64 {
        self.session
    }
    /// Local serial within this boot and service session. Never an authorization.
    pub fn generation(&self) -> u64 {
        self.generation
    }
    fn bump(&mut self) -> Result<(), Fault> {
        match self.generation.checked_add(1) {
            Some(g) => {
                self.generation = g;
                Ok(())
            }
            None => {
                self.exhausted = true;
                Err(Fault::Overflow)
            }
        }
    }
    fn close(&mut self) {
        self.tunnel = false;
        self.deadline = 0;
    }
    pub fn cancel(&mut self) {
        self.close();
        self.phase = 0;
        self.pending = None;
    }
    pub fn lockdown(&mut self) {
        self.cancel();
        self.locked = true
    }
    /// A separately authenticated local administrator may request revalidation.
    pub fn admin_release(&mut self) {
        self.cancel();
        self.locked = false
    }
    pub fn restart(&mut self, session: u64) {
        self.cancel();
        if session <= self.session {
            self.exhausted = true
        }
        self.session = session;
    }
    pub fn network_change(&mut self) -> Result<(), Fault> {
        self.cancel();
        let Some(n) = self.epoch.network.checked_add(1) else {
            self.exhausted = true;
            return Err(Fault::Overflow);
        };
        self.epoch.network = n;
        Ok(())
    }
    /// Requires fresh trusted baseline and identity checks, even after expiry.
    pub fn establish(&mut self, now: u64, deadline: u64, tunnel: bool) -> Result<(), Fault> {
        self.close();
        if self.locked
            || self.exhausted
            || self.pending.is_some()
            || [
                self.boot,
                self.session,
                self.epoch.network,
                self.epoch.policy,
            ]
            .contains(&0)
        {
            return Err(Fault::Closed);
        }
        if now < self.now || now >= deadline {
            return Err(Fault::Expired);
        }
        self.bump()?;
        self.phase = 0;
        self.now = now;
        self.deadline = deadline;
        self.tunnel = tunnel;
        Ok(())
    }
    fn key(&self, lease_deadline: u64) -> OperationKey {
        OperationKey {
            boot: self.boot,
            session: self.session,
            generation: self.generation,
            lease_deadline,
        }
    }

    /// Capture before sending work. A transaction retains this key through all seven steps.
    pub fn operation(&self, now: u64) -> Result<OperationKey, Fault> {
        self.window(now, self.deadline)?;
        Ok(self.key(self.deadline))
    }

    pub fn renew(&mut self, key: OperationKey, now: u64, deadline: u64) -> Result<(), Fault> {
        if key != self.key(self.deadline) {
            self.cancel();
            return Err(Fault::Stale);
        }
        if now < self.now
            || now >= self.deadline
            || deadline <= self.deadline
            || self.pending.is_some()
        {
            self.cancel();
            return Err(Fault::Expired);
        }
        self.deadline = deadline;
        self.now = now;
        Ok(())
    }
    pub fn window(&self, now: u64, deadline: u64) -> Result<ProofWindow, Fault> {
        if self.pending.is_some() || self.exhausted || self.deadline == 0 {
            return Err(Fault::Closed);
        }
        if deadline > self.deadline || now >= deadline || now < self.now {
            return Err(Fault::Expired);
        }
        Ok(ProofWindow {
            boot: self.boot,
            session: self.session,
            epoch: self.epoch,
            generation: self.generation,
            issued: now,
            deadline,
        })
    }
    pub fn check(&self, w: ProofWindow, now: u64) -> Result<(), Fault> {
        if (w.boot, w.session, w.epoch, w.generation)
            != (self.boot, self.session, self.epoch, self.generation)
        {
            return Err(Fault::Stale);
        }
        if self.exhausted || self.deadline == 0 {
            return Err(Fault::Closed);
        }
        if now < w.issued || now < self.now || now >= w.deadline || now >= self.deadline {
            return Err(Fault::Expired);
        }
        Ok(())
    }

    /// Events acknowledge completed work. Effects are obligations for the next step.
    pub fn advance(
        &mut self,
        key: OperationKey,
        step: Step,
        expected: u64,
        network: u64,
        next: u64,
        now: u64,
    ) -> Result<Effect, Fault> {
        let tx = (expected, network, next);
        let bound = if self.phase == 0 {
            self.deadline
        } else {
            self.tx_deadline
        };
        if key != self.key(bound)
            || STEPS.get(self.phase).map(|p| p.0) != Some(step)
            || self.exhausted
            || network != self.epoch.network
            || expected >= next
            || now < self.now
            || (self.phase == 0 && (expected != self.epoch.policy || now >= self.deadline))
            || (self.phase != 0 && self.pending != Some(tx))
            || (self.phase != 0 && now >= self.tx_deadline)
        {
            self.cancel();
            return Err(Fault::Stale);
        }
        self.now = now;
        if self.phase == 0 {
            self.tx_deadline = self.deadline
        }
        self.pending = Some(tx);
        let effect = STEPS[self.phase].1;
        self.phase += 1;
        if step == Step::Journaled {
            self.close()
        }
        if step == Step::RevisionChecked {
            self.epoch.policy = next
        }
        if step == Step::Persisted {
            self.pending = None
        }
        Ok(effect)
    }
}
