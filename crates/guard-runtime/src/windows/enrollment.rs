// SPDX-License-Identifier: GPL-3.0-only
//! Machine-only approval channel. Persistence is never sufficient for activation.
use super::*;
pub(super) mod dns;
pub mod dns_policy;
pub(crate) mod operations;
pub(super) mod plan;
pub(super) mod preconnect;
use approval::{Action, Decision, Phase, Profile, Record};
use guard_vpn::admission::Plan;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

// Scoped to one SCM run. A delayed device worker only sees its own session.
struct Confirmed {
    dns_salt: Option<[u8; 32]>,
    record: Record,
    profile: Profile,
    session: [u8; 32],
    observation: Option<live::Observation>,
    dns_lease: Option<dns::lab::Lease>,
    gate: Option<u64>,
}
impl Confirmed {
    fn current(&self) -> Option<()> {
        self.current_journal().map(drop)
    }
    fn current_journal(&self) -> Option<Journal> {
        if !scm::service_token() || STOP.load(Ordering::Acquire) {
            return None;
        }
        let store = storage::Store::machine().ok()?;
        let journal = store.load().ok()?;
        let saved = store.decision().ok()?;
        dns_policy::stored(&store, &journal, saved, self.dns_salt).ok()?;
        saved
            .allows(&journal, &self.profile, Some(self.record))
            .then_some(journal)
    }
}
#[derive(Clone, Default)]
pub(super) struct Active(Arc<Mutex<Option<Confirmed>>>, Arc<dns::Monitor>);
// True keeps the administrative decision, including while offline. Only
// a populated observation can participate in Channel::check.
fn poll_once<T>(
    observation: &mut Option<T>,
    capture: impl FnOnce() -> Option<T>,
    refresh: impl FnOnce(&mut T) -> bool,
) -> bool {
    if let Some(prior) = observation {
        return refresh(prior);
    }
    *observation = capture();
    true
}

#[test]
fn offline_decision_cannot_recapture_after_loss_without_reapproval() {
    let mut observation = None;
    assert!(poll_once(&mut observation, || None, |_| false));
    assert!(observation.is_none());
    assert!(poll_once(&mut observation, || Some(7), |_| false));
    assert!(!poll_once(
        &mut observation,
        || panic!("implicit reapproval"),
        |_| false
    ));
    // The caller must discard the whole decision on false. A new decision
    // starts from an empty slot and must capture evidence again.
    let mut new_observation = None;
    assert!(poll_once(&mut new_observation, || Some(8), |_| false));
    assert!(poll_once(&mut new_observation, || panic!(), |v| *v == 8));
}
impl Active {
    pub(super) fn invalidate(&self) {
        self.1.cancel();
        if let Ok(mut live) = self.0.lock() {
            *live = None;
        }
    }

    // Before the first complete reading an administrator's decision may
    // exist offline. After a successful capture any gap requires reapproval.
    pub(super) fn poll(&self) -> (dns::Status, Option<plan::Stop>) {
        let reason = kext::AppFailure::default();
        self.refresh_approval(&reason);
        let status = self.1.poll(&self.0);
        self.dns_veto(&status);
        (status, reason.get())
    }

    // The optional observer can veto a running claim, never authorize one.
    // Unavailable before the first lease is expected during bootstrap.
    pub(super) fn dns_veto(&self, status: &dns::Status) {
        let lost = match status {
            dns::Status::Failed => true,
            dns::Status::Unavailable => self
                .0
                .lock()
                .is_ok_and(|s| s.as_ref().is_some_and(|c| c.dns_lease.is_some())),
            _ => false,
        };
        if lost {
            self.cancel_gate();
        }
    }

    fn refresh_approval(&self, reason: &kext::AppFailure) {
        let Ok(mut live) = self.0.lock() else {
            return;
        };
        let Some(c) = live.as_mut() else {
            return;
        };
        if c.gate
            .is_some_and(|epoch| watch::epoch() != Some(epoch) || c.observation.is_none())
            || c.dns_lease.as_ref().is_some_and(|lease| {
                Some(lease.epoch) != c.gate || kext::interrupt_seconds() >= lease.deadline
            })
            || c.current().is_none()
        {
            *live = None;
            return;
        }
        if !poll_once(
            &mut c.observation,
            || live::Observation::capture(&c.profile, reason),
            |o| o.refresh_for_gate(&c.profile, reason),
        ) {
            *live = None;
        }
    }

    #[cfg(test)]
    pub(super) fn test_ticket(&self, session: u8) -> Channel {
        *self.0.lock().unwrap() = Some(Confirmed {
            session: [session; 32],
            gate: Some(3),
            dns_salt: None,
            profile: approval::tests::fixture().1,
            observation: None,
            dns_lease: None,
            record: Record::default(),
        });
        let mut ticket = self.channel();
        ticket.used = true;
        ticket
    }
    // Claim the current approval on the dispatch thread. Dropping this
    // ticket retires only that decision, never a later reapproval.
    pub(super) fn reserve_gate(&self, epoch: u64, session: [u8; 32]) -> Option<Channel> {
        let mut ticket = self.channel();
        let mut state = self.0.lock().ok()?;
        let c = state.as_mut()?;
        if c.session != session
            || c.gate.is_some()
            || ticket.expected != Some(c.session)
            || c.observation.is_none()
        {
            return None;
        }
        c.current()?;
        c.gate = Some(epoch);
        ticket.used = true;
        Some(ticket)
    }
    pub(super) fn cancel_gate(&self) {
        let Ok(mut state) = self.0.lock() else {
            return;
        };
        if state.as_ref().is_some_and(|c| c.gate.is_some()) {
            *state = None;
            drop(state);
            self.1.cancel();
        }
    }
    pub(super) fn channel(&self) -> Channel {
        self.channel_with_control(None)
    }
    pub(super) fn channel_with_control(
        &self,
        owner: Option<&Arc<Mutex<guard_policy::transition::Control>>>,
    ) -> Channel {
        let expected = self
            .0
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|c| c.session));
        Channel {
            active: self.clone(),
            expected,
            used: false,
            owner: owner.map(Arc::downgrade),
        }
    }
}

// Capture the approval before dispatch. A late worker must neither consume
// nor revoke a new approval for identical profile bytes.
pub(super) struct Channel {
    active: Active,
    expected: Option<[u8; 32]>,
    used: bool,
    owner: Option<std::sync::Weak<Mutex<guard_policy::transition::Control>>>,
}
impl Drop for Channel {
    fn drop(&mut self) {
        self.invalidate();
    }
}
// Keep the observed handles through final readback, even if SCM revokes
// approval during a blocked synchronous IOCTL. Release the lock before the IOCTL.
#[derive(Clone)]
pub(super) struct Diagnostic {
    active: Active,
    session: [u8; 32],
    #[cfg(feature = "lab-vgam")]
    pub(super) application: Arc<live::Process>,
    #[cfg(feature = "lab-vgam")]
    pub(super) user: [u8; 32],
    #[cfg(feature = "lab-vgam")]
    epoch: u64,
    pub(super) carrier: Arc<live::Process>,
}
impl Diagnostic {
    #[cfg(feature = "lab-vgam")]
    pub(super) fn same_channel(&self, channel: &Channel) -> bool {
        Arc::ptr_eq(&self.active.0, &channel.active.0) && Some(self.session) == channel.expected
    }

    pub(super) fn current(&self) -> Option<()> {
        let mut state = self.active.0.lock().ok()?;
        let c = state.as_mut()?;
        if self.session != c.session {
            return None;
        }
        c.current()?;
        let o = c.observation.as_mut()?;
        #[cfg(feature = "lab-vgam")]
        if watch::epoch() != Some(self.epoch)
            || self.user != c.profile.user
            || !Arc::ptr_eq(&self.application, &o.application()?)
        {
            return None;
        }
        (Arc::ptr_eq(&self.carrier, &o.carrier()?) && o.refresh(&c.profile)).then_some(())
    }
}
impl Channel {
    // Both pins must come from the same reservation, without reopening a PID.
    pub(super) fn gate_processes(&self, epoch: u64) -> Option<[Arc<live::Process>; 2]> {
        let state = self.active.0.lock().ok()?;
        let c = state.as_ref()?;
        if !self.used || self.expected != Some(c.session) || c.gate != Some(epoch) {
            return None;
        }
        let held = c.observation.as_ref()?;
        Some([held.application()?, held.carrier()?])
    }
    pub(super) fn gate_channel(
        &self,
        owner: Option<&Arc<Mutex<guard_policy::transition::Control>>>,
    ) -> Option<Self> {
        let ch = self.active.channel_with_control(owner);
        (self.used && self.expected.is_some() && self.expected == ch.expected).then_some(ch)
    }
    pub(super) fn can_write(&self, epoch: Option<u64>) -> bool {
        if self
            .owner
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .is_none()
        {
            return false;
        }
        self.active.0.lock().is_ok_and(|state| {
            state.as_ref().is_some_and(|c| {
                Some(c.session) == self.expected && epoch.is_some() && c.gate == epoch
            })
        })
    }
    pub(super) fn gate_current(&self, epoch: u64, cap: Option<u64>) -> Option<()> {
        let mut state = self.active.0.lock().ok()?;
        let c = state.as_mut()?;
        if !self.used
            || c.gate != Some(epoch)
            || Some(c.session) != self.expected
            || watch::epoch() != Some(epoch)
        {
            return None;
        }
        c.current()?;
        if !c.observation.as_mut()?.refresh(&c.profile) || watch::epoch() != Some(epoch) {
            return None;
        }
        if c.dns_lease.as_ref().is_some_and(|lease| {
            lease.epoch != epoch || kext::interrupt_seconds() >= lease.deadline
        }) {
            return None;
        }
        if let Some(until) = cap {
            let lease = c.dns_lease.as_mut()?;
            lease.deadline = lease.deadline.min(until);
            if lease.epoch != epoch || kext::interrupt_seconds() >= lease.deadline {
                return None;
            }
        }
        (!STOP.load(Ordering::Acquire)).then_some(())
    }
    pub(super) fn diagnostic(&mut self) -> Option<Diagnostic> {
        let state = self.active.0.lock().ok()?;
        let c = state.as_ref()?;
        if self.expected != Some(c.session) {
            return None;
        }
        let carrier = c.observation.as_ref()?.carrier()?;
        self.used = true;
        Some(Diagnostic {
            #[cfg(feature = "lab-vgam")]
            application: c.observation.as_ref()?.application()?,
            #[cfg(feature = "lab-vgam")]
            user: c.profile.user,
            #[cfg(feature = "lab-vgam")]
            epoch: watch::epoch()?,
            active: self.active.clone(),
            session: c.session,
            carrier,
        })
    }
    pub(super) fn finish_diagnostic(&mut self) {
        self.used = false;
    }

    pub(super) fn invalidate(&mut self) {
        if !self.used {
            return;
        }
        if let Ok(mut live) = self.active.0.lock() {
            if live
                .as_ref()
                .is_some_and(|c| Some(c.session) == self.expected)
            {
                *live = None;
            }
        }
        self.expected = None;
    }
    pub(super) fn observed(&self, active: Option<(Plan<'_>, crate::device::Binding, u64)>) {
        let Some(owner) = &self.owner else {
            return;
        };
        let Ok(mut slot) = self.active.0.lock() else {
            return;
        };
        let Some(c) = slot.as_mut() else {
            return;
        };
        if !self.used || c.gate.is_none() || Some(c.session) != self.expected {
            return;
        }
        c.dns_lease = active.and_then(|(plan, binding, deadline)| {
            if !c.profile.matches(plan) || STOP.load(Ordering::Acquire) {
                return None;
            }
            Some(dns::lab::Lease {
                owner: owner.clone(),
                binding,
                deadline,
                window: plan.carrier.window,
                tunnel: plan.tun.map(|t| t.link),
                epoch: watch::epoch()?,
            })
        });
    }
    pub(super) fn check(
        &mut self,
        plan: Plan<'_>,
        binding: crate::device::Binding,
        deadline: u64,
    ) -> Option<[u8; 32]> {
        let mut live = self.active.0.lock().ok()?;
        let c = live.as_mut()?;
        if self.expected != Some(c.session) {
            return None;
        }
        self.used = true;
        let result = (|| {
            c.current()?;
            if !c.profile.matches(plan) {
                return None;
            }
            let observation = c.observation.as_mut()?;
            if !observation.refresh(&c.profile) {
                return None;
            }
            let stamp = observation.bind(plan, binding, deadline)?;
            Some(sha256(
                &[sha256(&c.record.encode()), c.session, stamp].concat(),
            ))
        })();
        if result.is_none() {
            *live = None;
        }
        result
    }
}
pub(super) fn nonce() -> Option<[u8; 32]> {
    let mut b = [0; 32];
    // SAFETY: user mode. System RNG writes exactly the supplied stack buffer
    // synchronously. No provider handle or persistent state is created.
    let rc = unsafe {
        BCryptGenRandom(
            null_mut(),
            b.as_mut_ptr(),
            32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    (rc == 0 && b != [0; 32]).then_some(b)
}

pub(super) struct Session {
    pub(super) gate: kext::GateTask,
    policy: dns_policy::State,
    ticket_nonce: Option<[u8; 32]>,
    pub(super) active: Active,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.active.invalidate();
    }
}
impl Session {
    pub(super) fn new() -> Self {
        Self::for_service(AccessMode::Journal)
    }
    pub(super) fn for_service(mode: AccessMode) -> Self {
        let state = Default::default();
        let source = dns::lab::source(mode, &state);
        Self {
            gate: Default::default(),
            policy: dns_policy::State::new(),
            ticket_nonce: nonce(),
            active: Active(state, Arc::new(dns::Monitor::new(mode, source))),
        }
    }
    #[cfg(test)]
    pub(super) fn with_dns(mode: AccessMode, source: Option<dns::Source>) -> Self {
        Self {
            gate: Default::default(),
            policy: dns_policy::State::new(),
            ticket_nonce: nonce(),
            active: Active(
                Default::default(),
                Arc::new(dns::Monitor::new(mode, source)),
            ),
        }
    }
    pub(super) fn shutdown(&mut self) -> Result<()> {
        self.active.invalidate();
        self.gate.finish()
    }
    pub(super) fn poll(&mut self) -> dns::Status {
        let (status, reason) = self.active.poll();
        self.poll_gate(reason);
        status
    }
    pub(super) fn poll_gate(&mut self, reason: Option<plan::Stop>) {
        self.gate.poll(&self.active, || match reason {
            Some(stop) => Err(stop),
            None => self.active.plan_input(&self.policy),
        });
    }
    pub(super) fn exchange(
        &mut self,
        store: &storage::Store,
        who: [u8; 32],
        admin: bool,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if data.starts_with(dns_policy::PREFIX) {
            return self.policy_exchange(store, who, admin, data);
        }
        let j = store.load().inspect_err(|_| self.active.invalidate())?;
        let record = store.decision().inspect_err(|_| self.active.invalidate())?;
        let salt = self.policy.salt;
        if operations::handles(data) {
            let storage::Store::Machine(key) = store else {
                return Err(Error::Access);
            };
            let mut receipts = operations::Registry(*key);
            if admin || who == j.owner {
                operations::capacity(data, &receipts)?;
            }
            return operations::handle(
                self,
                &j,
                record,
                operations::caller(&j, who, admin),
                data,
                &mut receipts,
                |new| dns_policy::save_tcp(store, &j, record, new, salt),
            );
        }
        let reply = self.apply(&j, record, who, admin, data, |new| {
            dns_policy::save_tcp(store, &j, record, new, salt)
        })?;
        // Never retire a newer DNS decision just because an old TCP draft is stale.
        if record.dns_binding.is_some() && decode_reply(&reply)?.confirmed {
            let current = self
                .active
                .0
                .lock()
                .map_err(|_| Error::Unavailable)?
                .as_ref()
                .map(|c| c.record)
                .ok_or(Error::Conflict)?;
            if store.decision() != Ok(current)
                || store.load().as_ref() != Ok(&j)
                || dns_policy::stored(store, &j, current, self.policy.salt).is_err()
                || STOP.load(Ordering::Acquire)
            {
                self.active.invalidate();
                return Err(Error::Conflict);
            }
        }
        Ok(reply)
    }
    fn apply(
        &mut self,
        j: &Journal,
        mut record: Record,
        who: [u8; 32],
        admin: bool,
        data: &[u8],
        save: impl FnOnce(Record) -> Result<()>,
    ) -> Result<Vec<u8>> {
        if j.revision == 0 || who == [0; 32] || (!admin && who != j.owner) {
            return Err(Error::Access);
        }
        let ticket = record.ticket(j, self.ticket_nonce.ok_or(Error::Unavailable)?);
        let command = parse(data, ticket)?;
        let status_only = command.is_none();
        if let Some(action) = command {
            let next = record.next(j, who, admin, action.clone())?;
            if let Action::Approve(p) = &action {
                if !self.policy.accepts(j, next, p) {
                    self.active.invalidate();
                    return Err(Error::Unverified);
                }
            }
            // Invalidate before any fallible verification or write, also on
            // uncertain commit. Never reconstruct live authority from registry bytes.
            self.active.invalidate();
            if matches!(action, Action::Revoke) {
                self.policy.invalidate();
            }
            self.ticket_nonce = nonce();
            self.ticket_nonce.ok_or(Error::Unavailable)?;
            let _held = match &action {
                Action::Approve(p) => Some(hold(j, p)?),
                _ => None,
            };
            if STOP.load(Ordering::Acquire) {
                return Err(Error::Unavailable);
            }
            save(next)?;
            record = next;
            if let Action::Approve(p) = action {
                *self.active.0.lock().map_err(|_| Error::Unavailable)? = Some(Confirmed {
                    record,
                    profile: p,
                    dns_salt: self.policy.salt,
                    session: self.ticket_nonce.ok_or(Error::Unavailable)?,
                    observation: None,
                    dns_lease: None,
                    gate: None,
                });
            }
        }
        let mut live = self.active.0.lock().map_err(|_| Error::Unavailable)?;
        let confirmed = live.as_mut().is_some_and(|c| {
            self.policy.accepts(j, record, &c.profile)
                && record.allows(j, &c.profile, Some(c.record))
                && (!status_only
                    || (hold(j, &c.profile).is_ok()
                        && c.observation.as_mut().is_none_or(|o| o.refresh(&c.profile))))
        });
        if !confirmed {
            *live = None;
        }
        let mut reply = b"VGS2".to_vec();
        reply.extend([record.phase as u8, u8::from(confirmed)]);
        reply.extend(j.revision.to_le_bytes());
        reply.extend(record.seq.to_le_bytes());
        reply.extend(record.profile);
        reply.extend(j.owner);
        reply.extend(record.ticket(j, self.ticket_nonce.ok_or(Error::Unavailable)?));
        Ok(reply)
    }
}

// Require both the journal identity and full FileIdInfo plus signer pins.
// Hold all descriptors until durable readback. A later status rechecks the
// approved images, including offline revocation and publisher changes.
fn hold(j: &Journal, p: &Profile) -> Result<Vec<barrier::HeldImage>> {
    let mut held = vec![
        barrier::review(&p.app.path, &j.current, false)?
            .0
            .ok_or(Error::Unverified)?,
    ];
    for image in [&p.app, &p.carrier, &p.creator] {
        held.push(barrier::profile_image(image.key())?);
    }
    Ok(held)
}

fn parse(data: &[u8], ticket: [u8; 32]) -> Result<Option<Action>> {
    let mut b = data.strip_prefix(b"VGQ2").ok_or(Error::Invalid)?;
    let op = take::<1>(&mut b)?[0];
    if op == 0 && b.is_empty() {
        return Ok(None);
    }
    if take::<32>(&mut b)? != ticket {
        return Err(Error::Conflict);
    }
    match op {
        1 => Ok(Some(Action::Draft(Profile::decode(b)?))),
        2 => Ok(Some(Action::Approve(Profile::decode(b)?))),
        3 if b.is_empty() => Ok(Some(Action::Revoke)),
        _ => Err(Error::Invalid),
    }
}
fn request_decision(data: &[u8]) -> Result<Decision> {
    let bytes = send_frame(None, data, 118, 15000)?;
    decode_reply(&bytes)
}
fn decode_reply(bytes: &[u8]) -> Result<Decision> {
    if bytes.len() == 18 {
        response(bytes)?;
        return Err(Error::Unavailable);
    }
    let mut b = bytes.strip_prefix(b"VGS2").ok_or(Error::Unavailable)?;
    let phase = Phase::read(take::<1>(&mut b)?[0])?;
    let confirmed = match take(&mut b)? {
        [0] => false,
        [1] if phase == Phase::Approved => true,
        _ => return Err(Error::Unavailable),
    };
    let d = Decision {
        phase,
        confirmed,
        revision: u64::from_le_bytes(take(&mut b)?),
        sequence: u64::from_le_bytes(take(&mut b)?),
        fingerprint: take(&mut b)?,
        owner: take(&mut b)?,
        ticket: take(&mut b)?,
    };
    if !b.is_empty()
        || d.owner == [0; 32]
        || d.revision == 0
        || (phase == Phase::Empty) != (d.sequence == 0)
        || (phase == Phase::Empty) != (d.fingerprint == [0; 32])
    {
        return Err(Error::Unavailable);
    }
    Ok(d)
}

pub fn profile_status() -> Result<Decision> {
    request_decision(b"VGQ2\0")
}

/// Supply the complete independently reviewed profile again for approval.
/// A successful response does not imply enforcement or traffic permission.
pub fn change_profile(previous: &Decision, action: Action) -> Result<Decision> {
    let mut data = b"VGQ2".to_vec();
    let (phase, profile) = match &action {
        Action::Draft(p) => (Phase::Draft, Some(p)),
        Action::Approve(p) => (Phase::Approved, Some(p)),
        Action::Revoke => (Phase::Revoked, None),
    };
    data.push(phase as u8);
    data.extend(previous.ticket);
    let mut expected = previous.fingerprint;
    if let Some(p) = profile {
        expected = p.fingerprint()?;
        if p.user != previous.owner
            || (phase == Phase::Approved && expected != previous.fingerprint)
        {
            return Err(Error::Conflict);
        }
        data.extend(p.encode());
    }
    let next = request_decision(&data)?;
    if Some(next.sequence) != previous.sequence.checked_add(1)
        || next.revision != previous.revision
        || next.owner != previous.owner
        || next.phase != phase
        || next.fingerprint != expected
        || next.confirmed != (phase == Phase::Approved)
    {
        return Err(Error::Conflict);
    }
    Ok(next)
}

#[test]
fn no_replay_or_trailing_bytes() {
    let mut b = b"VGQ2\x03".to_vec();
    b.extend([7; 32]);
    assert!(matches!(parse(&b, [7; 32]), Ok(Some(Action::Revoke))));
    assert!(matches!(parse(&b, [8; 32]), Err(Error::Conflict)));
    b.push(0);
    assert!(parse(&b, [7; 32]).is_err());
    assert!(parse(b"VGQ1\0", [7; 32]).is_err());
    assert!(parse(b"VGQ2\0\0", [7; 32]).is_err());
    assert_ne!(nonce().unwrap(), nonce().unwrap());
}

#[cfg(test)]
fn approval_fixture(owner: [u8; 32]) -> (Journal, Profile) {
    fn fixture(which: &str) -> (approval::Image, u128) {
        let hex = std::env::var(format!("VG_PIN_{which}")).unwrap();
        let pin = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        instance::profile_fixture(std::env::var(format!("VG_EXE_{which}")).unwrap(), pin)
    }
    let (app, file) = fixture("A");
    let (carrier, _) = fixture("B");

    let j = Journal {
        owner,
        revision: 1,
        current: Policy {
            adapter: [0; 16],
            rules: vec![Rule {
                path: sha256(app.path.to_ascii_lowercase().as_bytes()),
                file,
                image: app.sha256,
                mode: 1,
            }],
        },
        previous: Default::default(),
    };
    let p = Profile {
        user: owner,
        rule: 5,
        app,
        creator: carrier.clone(),
        carrier,
        peer: "93.184.216.34:443".parse().unwrap(),
        physical: 2,
        tun: 3,
        driver: [7; 32],
        dns_profile: 5,
        dns: [8; 32],
    };
    (j, p)
}
#[test]
#[ignore = "changes the disposable guest service journal, requires restored private lab"]
fn disposable_profile_ipc() {
    assert_eq!(
        std::fs::read_to_string(r"C:\VG73\isolated94.txt")
            .unwrap()
            .trim(),
        "VG94-PRIVATE-RESTORED"
    );
    let op = std::env::var("VG_OP").unwrap();
    let status = request(None, &Request::Status).unwrap();
    let mut previous = profile_status().unwrap();
    assert_eq!(previous.revision, status.revision);
    let (j, p) = approval_fixture(previous.owner);
    if matches!(op.as_str(), "record" | "history" | "withdraw" | "old") {
        use crate::profile_operations::{Operation, Outcome};
        use operations::{change_tracked, operation_status, tracking_available};
        if op == "old" {
            assert!(matches!(tracking_available(), Err(Error::Unsupported)));
            return;
        }
        let path = std::path::Path::new(r"C:\VG73").join(format!("{op}.vgo"));
        let item = if op == "history" {
            assert!(!previous.confirmed);
            Operation::decode(&std::fs::read(path.with_file_name("record.vgo")).unwrap()).unwrap()
        } else {
            let action = if op == "record" {
                Action::Approve(p)
            } else {
                Action::Revoke
            };
            let (_, item) =
                change_tracked(tracking_available().unwrap(), &previous, action, &path).unwrap();
            item
        };
        let current = profile_status().unwrap();
        assert_eq!(operation_status(&current, item).unwrap(), Outcome::Recorded);
        let mut conflict = item;
        conflict.target.profile[0] ^= 1;
        assert!(operation_status(&current, conflict).is_err());
        assert_eq!(profile_status().unwrap().sequence, current.sequence);
        println!(
            "recorded {op}, conflict refused, sequence={} live={}",
            current.sequence, current.confirmed
        );
        return;
    }
    println!(
        "before {:?} seq={} live={} rev={}",
        previous.phase, previous.sequence, previous.confirmed, status.revision
    );
    if op == "init" {
        assert_eq!((status.revision, previous.sequence), (1, 0));
        request(None, &Request::Save(status.revision, j.current)).unwrap();
        previous = profile_status().unwrap();
    }
    let next = match op.as_str() {
        "draft" | "init" => change_profile(&previous, Action::Draft(p)),
        "approve" => change_profile(&previous, Action::Approve(p)),
        "deny" => {
            assert!(matches!(
                change_profile(&previous, Action::Approve(p)),
                Err(Error::Access)
            ));
            assert_eq!(profile_status().unwrap().sequence, previous.sequence);
            println!("approval denied, sequence unchanged");
            return;
        }
        "revoke" => change_profile(&previous, Action::Revoke),
        "restart" => {
            assert_eq!(previous.phase, Phase::Approved);
            assert!(!previous.confirmed);
            return;
        }
        _ => panic!("invalid guest operation"),
    }
    .unwrap();
    let read = profile_status().unwrap();
    assert_eq!(read.sequence, next.sequence);
    assert_eq!(read.confirmed, next.confirmed);
    assert!(matches!(
        change_profile(&previous, Action::Revoke),
        Err(Error::Conflict)
    ));
    println!(
        "after {:?} seq={} live={} rev={} stale rejected",
        read.phase, read.sequence, read.confirmed, read.revision
    );
}
#[test]
#[ignore = "two signed local EXEs, no SCM, device or registry writes"]
fn offline_approval_cycle() {
    let owner = [3; 32];
    let admin = [4; 32];
    let (j, p) = approval_fixture(owner);
    let mut session = Session::new();
    let mut saved = Record::default();
    let read = |s: &mut Session, r| {
        decode_reply(
            &s.apply(&j, r, owner, false, b"VGQ2\0", |_| panic!())
                .unwrap(),
        )
        .unwrap()
    };
    let command = |d: Decision, op: u8| {
        let mut b = b"VGQ2".to_vec();
        b.push(op);
        b.extend(d.ticket);
        if op != 3 {
            b.extend(p.encode());
        }
        b
    };
    let store = |next: Record| Record::decode(&next.encode());
    let first = read(&mut session, saved);
    let submit = command(first, 1);
    let b = session
        .apply(&j, saved, owner, false, &submit, |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    let draft = decode_reply(&b).unwrap();
    assert!(!draft.confirmed);
    let approve = command(draft, 2);
    assert!(
        session
            .apply(&j, saved, owner, false, &approve, |_| panic!())
            .is_err()
    );
    let b = session
        .apply(&j, saved, admin, true, &approve, |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    assert!(decode_reply(&b).unwrap().confirmed);
    assert!(read(&mut session, saved).confirmed);
    let mut stale = session.active.channel();
    stale.used = true;
    let repeated = command(read(&mut session, saved), 2);
    session
        .apply(&j, saved, admin, true, &repeated, |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    drop(stale);
    assert!(read(&mut session, saved).confirmed);
    let old = session.active.clone();
    drop(session);
    assert!(old.0.lock().unwrap().is_none());
    let mut session = Session::new();
    let after = read(&mut session, saved);
    assert_eq!(after.phase, Phase::Approved);
    assert!(!after.confirmed);
    assert!(
        session
            .apply(&j, saved, admin, true, &approve, |_| panic!())
            .is_err()
    );
    let reapprove = command(after, 2);
    session
        .apply(&j, saved, admin, true, &reapprove, |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    let mut used = session.active.channel();
    used.used = true;
    drop(used);
    assert!(!read(&mut session, saved).confirmed);
    let again = command(read(&mut session, saved), 2);
    session
        .apply(&j, saved, admin, true, &again, |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    let revoke = command(read(&mut session, saved), 3);
    assert!(
        session
            .apply(&j, saved, owner, false, &revoke, |_| Err(Error::Storage))
            .is_err()
    );
    let uncertain = read(&mut session, saved);
    assert!(!uncertain.confirmed);
    let b = session
        .apply(&j, saved, admin, true, &command(uncertain, 3), |r| {
            saved = store(r)?;
            Ok(())
        })
        .unwrap();
    let revoked = decode_reply(&b).unwrap();
    assert_eq!(revoked.phase, Phase::Revoked);
    assert!(!revoked.confirmed);
    assert!(
        session
            .apply(&j, saved, admin, true, &command(revoked, 2), |_| panic!())
            .is_err()
    );
}

#[test]
fn reset_and_reapproval_retire_only_the_matching_owner() {
    let active = Active::default();
    let make = |session, gate| Confirmed {
        dns_salt: None,
        session: [session; 32],
        gate,
        profile: approval::tests::fixture().1,
        observation: None,
        dns_lease: None,
        record: Record::default(),
    };
    *active.0.lock().unwrap() = Some(make(1, None));
    // No captured Windows observation: reservation cannot start.
    assert!(active.reserve_gate(3, [1; 32]).is_none());
    active.cancel_gate();
    assert!(active.0.lock().unwrap().is_some());
    *active.0.lock().unwrap() = Some(make(1, Some(3)));
    let mut ticket = active.channel();
    ticket.used = true;
    let owner = Arc::new(Mutex::new(guard_policy::transition::Control::new(
        1,
        2,
        guard_policy::Epoch {
            network: 3,
            policy: 4,
        },
    )));
    let bound = ticket.gate_channel(Some(&owner)).unwrap();
    assert!(Arc::ptr_eq(
        &bound.owner.as_ref().unwrap().upgrade().unwrap(),
        &owner
    ));
    assert!(bound.can_write(Some(3)));
    assert!(!bound.can_write(Some(4)));
    assert!(!bound.can_write(None));
    assert!(!active.channel().can_write(Some(3)));
    drop(owner);
    assert!(!bound.can_write(Some(3)));
    active.cancel_gate();
    assert!(!bound.can_write(Some(3)));
    assert!(ticket.gate_channel(None).is_none());
    *active.0.lock().unwrap() = Some(make(2, Some(3)));
    assert!(!bound.can_write(Some(3)));
    drop(ticket);
    assert_eq!(active.0.lock().unwrap().as_ref().unwrap().session, [2; 32]);
}
