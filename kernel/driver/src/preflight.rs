// SPDX-License-Identifier: GPL-3.0-only
//! Host contract for an independent per-open application pin. No packet grant.
use super::{sha256, Channel, FlowClass, Held, Observation, Phase, Policy, Probe};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub rule: u64,
    pub digest: [u8; 32],
    pub image: [u8; 32],
    pub sid: [u8; 32],
    pub carrier: u64,
}

// The caller owns the pin through Reset + empty readback or file close.
// A failed or interrupted round consumes the transition, not the reference.
pub(crate) struct Pin<H> {
    active: Channel<H>,
    candidate: Candidate,
    armed: Option<(Probe, u64)>,
    revoked: u64,
    deadline: u64,
    phase: Option<u32>,
    stream: usize,
}
pub(crate) struct Pending<'a, H> {
    pin: &'a mut Pin<H>,
    q: Probe,
    held: H,
    birth: u64,
    stream: usize,
    began: u64,
}
impl<H: Held> Pin<H> {
    pub fn new(p: &Policy, approved: H, candidate: Candidate) -> Option<Self> {
        if p.session == 0
            || p.network == 0
            || p.revision == 0
            || candidate.rule == 0
            || candidate.carrier == 0
            || [candidate.image, candidate.sid, candidate.digest].contains(&[0; 32])
        {
            return None;
        }
        let mut active = Channel::new(p, approved);
        active.scope = Some((p.session, p.network, p.revision.checked_add(1)?));
        Some(Self {
            active,
            candidate,
            armed: None,
            revoked: p.revocations,
            deadline: 0,
            phase: Some(0),
            stream: 0,
        })
    }
    fn window(&self, p: &Policy, q: &Probe, now: u64) -> bool {
        let Observation::Sample {
            phase,
            pid,
            birth,
            deadline,
        } = p.carrier
        else {
            return false;
        };
        if p.revocations != self.revoked
            || self.active.scope != Some((q.session, q.network, q.revision))
            || (p.session, p.network, p.last) != (q.session, q.network, q.last)
            || p.carrier_at != q.last
            || q.last == 0
            || q.last == u64::MAX
            || phase != q.phase
            || pid == q.pid
            || birth != self.candidate.carrier
            || deadline != q.deadline
            || now < p.clock
            || now >= deadline
            || now.checked_add(3) != Some(deadline)
            || q.birth != self.active.birth
        {
            return false;
        }
        match (q.phase, p.phase) {
            (0, Phase::Closed) => {
                p.last_current_status
                    && q.birth == 0
                    && p.revision.checked_add(1) == Some(q.revision)
            }
            (1, Phase::Prepared(s, d)) => {
                let Some((id, r)) = p.pinned.as_ref() else {
                    return false;
                };
                let [a] = r.apps.as_slice() else { return false };
                self.active.last.checked_add(1) == Some(q.last)
                    && d == deadline
                    && self.deadline == d
                    && p.revision.checked_add(1) == Some(q.revision)
                    && s.revision == q.revision
                    && s.id == self.candidate.rule
                    && *id == s.id
                    && r.digest() == self.candidate.digest
                    && a.class == FlowClass::VpnOnly
                    && !a.autonomy
                    && a.image_hash == self.candidate.image
                    && a.sid_hash == self.candidate.sid
            }
            _ => false,
        }
    }
    pub fn begin(
        &mut self,
        p: &Policy,
        q: Probe,
        now: u64,
        held: H,
        current: impl FnOnce(u64) -> bool,
    ) -> Option<Pending<'_, H>> {
        if self.armed.take().is_some() {
            return None;
        }
        let phase = self.phase.take()?;
        if phase > 1
            || phase != q.phase
            || !self.window(p, &q, now)
            || !current(self.candidate.carrier)
            || !held.same_objects(&self.active.approved)
        {
            return None;
        }
        let (pid, created, birth, alive) = held.process();
        let stream = held.file_stream();
        if birth == self.candidate.carrier
            || (phase == 1 && stream != self.stream)
            || !q.matches(
                pid,
                created,
                birth,
                alive,
                held.loaded_stream(birth)?,
                stream,
            )
        {
            return None;
        }
        Some(Pending {
            pin: self,
            q,
            held,
            birth,
            stream,
            began: now,
        })
    }
    // Consume on the very next command, before the old TOFU path sees it.
    // Called with the device lease. Object liveness is sampled again here.
    pub fn exchange(
        &mut self,
        p: &mut Policy,
        frame: &[u8],
        now: u64,
        out: &mut [u8],
        current: impl FnOnce(u64) -> bool,
    ) -> Option<usize> {
        use protocol::abi::{self, Command};
        let (q, measured) = self.armed.take()?;
        let req = abi::decode(frame).ok()?;
        let held = &self.active.approved;
        let (pid, created, key, alive) = held.process();
        if !self.window(p, &q, now)
            || !current(self.candidate.carrier)
            || req.id != q.last.checked_add(1)?
            || req.session != q.session
            || req.network != q.network
            || req.revision != p.revision
            || key != measured
            || held.file_stream() != self.stream
            || !q.matches(
                pid,
                created,
                key,
                alive,
                held.loaded_stream(key)?,
                self.stream,
            )
        {
            return None;
        }
        match (q.phase, req.command) {
            (0, Command::Prepare(s)) if s.id == self.candidate.rule && s.revision == q.revision => {
                let records = abi::prepare_records(frame).ok()?;
                let [a] = records.apps.as_slice() else {
                    return None;
                };
                if a.autonomy
                    || a.class != FlowClass::VpnOnly
                    || a.image_hash != self.candidate.image
                    || a.sid_hash != self.candidate.sid
                    || records.digest() != self.candidate.digest
                {
                    return None;
                }
            }
            (1, Command::Commit(id)) if id == self.candidate.rule => {}
            _ => return None,
        }
        let reply = p.exchange(frame, now, &[], out)?;
        if !matches!(
            abi::decode_response(reply).ok()?.outcome,
            abi::Outcome::Ok(_)
        ) {
            return None;
        }
        self.active.birth = measured;
        self.active.last = q.last;
        self.phase = Some(q.phase + 1);
        Some(reply.len())
    }
    // Only the active-only VGAP channel can perform the subsequent check.
    pub fn active(&mut self, p: &Policy, q: &Probe) -> Option<&mut Channel<H>> {
        let phase = self.phase.take()?;
        let Observation::Sample {
            phase: 2, birth, ..
        } = p.carrier
        else {
            return None;
        };
        let delta = if phase == 2 { 2 } else { 1 };
        if !matches!(phase, 2 | 3)
            || birth != self.candidate.carrier
            || !p.last_current_status
            || p.revocations != self.revoked
            || p.carrier_at != q.last
            || p.last != q.last
            || self.active.last.checked_add(delta) != Some(q.last)
            || q.deadline != self.deadline
            || q.birth != self.active.birth
            || q.phase != 2
            || self.active.approved.file_stream() != self.stream
        {
            return None;
        }
        self.phase = Some(3);
        Some(&mut self.active)
    }
}
pub(crate) struct Measured<'a, H>(Pending<'a, H>);
impl<'a, H: Held> Pending<'a, H> {
    pub fn measure(self) -> Option<Measured<'a, H>> {
        super::matches_creation(
            &self.held,
            self.birth,
            self.stream,
            self.pin.candidate.image,
        )?;
        let sid = self.held.token_sid()?;
        if sid.is_empty() || sha256(sid) != self.pin.candidate.sid {
            return None;
        }
        Some(Measured(self))
    }
}
impl<H: Held> Measured<'_, H> {
    pub fn finish(self, p: &Policy, now: u64, current: impl FnOnce(u64) -> bool) -> Option<u64> {
        let Pending {
            pin,
            q,
            held,
            birth,
            stream,
            began,
        } = self.0;
        let (pid, created, key, alive) = held.process();
        if now < began
            || !pin.window(p, &q, now)
            || !held.same_objects(&pin.active.approved)
            || key != birth
            || held.file_stream() != stream
            || !q.matches(pid, created, key, alive, held.loaded_stream(key)?, stream)
            || !current(pin.candidate.carrier)
        {
            return None;
        }

        pin.deadline = q.deadline;
        pin.stream = stream;
        pin.armed = Some((q, birth));
        Some(birth)
    }
}
