// SPDX-License-Identifier: GPL-3.0-only
//! Host-only VGAP v1 prototype. No registered IOCTL or packet-path consumer.
use super::{Observation, Phase, Policy};
use crate::instance::Probe;
use protocol::abi::{sha256, FlowClass};

const HEADER: &[u8; 8] = b"VGAP\x01\x00\x58\x00";

// Host model only. An independently retained snapshot of the complete raw
// backing file at image creation, never mapped pages or a supplied digest.
// No Windows producer exists yet. The earlier stream check alone cannot
// establish that the current file still has its creation-time contents.
#[derive(Clone)]
pub(crate) struct CreationFile {
    pub key: u64,
    pub stream: usize,
    pub raw: Box<[u8]>,
}

fn matches_creation(held: &impl Held, key: u64, stream: usize, expected: [u8; 32]) -> Option<()> {
    let source = held.creation_file()?;
    let file = held.image()?;
    (source.key == key
        && source.stream == stream
        && !file.is_empty()
        && source.raw.as_ref() == file
        && sha256(file) == expected)
        .then_some(())
}

// Implemented by the trusted object resolver, never deserialized. The
// process, executable stream and immutable file must remain pinned together
// until finish returns. A path lookup or caller-provided digest is insufficient.
pub(crate) trait Held {
    fn same_objects(&self, approved: &Self) -> bool;
    fn process(&self) -> (usize, i64, u64, bool);
    fn file_stream(&self) -> usize;
    fn loaded_stream(&self, birth: u64) -> Option<usize>;
    fn creation_file(&self) -> Option<&CreationFile> {
        None
    }
    fn image(&self) -> Option<&[u8]>;
    fn token_sid(&self) -> Option<&[u8]>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    image: [u8; 32],
    sid: [u8; 32],
    carrier: u64,
}

fn target(p: &Policy, q: &Probe, now: u64) -> Option<Target> {
    if !p.last_current_status
        || q.last != p.last
        || (q.session, q.network, q.revision) != (p.session, p.network, p.revision)
        || now < p.clock
        || now >= q.deadline
        || !matches!(p.phase, Phase::Active(d) if d == q.deadline)
    {
        return None;
    }
    let Observation::Sample {
        phase: 2,
        pid,
        birth,
        deadline,
    } = p.carrier
    else {
        return None;
    };
    let [app] = p.pinned.as_ref()?.1.apps.as_slice() else {
        return None;
    };
    (pid != q.pid
        && birth != 0
        && deadline == q.deadline
        && app.class == FlowClass::VpnOnly
        && !app.autonomy
        && app.image_hash != [0; 32]
        && app.sid_hash != [0; 32])
        .then_some(Target {
            image: app.image_hash,
            sid: app.sid_hash,
            carrier: birth,
        })
}

// One per exclusive open. Failure consumes the window; only a new open
// can start discovery again. An in-flight request borrows the channel.
pub(crate) struct Channel<H> {
    approved: H,
    scope: Option<(u64, u64, u64)>,
    last: u64,
    birth: u64,
}

pub(crate) struct Pending<'a, H> {
    channel: &'a mut Channel<H>,
    q: Probe,
    target: Target,
    held: H,
    birth: u64,
    stream: usize,
    began: u64,
}

impl<H: Held> Channel<H> {
    // The approval source must already pin plan.owner, independently of
    // the request. This is deliberately not constructed from its handles.
    pub(crate) fn new(p: &Policy, approved: H) -> Self {
        Self {
            approved,
            scope: Some((p.session, p.network, p.revision)),
            last: 0,
            birth: 0,
        }
    }

    pub(crate) fn begin(
        &mut self,
        p: &Policy,
        bytes: &[u8],
        now: u64,
        current: impl FnOnce(u64) -> bool,
        resolve: impl FnOnce(u64, u64) -> Option<H>,
    ) -> Option<Pending<'_, H>> {
        let scope = self.scope.take()?;
        if bytes.get(..8)? != HEADER {
            return None;
        }
        let q = Probe::parse(&bytes[8..])?;
        if (q.session, q.network, q.revision) != scope
            || q.last <= self.last
            || q.birth != self.birth
            || q.phase != if self.birth == 0 { 0 } else { 2 }
        {
            return None;
        }
        let target = target(p, &q, now)?;
        if !current(target.carrier) {
            return None;
        }
        let held = resolve(q.process, q.file)?;
        if !held.same_objects(&self.approved) {
            return None;
        }
        let (pid, created, birth, alive) = held.process();
        let stream = held.file_stream();
        if birth == target.carrier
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
            channel: self,
            q,
            target,
            held,
            birth,
            stream,
            began: now,
        })
    }
}

pub(crate) struct Measured<'a, H>(Pending<'a, H>);

impl<'a, H: Held> Pending<'a, H> {
    // No Device lease during file/token work.
    pub(crate) fn measure(self) -> Option<Measured<'a, H>> {
        matches_creation(&self.held, self.birth, self.stream, self.target.image)?;
        let sid = self.held.token_sid()?;
        if sid.is_empty() || sha256(sid) != self.target.sid {
            return None;
        }
        Some(Measured(self))
    }
}

impl<H: Held> Measured<'_, H> {
    pub(crate) fn finish(
        self,
        p: &Policy,
        now: u64,
        current: impl FnOnce(u64) -> bool,
    ) -> Option<[u8; 32]> {
        let pending = self.0;
        let q = pending.q;
        if now < pending.began || target(p, &q, now)? != pending.target {
            return None;
        }
        let (pid, created, birth, alive) = pending.held.process();
        if birth != pending.birth
            || pending.held.file_stream() != pending.stream
            || !q.matches(
                pid,
                created,
                birth,
                alive,
                pending.held.loaded_stream(birth)?,
                pending.stream,
            )
            || !current(pending.target.carrier)
        {
            return None;
        }
        pending.channel.scope = Some((q.session, q.network, q.revision));
        pending.channel.last = q.last;
        pending.channel.birth = birth;
        let mut out = [0; 32];
        out[..8].copy_from_slice(b"VGAP\x01\x00\x20\x00");
        out[8..16].copy_from_slice(&q.session.to_le_bytes());
        out[16..24].copy_from_slice(&q.last.to_le_bytes());
        out[24..].copy_from_slice(&birth.to_le_bytes());
        Some(out)
    }
}

// Separate, host-only contract. Never resolve a candidate from Policy::pinned
// before Prepare. The existing active-only VGAP parser remains unchanged.
#[path = "preflight.rs"]
pub(crate) mod preflight;
