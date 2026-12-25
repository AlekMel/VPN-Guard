// SPDX-License-Identifier: GPL-3.0-only
//! Optional, read-only diagnostic. No write opcode, policy or session key on the wire.
use super::*;
use enrollment::plan::Stop;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GateReason {
    MultipleApplications,
    ApplicationUnverified,
    IndependentEvidenceMissing,
    ResolverMismatch,
    NoManagedDns,
    MissingTcpObservation,
}
pub(super) const QUERY: &[u8] = b"VGG1";
const TTL: u64 = 20_000_000; // Two seconds in biased Windows interrupt time.
const SIZE: usize = 45;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Scope {
    pub owner: [u8; 32],
    pub profile: [u8; 32],
    pub path: [u8; 32],
    pub session: [u8; 32],
    pub epoch: u64,
}
pub(super) struct Sample {
    scope: Scope,
    at: u64,
    tag: [u8; 32],
    code: u8,
}

fn fresh(at: u64) -> bool {
    at != 0
        && kext::interrupt_ticks()
            .checked_sub(at)
            .is_some_and(|age| age < TTL)
}

impl Sample {
    pub(super) fn capture(
        before: Option<Scope>,
        after: Option<Scope>,
        at: u64,
        stop: Option<Stop>,
    ) -> Option<Self> {
        let scope = before?;
        if after != Some(scope) || !fresh(at) {
            return None;
        }
        let code = match stop? {
            Stop::MultipleApplications => 1,
            Stop::ApplicationUnverified => 2,
            Stop::IndependentEvidenceMissing => 3,
            Stop::ResolverMismatch => 4,
            Stop::NoManagedDns => 5,
            Stop::MissingTcpObservation => 6,
            _ => return None,
        };
        Some(Self {
            scope,
            at,
            code,
            tag: enrollment::nonce()?,
        })
    }
}

fn query(revision: u64, profile: [u8; 32], path: [u8; 32]) -> Vec<u8> {
    [QUERY, &revision.to_le_bytes(), &profile, &path].concat()
}

pub(super) fn reply(
    bytes: &[u8],
    who: [u8; 32],
    j: &Journal,
    live: Option<Scope>,
    sample: Option<&Sample>,
) -> Result<Vec<u8>> {
    let current = live.ok_or(Error::Unavailable)?;
    let sample = sample.ok_or(Error::Unavailable)?;
    if who != j.owner || who != current.owner || who == [0; 32] {
        return Err(Error::Access);
    }
    if j.revision == 0
        || current != sample.scope
        || !fresh(sample.at)
        || bytes != query(j.revision, current.profile, current.path)
    {
        return Err(Error::Unavailable);
    }
    Ok([
        b"VGGR".as_slice(),
        &sample.at.to_le_bytes(),
        &sample.tag,
        &[sample.code],
    ]
    .concat())
}

pub struct GateNote {
    at: u64,
    reason: GateReason,
}
impl GateNote {
    pub fn reason(&self) -> Option<GateReason> {
        fresh(self.at).then_some(self.reason)
    }
}

/// A fresh, optional observation only. Recheck the local selection between
/// reads. Two replies must identify exactly the same server poll.
pub fn gate_note(
    revision: u64,
    path: &str,
    local: impl Fn([u8; 32]) -> Option<[u8; 32]>,
) -> Option<GateNote> {
    if revision == 0 || !block_path(path) {
        return None;
    }
    let owner = process_user().ok()?;
    let profile = local(owner)?;
    let frame = query(
        revision,
        profile,
        sha256(path.to_ascii_lowercase().as_bytes()),
    );
    let read = || send_frame(None, &frame, SIZE, 700).ok();
    let first = read()?;
    if first.len() != SIZE || !first.starts_with(b"VGGR") || first[12..44] == [0; 32] {
        return None;
    }
    let at = u64::from_le_bytes(first[4..12].try_into().ok()?);
    let reason = match first[44] {
        1 => GateReason::MultipleApplications,
        2 => GateReason::ApplicationUnverified,
        3 => GateReason::IndependentEvidenceMissing,
        4 => GateReason::ResolverMismatch,
        5 => GateReason::NoManagedDns,
        6 => GateReason::MissingTcpObservation,
        _ => return None,
    };
    if !fresh(at) || local(owner)? != profile || read()? != first || !fresh(at) {
        return None;
    }
    Some(GateNote { at, reason })
}
