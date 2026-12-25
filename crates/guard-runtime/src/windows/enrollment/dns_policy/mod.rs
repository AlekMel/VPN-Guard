// SPDX-License-Identifier: GPL-3.0-only
//! A reviewed DNS intent, never a statement about observed traffic.
//!
//! Read-only selection (keep the original Review until final use).
//! The expected owner and revision come from the already reviewed journal.
//! The caller supplies the explicit selection, never an adapter digest.
//! ```no_run
//! use guard_runtime::{Error, dns_policy::{Policy, Review, review, recheck}};
//! fn select(owner: [u8;32], revision: u64, selected: Policy) -> Result<Review, Error> {
//!     let snapshot = review()?;
//!     if snapshot.owner != owner || snapshot.revision != revision
//!         || snapshot.policy() != Some(selected) || !snapshot.confirmed {
//!         return Err(Error::Conflict);
//!     }
//!     Ok(snapshot)
//! }
//! fn before_use(snapshot: &Review, selected: Policy) -> Result<(u64,[u8;32]), Error> {
//!     recheck(snapshot, selected)
//! }
//! ```
use super::{Ordering, STOP, nonce, null, null_mut, response, send_frame, storage, wide};
use crate::{Error, Journal, Result, approval::Phase, sha256, take};
use std::net::{Ipv4Addr, Ipv6Addr};

mod machine;
mod tcp;
pub(super) use machine::{save_tcp, stored};
pub use tcp::{TcpMode, bind_tcp, check_tcp, tcp_mode};
#[cfg(test)]
mod tests;

type Digest = [u8; 32];
pub(super) const PREFIX: &[u8] = b"VGQ2DNS1";

/// DNP1 defines exactly this mode: both resolvers, no fallback, both transports,
/// port 53, tunnel GUID in the same little-endian layout as VGP2.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    TunOnlyUdpTcp53 {
        number: u64,
        tunnel: u128,
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
    },
}
impl Policy {
    fn encode(self) -> Result<Vec<u8>> {
        let Self::TunOnlyUdpTcp53 {
            number,
            tunnel,
            ipv4,
            ipv6,
        } = self;
        if number == 0
            || tunnel == 0
            || matches!(ipv4.octets()[0], 0 | 127 | 224..=255)
            || ipv4.is_link_local()
            || ipv6.is_unspecified()
            || ipv6.is_loopback()
            || ipv6.is_multicast()
            || ipv6.is_unicast_link_local()
            || ipv6.to_ipv4().is_some()
        {
            return Err(Error::Invalid);
        }
        let mut b = b"DNP1".to_vec();
        b.extend(number.to_le_bytes());
        b.extend(tunnel.to_le_bytes());
        b.extend(ipv4.octets());
        b.extend(ipv6.octets());
        Ok(b)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut b = bytes.strip_prefix(b"DNP1").ok_or(Error::Invalid)?;
        let p = Self::TunOnlyUdpTcp53 {
            number: u64::from_le_bytes(take(&mut b)?),
            tunnel: u128::from_le_bytes(take(&mut b)?),
            ipv4: Ipv4Addr::from(take::<4>(&mut b)?),
            ipv6: Ipv6Addr::from(take::<16>(&mut b)?),
        };
        if !b.is_empty() || p.encode()? != bytes {
            return Err(Error::Invalid);
        }
        Ok(p)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Row {
    phase: Phase,
    seq: u64,
    journal: Digest,
    actor: Digest,
    policy: Policy,
}
impl Row {
    fn encode(self) -> Result<Vec<u8>> {
        let mut b = b"DNR1".to_vec();
        b.push(self.phase as u8);
        b.extend(self.seq.to_le_bytes());
        b.extend(self.journal);
        b.extend(self.actor);
        b.extend(self.policy.encode()?);
        Ok(b)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut b = bytes.strip_prefix(b"DNR1").ok_or(Error::Invalid)?;
        let r = Self {
            phase: Phase::read(take::<1>(&mut b)?[0])?,
            seq: u64::from_le_bytes(take(&mut b)?),
            journal: take(&mut b)?,
            actor: take(&mut b)?,
            policy: Policy::decode(b)?,
        };
        if r.seq == 0 || r.phase == Phase::Empty || r.actor == [0; 32] || r.journal == [0; 32] {
            return Err(Error::Invalid);
        }
        Ok(r)
    }
}

pub(super) trait Storage {
    fn load(&self) -> Result<Option<Row>>;
    fn save(&mut self, old: Option<Row>, next: Row) -> Result<()>;
}
#[derive(Clone, Copy)]
pub(super) struct Caller {
    id: Digest,
    admin: bool,
}
pub(super) struct State {
    pub(super) salt: Option<Digest>,
    live: Option<Row>,
}
impl State {
    pub(super) fn new() -> Self {
        Self {
            salt: nonce(),
            live: None,
        }
    }
    pub(super) fn invalidate(&mut self) {
        *self = Self::new()
    }
    fn handle(
        &mut self,
        j: &Journal,
        c: Caller,
        data: &[u8],
        store: &mut impl Storage,
        invalidate: impl FnOnce(),
    ) -> Result<Vec<u8>> {
        let journal = sha256(&j.encode());
        if self.live.is_some_and(|r| r.journal != journal) {
            self.invalidate();
        }
        if j.current.rules.is_empty()
            || j.owner == [0; 32]
            || j.revision == 0
            || c.id == [0; 32]
            || (!c.admin && c.id != j.owner)
        {
            return Err(Error::Access);
        }
        let mut b = data.strip_prefix(PREFIX).ok_or(Error::Invalid)?;
        let op = take::<1>(&mut b)?[0];
        let old = store.load().inspect_err(|_| self.invalidate())?;
        if self.live.is_some_and(|r| Some(r) != old) {
            self.invalidate()
        }
        let verify_read = || -> Result<()> {
            if store.load()? != old {
                return Err(Error::Conflict);
            }
            Ok(())
        };
        let mut status = b"DNS1".to_vec();
        status.extend(j.owner);
        status.extend(j.revision.to_le_bytes());
        status.push(u8::from(self.live.is_some()));
        status.push(u8::from(old.is_some_and(|r| r.journal == journal)));
        if let Some(r) = old {
            status.extend(r.encode()?)
        }
        let mut context = self.salt.ok_or(Error::Unavailable)?.to_vec();
        context.extend(c.id);
        context.push(u8::from(c.admin));
        context.extend(journal);
        context.extend(&status);
        let ticket = sha256(&context);
        if op == 0 && b.is_empty() {
            verify_read().inspect_err(|_| self.invalidate())?;
            status.extend(ticket);
            return Ok(status);
        }
        if take::<32>(&mut b)? != ticket {
            return Err(Error::Conflict);
        }
        let (phase, policy) = match op {
            1 if c.id == j.owner => (Phase::Draft, Policy::decode(b)?),
            2 if c.admin => {
                let p = Policy::decode(b)?;
                let r = old.ok_or(Error::Conflict)?;
                if r.policy != p
                    || r.journal != journal
                    || !matches!(r.phase, Phase::Draft | Phase::Approved)
                    || (r.phase == Phase::Draft && r.actor != j.owner)
                {
                    return Err(Error::Conflict);
                }
                (Phase::Approved, p)
            }
            3 if b.is_empty() => (Phase::Revoked, old.ok_or(Error::Conflict)?.policy),
            4 => {
                let p = Policy::decode(b)?;
                let r = self.live.ok_or(Error::Unverified)?;
                if r.policy != p || r.phase != Phase::Approved {
                    return Err(Error::Conflict);
                }
                let Policy::TunOnlyUdpTcp53 { number, .. } = p;
                let mut out = b"DND1".to_vec();
                out.extend(number.to_le_bytes());
                out.extend(sha256(&p.encode()?));
                verify_read().inspect_err(|_| self.invalidate())?;
                return Ok(out);
            }
            _ => return Err(Error::Access),
        };
        let seq = old
            .map_or(0, |r| r.seq)
            .checked_add(1)
            .ok_or(Error::Conflict)?;
        let next = Row {
            phase,
            seq,
            journal,
            actor: c.id,
            policy,
        };
        self.invalidate();
        invalidate();
        self.salt.ok_or(Error::Unavailable)?;
        store.save(old, next)?;
        if store.load()? != Some(next) {
            return Err(Error::Storage);
        }
        if phase == Phase::Approved {
            self.live = Some(next)
        }
        Ok(b"DNA1".to_vec())
    }
}

/// A snapshot for explicit review only. Never cache a returned pair across operations.
pub struct Review {
    pub owner: Digest,
    pub revision: u64,
    pub confirmed: bool,
    pub current: bool,
    row: Option<Row>,
    ticket: Digest,
}
impl Review {
    pub fn policy(&self) -> Option<Policy> {
        self.row.map(|r| r.policy)
    }
    pub fn phase(&self) -> Phase {
        self.row.map_or(Phase::Empty, |r| r.phase)
    }
    pub fn sequence(&self) -> u64 {
        self.row.map_or(0, |r| r.seq)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut b = bytes.strip_prefix(b"DNS1").ok_or(Error::Invalid)?;
        let owner = take(&mut b)?;
        let revision = u64::from_le_bytes(take(&mut b)?);
        let [confirmed, current] = take(&mut b)?;
        if owner == [0; 32] || revision == 0 || confirmed > 1 || current > 1 {
            return Err(Error::Invalid);
        }
        let (row, ticket) = b.split_at(b.len().checked_sub(32).ok_or(Error::Invalid)?);
        let row = if row.is_empty() {
            None
        } else {
            Some(Row::decode(row)?)
        };
        let ticket = ticket.try_into().map_err(|_| Error::Invalid)?;
        if ticket == [0; 32]
            || (current == 1 && row.is_none())
            || (confirmed == 1 && (current == 0 || row.is_none_or(|r| r.phase != Phase::Approved)))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            owner,
            revision,
            confirmed: confirmed == 1,
            current: current == 1,
            row,
            ticket,
        })
    }
}
fn frame(op: u8, review: Option<&Review>, policy: Option<Policy>) -> Result<Vec<u8>> {
    let mut b = PREFIX.to_vec();
    b.push(op);
    if let Some(r) = review {
        b.extend(r.ticket)
    }
    if let Some(p) = policy {
        b.extend(p.encode()?)
    }
    Ok(b)
}
fn call(op: u8, r: Option<&Review>, p: Option<Policy>) -> Result<Vec<u8>> {
    let b = send_frame(None, &frame(op, r, p)?, 256, 15000)?;
    if b.len() == 18 {
        response(&b)?;
        return Err(Error::Unavailable);
    }
    Ok(b)
}
pub fn review() -> Result<Review> {
    Review::decode(&call(0, None, None)?)
}
pub enum Change {
    Draft(Policy),
    Approve(Policy),
    Revoke,
}
pub fn change(r: &Review, change: Change) -> Result<()> {
    let (op, p) = match change {
        Change::Draft(p) => (1, Some(p)),
        Change::Approve(p) => (2, Some(p)),
        Change::Revoke => (3, None),
    };
    if call(op, Some(r), p)? != b"DNA1" {
        return Err(Error::Unavailable);
    }
    Ok(())
}
fn pair(bytes: &[u8], expected: Policy) -> Result<(u64, Digest)> {
    let mut b = bytes.strip_prefix(b"DND1").ok_or(Error::Invalid)?;
    let id = u64::from_le_bytes(take(&mut b)?);
    let digest = take(&mut b)?;
    let Policy::TunOnlyUdpTcp53 { number, .. } = expected;
    if !b.is_empty() || id != number || digest == [0; 32] || digest != sha256(&expected.encode()?) {
        return Err(Error::Conflict);
    }
    Ok((id, digest))
}
/// Repeat with the original snapshot just before use. A conflict requires a new selection.
pub fn recheck(r: &Review, selected: Policy) -> Result<(u64, Digest)> {
    if !r.confirmed || r.policy() != Some(selected) {
        return Err(Error::Unverified);
    }
    pair(&call(4, Some(r), Some(selected))?, selected)
}
