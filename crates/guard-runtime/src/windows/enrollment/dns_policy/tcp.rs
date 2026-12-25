// SPDX-License-Identifier: GPL-3.0-only
//! Only this operation can create or replace a managed TCP draft.
use super::super::{Action, Decision, Profile, Record, Session, profile_status};
use super::*;

impl Row {
    pub(super) fn stamp(self, j: &Journal, salt: Option<Digest>) -> Result<Digest> {
        if self.phase != Phase::Approved || self.journal != sha256(&j.encode()) {
            return Err(Error::Conflict);
        }
        let mut bytes = b"TCP-DNS1".to_vec();
        bytes.extend(self.encode()?);
        bytes.extend(salt.ok_or(Error::Unavailable)?);
        Ok(sha256(&bytes))
    }
    fn matches(self, p: &Profile) -> bool {
        let Policy::TunOnlyUdpTcp53 { number, tunnel, .. } = self.policy;
        p.tun == tunnel
            && p.dns_profile == number
            && self
                .policy
                .encode()
                .is_ok_and(|bytes| sha256(&bytes) == p.dns)
    }
}

impl State {
    // Manual profiles have no service-owned resolver pair. They retain
    // their existing storage and revocation path, never a Gate input.
    pub(in crate::windows::enrollment) fn gate_policy(
        &self,
        j: &Journal,
        r: Record,
        p: &Profile,
    ) -> Option<Policy> {
        r.dns_binding?;
        (r.allows(j, p, Some(r)) && self.accepts(j, r, p)).then_some(self.live?.policy)
    }

    pub(in crate::windows::enrollment) fn accepts(
        &self,
        j: &Journal,
        r: Record,
        p: &Profile,
    ) -> bool {
        r.dns_binding.is_none_or(|stamp| {
            self.live.is_some_and(|row| {
                row.stamp(j, self.salt) == Ok(stamp) && p.user == j.owner && row.matches(p)
            })
        })
    }
}

impl Session {
    pub(super) fn tcp_request(
        &mut self,
        j: &Journal,
        r: Record,
        c: Caller,
        data: &[u8],
        store: &mut impl Storage,
        save: impl FnOnce(Record) -> Result<()>,
    ) -> Result<Vec<u8>> {
        let mut b = data.strip_prefix(PREFIX).ok_or(Error::Invalid)?;
        let op = take::<1>(&mut b)?[0];
        if op == 8 {
            if j.revision == 0 || c.id == [0; 32] || (!c.admin && c.id != j.owner) {
                return Err(Error::Access);
            }
            if b != r.ticket(j, self.ticket_nonce.ok_or(Error::Unavailable)?) {
                return Err(Error::Conflict);
            }
            let mode = if r.dns_binding.is_some() {
                2
            } else if r.phase == Phase::Empty {
                0
            } else {
                1
            };
            return Ok([b"DTM1".as_slice(), &[mode]].concat());
        }
        let dns_ticket = take::<32>(&mut b)?;
        let tcp_ticket = take::<32>(&mut b)?;
        if !matches!(op, 6 | 7)
            || tcp_ticket != r.ticket(j, self.ticket_nonce.ok_or(Error::Unavailable)?)
        {
            return Err(Error::Conflict);
        }
        let p = Profile::decode(b)?;
        let row = self.policy.live.ok_or(Error::Unverified)?;
        // Reuse the read-only handler, including caller, exact session ticket and second read.
        let mut q = PREFIX.to_vec();
        q.push(4);
        q.extend(dns_ticket);
        q.extend(row.policy.encode()?);
        self.policy.handle(j, c, &q, store, || unreachable!())?;
        if p.user != j.owner || !row.matches(&p) {
            return Err(Error::Conflict);
        }
        let stamp = row.stamp(j, self.policy.salt)?;
        if op == 6 {
            if r.dns_binding != Some(stamp)
                || !matches!(r.phase, Phase::Draft | Phase::Approved)
                || r.profile != p.fingerprint()?
            {
                return Err(Error::Conflict);
            }
        } else {
            r.transition_to(true)?;
            // The unbound intermediate is local only. Commit exactly one bound record.
            let mut base = r;
            base.dns_binding = None;
            let mut next = base.next(j, c.id, c.admin, Action::Draft(p))?;
            next.dns_binding = Some(stamp);
            self.active.invalidate();
            self.ticket_nonce = super::nonce();
            self.ticket_nonce.ok_or(Error::Unavailable)?;
            save(next)?;
        }
        Ok(b"DTB1".to_vec())
    }
}

fn send(op: u8, dns: &Review, tcp: &Decision, p: &Profile) -> Result<()> {
    if !dns.confirmed
        || dns.owner != tcp.owner
        || p.user != tcp.owner
        || dns.revision != tcp.revision
        || dns.row.is_none_or(|row| !row.matches(p))
    {
        return Err(Error::Conflict);
    }
    p.fingerprint()?;
    let mut b = frame(op, Some(dns), None)?;
    b.extend(tcp.ticket);
    b.extend(p.encode());
    let reply = send_frame(None, &b, 18, 15000)?;
    if reply.len() == 18 {
        response(&reply)?;
    }
    if reply != b"DTB1" {
        return Err(Error::Unavailable);
    }
    Ok(())
}

/// Save an explicitly selected service-bound draft. Never retry via manual Draft.
pub fn bind_tcp(dns: &Review, previous: &Decision, p: &Profile) -> Result<Decision> {
    send(7, dns, previous, p)?;
    let next = profile_status()?;
    if next.phase != Phase::Draft
        || next.confirmed
        || Some(next.sequence) != previous.sequence.checked_add(1)
        || next.fingerprint != p.fingerprint()?
    {
        return Err(Error::Conflict);
    }
    check_tcp(dns, &next, p)?;
    Ok(next)
}

/// Verify association only. Live TCP confirmation still requires a fresh profile_status().
pub fn check_tcp(dns: &Review, current: &Decision, p: &Profile) -> Result<()> {
    if current.fingerprint != p.fingerprint()?
        || !matches!(current.phase, Phase::Draft | Phase::Approved)
    {
        return Err(Error::Conflict);
    }
    send(6, dns, current, p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpMode {
    Empty,
    Manual,
    Bound,
}

pub(super) fn decode_mode(reply: &[u8]) -> Result<TcpMode> {
    match reply {
        b"DTM1\x00" => Ok(TcpMode::Empty),
        b"DTM1\x01" => Ok(TcpMode::Manual),
        b"DTM1\x02" => Ok(TcpMode::Bound),
        _ => Err(Error::Unsupported),
    }
}
/// Read-only capability and storage check, authenticated against the TCP snapshot.
pub fn tcp_mode(tcp: &Decision) -> Result<TcpMode> {
    let mut b = PREFIX.to_vec();
    b.push(8);
    b.extend(tcp.ticket);
    let response_bytes = send_frame(None, &b, 18, 15000)?;
    if response_bytes.len() == 18 {
        response(&response_bytes)?;
    }
    decode_mode(&response_bytes)
}
