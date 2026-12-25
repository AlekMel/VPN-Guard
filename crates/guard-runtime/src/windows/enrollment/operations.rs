// SPDX-License-Identifier: GPL-3.0-only
//! Extension of VGQ2 behind the existing machine-only dispatcher.
use super::*;
use crate::profile_operations::{
    Failure, Kind, Operation, Outcome, Receipt, Target, client,
    ledger::{self, Identity, Store},
};
use std::path::Path;
mod recovery;
pub use recovery::{ArchiveReview, ArchiveState, archive_unknown, review_archive};
mod registry;
pub(super) use registry::Registry;
#[cfg(test)]
mod tests;

const CAPS: &[u8] = b"VGQ2\x04";
const QUERY: &[u8] = b"VGQ2\x05";
const LEGACY: &[u8] = b"VGQ2\x06";
const SUBMIT: &[u8] = b"VGQ2\x07";
const SUPPORTED: &[u8] = b"VGOC2";

pub(super) fn capacity(data: &[u8], store: &Registry) -> Result<()> {
    if data == CAPS {
        store.capacity().map_err(error)?
    }
    Ok(())
}
pub(super) fn handles(b: &[u8]) -> bool {
    recovery::handles(b)
        || b.starts_with(CAPS)
        || b.starts_with(QUERY)
        || b.starts_with(LEGACY)
        || b.starts_with(SUBMIT)
}
pub(super) fn caller(j: &Journal, actor: [u8; 32], admin: bool) -> Identity {
    Identity {
        owner: j.owner,
        actor,
        admin,
    }
}
fn error(e: Failure) -> Error {
    match e {
        Failure::Invalid => Error::Invalid,
        Failure::Access => Error::Access,
        Failure::Conflict => Error::Conflict,
        Failure::Unsupported => Error::Unsupported,
        Failure::Unknown => Error::Unavailable,
        Failure::Storage => Error::Storage,
    }
}
fn encode(r: Receipt) -> Vec<u8> {
    let mut b = b"VGOR1".to_vec();
    b.extend(r.operation.encode());
    b.push(match r.outcome {
        Outcome::Recorded => 1,
        Outcome::Rejected => 2,
        Outcome::PendingOrUnknown => 0,
    });
    b
}
fn decode(b: &[u8], op: Operation) -> Result<Outcome> {
    if b.len() == 18 {
        response(b)?;
        return Err(Error::Unavailable);
    }
    if b.len() != 107 || !b.starts_with(b"VGOR1") || b[5..106] != op.encode() {
        return Err(Error::Unavailable);
    }
    match b[106] {
        0 => Ok(Outcome::PendingOrUnknown),
        1 => Ok(Outcome::Recorded),
        2 => Ok(Outcome::Rejected),
        _ => Err(Error::Unavailable),
    }
}

pub(super) fn handle(
    session: &mut Session,
    j: &Journal,
    record: Record,
    who: Identity,
    data: &[u8],
    store: &mut impl registry::Backend,
    save: impl FnOnce(Record) -> Result<()>,
) -> Result<Vec<u8>> {
    if who.owner != j.owner
        || j.revision == 0
        || who.actor == [0; 32]
        || (!who.admin && who.actor != j.owner)
    {
        return Err(Error::Access);
    }
    if recovery::handles(data) {
        if !who.admin {
            return Err(Error::Access);
        }
        let ticket = record.ticket(j, session.ticket_nonce.ok_or(Error::Unavailable)?);
        return recovery::handle(data, who, ticket, store);
    }
    if data.starts_with(LEGACY) {
        return Err(Error::Unsupported);
    }
    if data == CAPS {
        let (prefix, revoke_only) = store.read().and_then(|h| h.offer()).map_err(error)?;
        let mut reply = SUPPORTED.to_vec();
        reply.extend(prefix);
        reply.push(u8::from(revoke_only));
        return Ok(reply);
    }
    let store = &mut registry::Rolling(store);
    let mut tail = data
        .strip_prefix(QUERY)
        .or_else(|| data.strip_prefix(SUBMIT))
        .ok_or(Error::Invalid)?;
    let op = Operation::decode(&take::<101>(&mut tail)?).map_err(error)?;
    if data.starts_with(QUERY) {
        if !tail.is_empty() {
            return Err(Error::Invalid);
        }
        return ledger::query(store, who, op).map(encode).map_err(error);
    }
    if op.target.owner != j.owner || op.target.kind == Kind::Approve && !who.admin {
        return Err(Error::Access);
    }
    // Decode the original action even on replay. The live ticket is needed
    // only for a new transition. A replay can only return historical evidence.
    let mut body = tail.strip_prefix(b"VGQ2").ok_or(Error::Invalid)?;
    let code = take::<1>(&mut body)?[0];
    let ticket = take::<32>(&mut body)?;
    match (code, op.target.kind) {
        (2, Kind::Approve) => {
            let p = Profile::decode(body)?;
            if p.user != j.owner || p.fingerprint()? != op.target.profile {
                return Err(Error::Conflict);
            }
        }
        (3, Kind::Revoke) if body.is_empty() => {}
        _ => return Err(Error::Conflict),
    }
    if store.lookup(op.id).map_err(error)?.is_some() {
        return ledger::query(store, who, op).map(encode).map_err(error);
    }
    if ticket != record.ticket(j, session.ticket_nonce.ok_or(Error::Unavailable)?) {
        return Err(Error::Conflict);
    }
    let action = parse(tail, ticket)?.ok_or(Error::Invalid)?;
    record.next(j, who.actor, who.admin, action)?;
    let actual = Target {
        owner: j.owner,
        profile: record.profile,
        revision: j.revision,
        sequence: record.seq,
        kind: op.target.kind,
    };
    let mut attempted = false;
    ledger::execute(store, who, op, actual, || {
        match session.apply(j, record, who.actor, who.admin, tail, |next| {
            attempted = true;
            save(next)
        }) {
            Ok(_) => Outcome::Recorded,
            Err(_) if attempted => Outcome::PendingOrUnknown,
            Err(_) => Outcome::Rejected,
        }
    })
    .map(encode)
    .map_err(error)
}

fn transport(data: &[u8]) -> Result<Vec<u8>> {
    send_frame(None, data, 107, 15000)
}

fn lookup(op: Operation, send: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<Outcome> {
    let mut data = QUERY.to_vec();
    data.extend(op.encode());
    decode(&send(&data)?, op)
}

pub fn operation_status(current: &Decision, op: Operation) -> Result<Outcome> {
    if op.target.owner != current.owner {
        return Err(Error::Access);
    }
    lookup(op, transport)
}

// Negotiate during a cancellable read, not in the write worker. Losing
// this read must never leave a worker that later starts a submission.
#[derive(Debug)]
pub struct Tracking {
    prefix: [u8; 8],
    revoke_only: bool,
}
fn probe(send: impl FnOnce(&[u8]) -> Result<Vec<u8>>) -> Result<Tracking> {
    let b = send(CAPS)?;
    if let Some(payload) = b.strip_prefix(SUPPORTED) {
        if payload.len() != 9
            || payload[8] > 1
            || payload[..2] == [0; 2]
            || payload[2..8] == [0; 6]
            || payload[2..8] == [255; 6]
        {
            return Err(Error::Unsupported);
        }
        return Ok(Tracking {
            prefix: payload[..8].try_into().unwrap(),
            revoke_only: payload[8] == 1,
        });
    }
    if b.len() == 18 {
        match response(&b) {
            Err(Error::Access) => return Err(Error::Access),
            Err(Error::Storage) => return Err(Error::Storage),
            _ => {}
        }
    }
    Err(Error::Unsupported)
}
pub fn tracking_available() -> Result<Tracking> {
    probe(transport)
}

fn submit(
    tracking: Tracking,
    previous: &Decision,
    action: Action,
    send: impl FnOnce(&[u8], &[u8; 101]) -> Result<Vec<u8>>,
) -> Result<Operation> {
    let target = Target::from_action(previous, &action).map_err(error)?;
    if tracking.revoke_only && target.kind != Kind::Revoke {
        return Err(Error::Storage);
    }
    let mut id = client::system_id().map_err(error)?;
    id[..8].copy_from_slice(&tracking.prefix);
    let op = Operation { id, target }.validate().map_err(error)?;
    let mut data = SUBMIT.to_vec();
    data.extend(op.encode());
    data.extend(b"VGQ2");
    data.push(if target.kind == Kind::Approve { 2 } else { 3 });
    data.extend(previous.ticket);
    if let Action::Approve(p) = action {
        data.extend(p.encode())
    }
    if data.len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let reply = send(&data, &op.encode())?;
    if decode(&reply, op) != Ok(Outcome::Recorded) {
        return Err(Error::Unavailable);
    }
    Ok(op)
}

pub fn change_tracked(
    tracking: Tracking,
    previous: &Decision,
    action: Action,
    path: &Path,
) -> Result<(Decision, Operation)> {
    let op = submit(tracking, previous, action, |data, handle| {
        send_frame_ready(None, data, 107, 15000, || {
            client::remember(path, handle).map_err(error)
        })
    })?;
    let d = profile_status().map_err(|_| Error::Unavailable)?;
    let approve = op.target.kind == Kind::Approve;
    let phase = if approve {
        Phase::Approved
    } else {
        Phase::Revoked
    };
    if d.sequence != previous.sequence + 1
        || d.owner != previous.owner
        || d.revision != previous.revision
        || d.fingerprint != previous.fingerprint
        || d.phase != phase
        || d.confirmed != approve
    {
        return Err(Error::Unavailable);
    }
    Ok((d, op))
}
