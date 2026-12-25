// SPDX-License-Identifier: GPL-3.0-only
//! Administrative maintenance only. Never feed an archived request to apply().
use super::{Decision, Error, Identity, Result, error, registry::Backend, response, transport};

const REVIEW: &[u8] = b"VGQ2\x08AR1";
const ARCHIVE: &[u8] = b"VGQ2\x09AR1";
const REPLY: &[u8] = b"VGAR1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ArchiveState {
    Available = 0,
    Full = 1,
    Archived = 2,
    Exhausted = 3,
}

#[derive(Debug)]
pub struct ArchiveReview {
    state: ArchiveState,
    owner: [u8; 32],
    stamp: [u8; 32],
}
impl ArchiveReview {
    pub fn state(&self) -> ArchiveState {
        self.state
    }
    fn request(self) -> Result<Vec<u8>> {
        if self.state != ArchiveState::Full {
            return Err(Error::Conflict);
        }
        let mut b = ARCHIVE.to_vec();
        b.extend(self.owner);
        b.extend(self.stamp);
        Ok(b)
    }
}

pub(super) fn handles(b: &[u8]) -> bool {
    b.starts_with(&REVIEW[..5]) || b.starts_with(&ARCHIVE[..5])
}
pub(super) fn handle(
    data: &[u8],
    who: Identity,
    ticket: [u8; 32],
    store: &mut impl Backend,
) -> Result<Vec<u8>> {
    if !who.admin || who.owner == [0; 32] || who.actor == [0; 32] {
        return Err(Error::Access);
    }
    let committing = data.starts_with(ARCHIVE);
    if data != REVIEW && !(committing && data.len() == ARCHIVE.len() + 64) {
        return Err(Error::Unsupported);
    }
    if committing && data[8..40] != who.owner {
        return Err(Error::Access);
    }
    let mut h = store.read().map_err(error)?;
    if committing {
        if data[40..] != h.stamp(who.actor, ticket) {
            return Err(Error::Conflict);
        }
        h.archive_full().map_err(error)?;
        // One replacement of the existing protected value. An error after
        // publication is ambiguous; only a new inspection can resolve it.
        store.save(&h).map_err(|_| Error::Unavailable)?;
        if store.read().map_err(|_| Error::Unavailable)? != h {
            return Err(Error::Unavailable);
        }
    }
    let mut reply = REPLY.to_vec();
    reply.push(h.state() as u8);
    reply.extend(who.owner);
    reply.extend(h.stamp(who.actor, ticket));
    Ok(reply)
}

fn decode(b: &[u8], owner: [u8; 32]) -> Result<ArchiveReview> {
    if b.len() == 18 {
        return Err(match response(b) {
            Err(Error::Invalid | Error::Unsupported) => Error::Unsupported,
            Err(e) => e,
            Ok(_) => Error::Unavailable,
        });
    }
    if b.len() != 70 || !b.starts_with(REPLY) {
        return Err(Error::Unsupported);
    }
    if owner == [0; 32] || b[6..38] != owner {
        return Err(Error::Access);
    }
    let state = match b[5] {
        0 => ArchiveState::Available,
        1 => ArchiveState::Full,
        2 => ArchiveState::Archived,
        3 => ArchiveState::Exhausted,
        _ => return Err(Error::Unsupported),
    };
    Ok(ArchiveReview {
        state,
        owner,
        stamp: b[38..].try_into().unwrap(),
    })
}
pub fn review_archive(d: &Decision) -> Result<ArchiveReview> {
    decode(&transport(REVIEW)?, d.owner)
}
pub fn archive_unknown(review: ArchiveReview) -> Result<()> {
    let owner = review.owner;
    let request = review.request()?;
    let b = transport(&request)?;
    if decode(&b, owner)?.state != ArchiveState::Archived {
        return Err(Error::Unavailable);
    }
    Ok(())
}

#[test]
fn legacy_and_wrong_responses_do_not_authorize_recovery() {
    let owner = [3; 32];
    for b in [&b"VGOC2"[..], &super::reply(Err(Error::Invalid)), &[0; 70]] {
        assert_eq!(decode(b, owner).unwrap_err(), Error::Unsupported);
    }
    let mut b = REPLY.to_vec();
    b.push(0);
    b.extend(owner);
    b.extend([7; 32]);
    assert_eq!(decode(&b, [1; 32]).unwrap_err(), Error::Access);
    assert_eq!(decode(&b, owner).unwrap().request(), Err(Error::Conflict));
    b[5] = 1;
    assert_eq!(decode(&b, owner).unwrap().request().unwrap().len(), 72);
}
