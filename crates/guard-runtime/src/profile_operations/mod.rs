// SPDX-License-Identifier: GPL-3.0-only
//! Optional operation receipts. V1 is separate from the existing VGQ2 exchange.
//! A recorded transition is historical evidence only, never current authority.
pub mod client;
pub mod ledger;
#[cfg(test)]
mod tests;

pub type Digest = [u8; 32];
pub type Id = [u8; 16];
pub const VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    Invalid,
    Access,
    Conflict,
    Unsupported,
    Unknown,
    Storage,
}
pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    Approve = 1,
    Revoke = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target {
    pub owner: Digest,
    pub profile: Digest,
    pub revision: u64,
    pub sequence: u64,
    pub kind: Kind,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Operation {
    pub id: Id,
    pub target: Target,
}

impl Operation {
    pub fn validate(self) -> Result<Self> {
        let t = self.target;
        if self.id == [0; 16]
            || t.owner == [0; 32]
            || t.profile == [0; 32]
            || t.revision == 0
            || t.sequence == u64::MAX
        {
            return Err(Failure::Invalid);
        }
        Ok(self)
    }
    // The restart handle contains no ticket, profile fields, token or authority.
    pub fn encode(self) -> [u8; 101] {
        let t = self.target;
        let mut b = [0; 101];
        b[..4].copy_from_slice(b"VGO1");
        b[4..20].copy_from_slice(&self.id);
        b[20..52].copy_from_slice(&t.owner);
        b[52..84].copy_from_slice(&t.profile);
        b[84..92].copy_from_slice(&t.revision.to_le_bytes());
        b[92..100].copy_from_slice(&t.sequence.to_le_bytes());
        b[100] = t.kind as u8;
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 101 || &b[..4] != b"VGO1" {
            return Err(Failure::Invalid);
        }
        let kind = match b[100] {
            1 => Kind::Approve,
            2 => Kind::Revoke,
            _ => return Err(Failure::Invalid),
        };
        // Exact size checked above.
        Self {
            id: b[4..20].try_into().unwrap(),
            target: Target {
                owner: b[20..52].try_into().unwrap(),
                profile: b[52..84].try_into().unwrap(),
                revision: u64::from_le_bytes(b[84..92].try_into().unwrap()),
                sequence: u64::from_le_bytes(b[92..100].try_into().unwrap()),
                kind,
            },
        }
        .validate()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    PendingOrUnknown,
    Recorded,
    Rejected,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Receipt {
    pub operation: Operation,
    pub outcome: Outcome,
}

impl Target {
    // Derive from authenticated state and the actual action, not an asserted digest.
    pub fn from_action(
        d: &crate::approval::Decision,
        action: &crate::approval::Action,
    ) -> Result<Self> {
        use crate::approval::Action;
        let kind = match action {
            Action::Approve(p)
                if p.user == d.owner
                    && p.fingerprint().map_err(|_| Failure::Invalid)? == d.fingerprint =>
            {
                Kind::Approve
            }
            Action::Revoke => Kind::Revoke,
            _ => return Err(Failure::Conflict),
        };
        Ok(Self {
            owner: d.owner,
            profile: d.fingerprint,
            revision: d.revision,
            sequence: d.sequence,
            kind,
        })
    }
}

#[cfg(windows)]
pub use crate::windows::enrollment::operations::{
    ArchiveReview, ArchiveState, Tracking, archive_unknown, change_tracked, operation_status,
    review_archive, tracking_available,
};
