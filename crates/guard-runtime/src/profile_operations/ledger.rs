// SPDX-License-Identifier: GPL-3.0-only
use super::{Digest, Failure, Id, Kind, Operation, Outcome, Receipt, Result};

// Construct from the authenticated caller and the current journal, never wire fields.
#[derive(Clone, Copy)]
pub struct Identity {
    pub owner: Digest,
    pub actor: Digest,
    pub admin: bool,
}
impl Identity {
    fn authorize(self, op: Operation) -> Result<()> {
        op.validate()?;
        if self.actor == [0; 32]
            || self.owner != op.target.owner
            || (!self.admin && (self.actor != self.owner || op.target.kind == Kind::Approve))
        {
            return Err(Failure::Access);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub actor: Digest,
    pub receipt: Receipt,
}

// Server-owned storage. Reserve must durably insert if absent across processes.
// Finish must compare-and-set PendingOrUnknown for exactly this actor and op.
// Fail closed on corruption/full store, never silently evict or reuse an ID.
pub trait Store {
    fn lookup(&self, id: Id) -> Result<Option<Entry>>;
    fn reserve(&mut self, entry: Entry) -> Result<()>;
    fn finish(&mut self, entry: Entry) -> Result<()>;
}

pub fn query(store: &impl Store, who: Identity, op: Operation) -> Result<Receipt> {
    who.authorize(op)?;
    let entry = store.lookup(op.id)?.ok_or(Failure::Unknown)?;
    if entry.actor != who.actor {
        return Err(Failure::Access);
    }
    if entry.receipt.operation != op {
        return Err(Failure::Conflict);
    }
    Ok(entry.receipt)
}

// payload is derived independently from the decoded action and its expected
// context. For a first submission apply must still enforce the live ticket,
// policy and image checks under the existing service serialization.
pub fn execute(
    store: &mut impl Store,
    who: Identity,
    op: Operation,
    payload: super::Target,
    apply: impl FnOnce() -> Outcome,
) -> Result<Receipt> {
    who.authorize(op)?;
    if payload != op.target {
        return Err(Failure::Conflict);
    }
    if store.lookup(op.id)?.is_some() {
        return query(store, who, op);
    }
    let mut entry = Entry {
        actor: who.actor,
        receipt: Receipt {
            operation: op,
            outcome: Outcome::PendingOrUnknown,
        },
    };
    store.reserve(entry)?;
    entry.receipt.outcome = apply();
    if entry.receipt.outcome != Outcome::PendingOrUnknown {
        store.finish(entry).map_err(|_| Failure::Unknown)?;
    }
    Ok(entry.receipt)
}

// Reference adapter for an already provisioned, service-only, local directory.
// No user-supplied path strings. Two immutable files avoid overwriting a claim.
// Checksum detects torn records, not tampering. ACL and serialization are external.
pub struct Files(pub std::path::PathBuf);
impl Files {
    fn path(&self, id: Id, done: bool) -> std::path::PathBuf {
        self.0.join(format!(
            "{:032x}.{}",
            u128::from_be_bytes(id),
            if done { "done" } else { "claim" }
        ))
    }
    fn read(&self, id: Id, done: bool) -> Result<Option<Entry>> {
        use std::io::Read;
        let mut f = match std::fs::File::open(self.path(id, done)) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Failure::Storage),
        };
        let mut b = [0; 166];
        f.read_exact(&mut b).map_err(|_| Failure::Storage)?;
        if f.read(&mut [0]).map_err(|_| Failure::Storage)? != 0
            || crate::sha256(&b[..134]) != b[134..]
        {
            return Err(Failure::Storage);
        }
        let operation = Operation::decode(&b[..101])?;
        if operation.id != id {
            return Err(Failure::Storage);
        }
        let outcome = match (done, b[133]) {
            (false, 0) => Outcome::PendingOrUnknown,
            (true, 1) => Outcome::Recorded,
            (true, 2) => Outcome::Rejected,
            _ => return Err(Failure::Storage),
        };
        Ok(Some(Entry {
            actor: b[101..133].try_into().unwrap(),
            receipt: Receipt { operation, outcome },
        }))
    }
    fn insert(&self, e: Entry, done: bool) -> Result<()> {
        use std::io::Write;
        let mut b = e.receipt.operation.validate()?.encode().to_vec();
        b.extend(e.actor);
        b.push(match (done, e.receipt.outcome) {
            (false, Outcome::PendingOrUnknown) => 0,
            (true, Outcome::Recorded) => 1,
            (true, Outcome::Rejected) => 2,
            _ => return Err(Failure::Invalid),
        });
        b.extend(crate::sha256(&b));
        let mut f = std::fs::File::create_new(self.path(e.receipt.operation.id, done))
            .map_err(|_| Failure::Storage)?;
        f.write_all(&b)
            .and_then(|_| f.sync_all())
            .map_err(|_| Failure::Storage)
    }
}
impl Store for Files {
    fn lookup(&self, id: Id) -> Result<Option<Entry>> {
        let first = self.read(id, false)?;
        match (first, self.read(id, true)?) {
            (a, None) => Ok(a),
            (Some(a), Some(b))
                if a.actor == b.actor && a.receipt.operation == b.receipt.operation =>
            {
                Ok(Some(b))
            }
            _ => Err(Failure::Storage),
        }
    }
    fn reserve(&mut self, entry: Entry) -> Result<()> {
        self.insert(entry, false)
    }
    fn finish(&mut self, entry: Entry) -> Result<()> {
        let mut expected = entry;
        expected.receipt.outcome = Outcome::PendingOrUnknown;
        if self.lookup(entry.receipt.operation.id)? != Some(expected) {
            return Err(Failure::Conflict);
        }
        self.insert(entry, true)
    }
}
