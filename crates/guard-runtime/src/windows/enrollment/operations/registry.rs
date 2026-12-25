// SPDX-License-Identifier: GPL-3.0-only
//! Single SCM writer. The value inherits the machine service key ACL.
//! No path, profile, credentials, or ticket is stored. Terminal rows expire, but the ID counter never wraps.
use super::{Operation, Outcome, Receipt, Store, wide};
use crate::profile_operations::{Failure, Id, Result, ledger::Entry};
use windows_sys::Win32::{Foundation::ERROR_FILE_NOT_FOUND, System::Registry::*};

const LIMIT: usize = 1024;
const ROW: usize = 134;
const NAME: &str = "GuardVpnReceiptsV1";
pub(in crate::windows::enrollment) struct Registry(pub(in crate::windows::enrollment) HKEY);

// The service dispatcher checks its token before entering this handler.
// Use account-bound DPAPI, never CRYPTPROTECT_LOCAL_MACHINE. No UI or plaintext fallback.
const MAX_BLOB: usize = 44 + ROW * MAX_ROWS * 2 + 8192;
fn transform(b: &mut [u8], seal: bool) -> Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        pbData: b.as_mut_ptr(),
        cbData: b.len().try_into().map_err(|_| Failure::Storage)?,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        pbData: null_mut(),
        cbData: 0,
    };
    // SAFETY: user mode. Synchronous DPAPI calls borrow a live, bounded input.
    // On success copy the returned LocalAlloc buffer, then release it once.
    unsafe {
        let ok = if seal {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(Failure::Storage);
        }
        let n = out.cbData as usize;
        let result = if (1..=MAX_BLOB).contains(&n) {
            Ok(std::slice::from_raw_parts(out.pbData, n).to_vec())
        } else {
            Err(Failure::Storage)
        };
        LocalFree(out.pbData.cast());
        result
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::windows::enrollment) struct History {
    rows: Vec<Entry>,
    archive: Vec<Entry>,
    // Top 16 bits: namespace absent from ALL migrated IDs. Low 48 bits:
    // next reservation. Never wrap or move backwards on compaction.
    next: u64,
}
const MASK: u64 = (1 << 48) - 1;
const MAX_ROWS: usize = LIMIT + 1; // emergency revoke if all ordinary slots are pending
fn prefix(id: Id) -> u64 {
    u64::from_be_bytes(id[..8].try_into().unwrap())
}
impl History {
    fn migrate(rows: Vec<Entry>) -> Result<Self> {
        let used: std::collections::BTreeSet<_> = rows
            .iter()
            .map(|r| prefix(r.receipt.operation.id) >> 48)
            .collect();
        let ns = (1..=u16::MAX as u64)
            .find(|n| !used.contains(n))
            .ok_or(Failure::Storage)?;
        Ok(Self {
            rows,
            archive: Vec::new(),
            next: (ns << 48) | 1,
        })
    }
    pub(super) fn state(&self) -> super::ArchiveState {
        use super::ArchiveState::*;
        if self.next & MASK == MASK {
            return Exhausted;
        }
        match (self.archive.is_empty(), self.offer().is_err()) {
            (true, true) => Full,
            (true, false) => Available,
            (false, false) => Archived,
            (false, true) => Exhausted,
        }
    }
    pub(super) fn archive_full(&mut self) -> Result<()> {
        if self.state() != super::ArchiveState::Full {
            return Err(Failure::Conflict);
        }
        self.archive = std::mem::take(&mut self.rows);
        Ok(())
    }
    pub(super) fn stamp(&self, actor: [u8; 32], ticket: [u8; 32]) -> [u8; 32] {
        let mut b = pack(self);
        b.extend(actor);
        b.extend(ticket);
        crate::sha256(&b)
    }
    pub(super) fn offer(&self) -> Result<([u8; 8], bool)> {
        let pending = self
            .rows
            .iter()
            .filter(|r| r.receipt.outcome == Outcome::PendingOrUnknown)
            .count();
        let index = self.next & MASK;
        if pending >= MAX_ROWS || index == MASK {
            return Err(Failure::Storage);
        }
        Ok((
            self.next.to_be_bytes(),
            pending >= LIMIT || index == MASK - 1,
        ))
    }
    fn insert(&mut self, entry: Entry) -> Result<()> {
        let op = entry.receipt.operation.validate()?;
        if entry.actor == [0; 32]
            || entry.receipt.outcome != Outcome::PendingOrUnknown
            || prefix(op.id) != self.next
        {
            return Err(Failure::Conflict);
        }
        let (_, only_revoke) = self.offer()?;
        if only_revoke && op.target.kind != crate::profile_operations::Kind::Revoke {
            return Err(Failure::Storage);
        }
        // Preflight the full change before mutation. Evict only terminal receipts.
        let limit = if only_revoke { MAX_ROWS } else { LIMIT };
        while self.rows.len() >= limit {
            let at = self
                .rows
                .iter()
                .position(|r| r.receipt.outcome != Outcome::PendingOrUnknown)
                .ok_or(Failure::Storage)?;
            self.rows.remove(at);
        }
        self.rows.push(entry);
        self.next += 1;
        Ok(())
    }
}
fn pack(history: &History) -> Vec<u8> {
    let mut b = if history.archive.is_empty() {
        b"VGL2"
    } else {
        b"VGL3"
    }
    .to_vec();
    b.extend(history.next.to_be_bytes());
    for row in history.archive.iter().chain(&history.rows) {
        b.extend(row.receipt.operation.encode());
        b.extend(row.actor);
        b.push(match row.receipt.outcome {
            Outcome::PendingOrUnknown => 0,
            Outcome::Recorded => 1,
            Outcome::Rejected => 2,
        });
    }
    b.extend(crate::sha256(&b));
    b
}
fn unpack(b: &[u8]) -> Result<History> {
    if b.len() < 36
        || b.len() > 44 + ROW * MAX_ROWS * 2
        || crate::sha256(&b[..b.len() - 32]) != b[b.len() - 32..]
    {
        return Err(Failure::Storage);
    }
    let (offset, next) = match &b[..4] {
        b"VGL1" if b.len() <= 36 + ROW * LIMIT => (4, None),
        b"VGL2" if (44..=44 + ROW * MAX_ROWS).contains(&b.len()) => {
            (12, Some(u64::from_be_bytes(b[4..12].try_into().unwrap())))
        }
        b"VGL3" if b.len() >= 44 + ROW * MAX_ROWS => {
            (12, Some(u64::from_be_bytes(b[4..12].try_into().unwrap())))
        }
        _ => return Err(Failure::Storage),
    };
    let mut rows = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for row in b[offset..b.len() - 32].chunks(ROW) {
        if row.len() != ROW {
            return Err(Failure::Storage);
        }
        let operation = Operation::decode(&row[..101]).map_err(|_| Failure::Storage)?;
        let actor = row[101..133].try_into().unwrap();
        if actor == [0; 32] || !ids.insert(operation.id) {
            return Err(Failure::Storage);
        }
        let outcome = match row[133] {
            0 => Outcome::PendingOrUnknown,
            1 => Outcome::Recorded,
            2 => Outcome::Rejected,
            _ => return Err(Failure::Storage),
        };
        rows.push(Entry {
            actor,
            receipt: Receipt { operation, outcome },
        });
    }
    let Some(next) = next else {
        return History::migrate(rows);
    };
    if next >> 48 == 0 || next & MASK == 0 {
        return Err(Failure::Storage);
    }
    let mut last = 0;
    for row in &rows {
        let n = prefix(row.receipt.operation.id);
        if n >> 48 == next >> 48 {
            if n <= last || n >= next || n & MASK == 0 {
                return Err(Failure::Storage);
            }
            last = n;
        } else if last != 0 {
            return Err(Failure::Storage);
        }
    }
    // VGL3 has one immutable block followed by ordinary rolling receipts.
    // Validate ordering and uniqueness across BOTH sections before splitting.
    let archive = if b.starts_with(b"VGL3") {
        if rows[..MAX_ROWS]
            .iter()
            .any(|e| e.receipt.outcome != Outcome::PendingOrUnknown)
        {
            return Err(Failure::Storage);
        }
        rows.drain(..MAX_ROWS).collect()
    } else {
        Vec::new()
    };
    Ok(History {
        rows,
        archive,
        next,
    })
}

pub(in crate::windows::enrollment) trait Backend {
    fn read(&self) -> Result<History>;
    fn save(&mut self, history: &History) -> Result<()>;
}
impl Registry {
    pub(super) fn capacity(&self) -> Result<()> {
        self.read()?.offer().map(|_| ())
    }
}
impl Backend for Registry {
    fn read(&self) -> Result<History> {
        let mut b = vec![0; MAX_BLOB];
        let mut n = b.len() as u32;
        // SAFETY: user mode. The service owns the open key throughout exchange.
        // RegGetValueW receives the exact byte capacity of a live vector.
        let rc = unsafe {
            RegGetValueW(
                self.0,
                std::ptr::null(),
                wide(NAME).as_ptr(),
                RRF_RT_REG_BINARY,
                std::ptr::null_mut(),
                b.as_mut_ptr().cast(),
                &mut n,
            )
        };
        match rc {
            ERROR_FILE_NOT_FOUND => History::migrate(vec![]),
            0 => unpack(&transform(&mut b[..n as usize], false)?),
            _ => Err(Failure::Storage),
        }
    }
    fn save(&mut self, rows: &History) -> Result<()> {
        let mut b = pack(rows);
        if &unpack(&b)? != rows {
            return Err(Failure::Storage);
        }
        let b = transform(&mut b, true)?;
        // SAFETY: user mode. Owned service key and initialized binary buffer
        // remain live through synchronous write and flush. No IPC-derived key names.
        unsafe {
            if RegSetValueExW(
                self.0,
                wide(NAME).as_ptr(),
                0,
                REG_BINARY,
                b.as_ptr(),
                b.len() as u32,
            ) != 0
                || RegFlushKey(self.0) != 0
            {
                return Err(Failure::Storage);
            }
        }
        if &self.read()? != rows {
            return Err(Failure::Storage);
        }
        Ok(())
    }
}
pub(super) struct Rolling<'a, T>(pub &'a mut T);
impl<T: Backend> Store for Rolling<'_, T> {
    fn lookup(&self, id: Id) -> Result<Option<Entry>> {
        let h = self.0.read()?;
        Ok(h.rows
            .into_iter()
            .chain(h.archive)
            .find(|r| r.receipt.operation.id == id))
    }
    fn reserve(&mut self, entry: Entry) -> Result<()> {
        let mut history = self.0.read()?;
        history.insert(entry)?;
        // Persist the new fence, victim removal and claim in a single snapshot
        // before any action. Never recycle the generation after uncertain commit.
        self.0.save(&history)
    }
    fn finish(&mut self, entry: Entry) -> Result<()> {
        let mut history = self.0.read()?;
        let mut pending = entry;
        pending.receipt.outcome = Outcome::PendingOrUnknown;
        *history
            .rows
            .iter_mut()
            .find(|r| **r == pending)
            .ok_or(Failure::Conflict)? = entry;
        self.0.save(&history)
    }
}

#[cfg(test)]
mod rotation;

#[test]
fn bound_replay_is_history_only_after_restart() {
    use super::super::Session;
    use crate::approval::{Action, Record};
    use crate::profile_operations::{Kind, Target};
    struct Memory(History);
    impl Backend for Memory {
        fn read(&self) -> Result<History> {
            Ok(self.0.clone())
        }
        fn save(&mut self, h: &History) -> Result<()> {
            self.0 = h.clone();
            Ok(())
        }
    }
    let (j, p) = crate::approval::tests::fixture();
    let actor = super::caller(&j, j.owner, true);
    let mut r = Record::default()
        .next(&j, j.owner, false, Action::Draft(p.clone()))
        .unwrap();
    // A persisted binding with no live DNS confirmation in this service run.
    r.dns_binding = Some(crate::sha256(b"expired test binding"));
    let mut db = Memory(History::migrate(vec![]).unwrap());
    let mut s = Session::new();
    for kind in [Kind::Approve, Kind::Revoke] {
        let mut id = [8; 16];
        id[..8].copy_from_slice(&db.0.offer().unwrap().0);
        let op = Operation {
            id,
            target: Target {
                owner: j.owner,
                profile: r.profile,
                revision: j.revision,
                sequence: r.seq,
                kind,
            },
        };
        let mut data = super::SUBMIT.to_vec();
        data.extend(op.encode());
        data.extend(b"VGQ2");
        data.push(if kind == Kind::Approve { 2 } else { 3 });
        data.extend(r.ticket(&j, s.ticket_nonce.unwrap()));
        if kind == Kind::Approve {
            data.extend(p.encode())
        }
        let before = r.seq;
        let lost = super::handle(&mut s, &j, r, actor, &data, &mut db, |next| {
            assert_eq!(kind, Kind::Revoke);
            r = next;
            Ok(())
        })
        .unwrap();
        drop(lost);
        s = Session::new();
        let reply = super::handle(&mut s, &j, r, actor, &data, &mut db, |_| panic!()).unwrap();
        let expected = if kind == Kind::Approve {
            Outcome::Rejected
        } else {
            Outcome::Recorded
        };
        assert_eq!(super::decode(&reply, op), Ok(expected));
        assert_eq!(r.seq, before + u64::from(kind == Kind::Revoke));
        let status = s
            .apply(&j, r, j.owner, false, b"VGQ2\0", |_| panic!())
            .unwrap();
        assert!(!super::super::decode_reply(&status).unwrap().confirmed);
    }
}
