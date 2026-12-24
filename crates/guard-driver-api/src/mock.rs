// SPDX-License-Identifier: GPL-3.0-only
use super::{
    Command::*, Error, Outcome, Records, Reply, Request, Response, Result, Snapshot, decode,
    encode_response, prepare_records,
};

#[derive(Default)]
struct Reader {
    session: u64,
    last: u64,
    clock: u64,
}

/// Test-only semantics. No device handle, system clock or authorization provider.
pub struct Mock {
    session: u64,
    revision: u64,
    network: u64,
    trusted: Snapshot,
    trusted_records: Records,
    reader: Reader,
    last: u64,
    clock: u64,
    prepared: Option<u64>,
    deadline: u64,
    revocations: u64,
}
fn capabilities() -> Reply<'static> {
    Reply::Capabilities {
        build: 0x0001_0000,
        families: 3,
        max_apps: 128,
        max_links: 32,
        max_endpoints: 64,
        max_frame: 65536,
        caps: 1,
    }
}
fn denied_code(e: Error) -> u32 {
    match e {
        Error::Header => 1,
        Error::Length => 2,
        Error::Payload => 3,
        Error::State => 4,
        Error::Access => 5,
    }
}
impl Mock {
    pub fn new(session: u64, revision: u64, network: u64, trusted: Snapshot) -> Self {
        Self {
            session,
            revision,
            network,
            trusted,
            trusted_records: Records::default(),
            reader: Reader::default(),
            last: 0,
            clock: 0,
            prepared: None,
            deadline: 0,
            revocations: 0,
        }
    }
    pub fn active(&self, now: u64) -> bool {
        now >= self.clock && now < self.deadline
    }
    /// The catalog records are prequalified fixtures, never request payload authority.
    pub fn trust_records(&mut self, rec: Records) {
        self.trusted_records = rec;
    }
    pub fn restart(&mut self, session: u64) -> Result<()> {
        self.deadline = 0;
        self.prepared = None;
        if session <= self.session.max(self.reader.session) {
            return Err(Error::State);
        }
        let records = core::mem::take(&mut self.trusted_records);
        *self = Self::new(session, self.revision, self.network, self.trusted);
        self.trusted_records = records;
        Ok(())
    }
    fn status(&self, now: u64) -> Reply<'static> {
        let live = self.active(now);
        Reply::Status {
            // An expired lease is reported as zero; the raw deadline would break the frame invariant.
            deadline: if live { self.deadline } else { 0 },
            flags: u32::from(live) | if self.prepared.is_some() { 2 } else { 0 },
        }
    }
    fn frame<'o>(
        &self,
        r: &Request,
        session: u64,
        outcome: Outcome<'static>,
        out: &'o mut [u8],
    ) -> Result<&'o [u8]> {
        encode_response(
            &Response {
                opcode: r.command.opcode(),
                request_id: r.id,
                session,
                revision: self.revision,
                network: self.network,
                outcome,
            },
            out,
        )
    }
    pub fn read<'o>(&mut self, b: &[u8], now: u64, out: &'o mut [u8]) -> Result<&'o [u8]> {
        let r = decode(b)?;
        if !matches!(r.command, Capabilities | Status | Events { .. }) {
            return Err(Error::Access);
        }
        if self.reader.session == 0 && r.command != Capabilities {
            return Err(Error::State);
        }
        let result = self.diagnostic(&r, now);
        let session = self.reader.session;
        match result {
            Ok(reply) => self.frame(&r, session, Outcome::Ok(reply), out),
            // No opened diagnostic handle yet: a denial frame would carry session zero.
            Err(e) if session == 0 => Err(e),
            Err(e) => self.frame(&r, session, Outcome::Denied(denied_code(e)), out),
        }
    }
    fn diagnostic(&mut self, r: &Request, now: u64) -> Result<Reply<'static>> {
        // Diagnostic reads have their own replay state. Never dispatch to the writer.
        let reader = &mut self.reader;
        if self.last == 0 || now < self.clock.max(reader.clock) || r.id <= reader.last {
            return Err(Error::State);
        }
        if r.command == Capabilities {
            if reader.session != 0 {
                return Err(Error::State);
            }
            reader.session = self.session.checked_add(1).ok_or(Error::State)?;
            reader.last = r.id;
            reader.clock = now;
            return Ok(capabilities());
        }
        if r.session != reader.session || r.network != self.network {
            return Err(Error::State);
        }
        reader.last = r.id;
        reader.clock = now;
        if r.command != Status && r.revision != self.revision {
            return Err(Error::State);
        }
        match r.command {
            Status => Ok(self.status(now)),
            Events { cursor, .. } => Ok(Reply::Events {
                next_cursor: cursor,
                lost: 0,
                data: &[],
            }),
            _ => Err(Error::State),
        }
    }
    pub fn call<'o>(&mut self, b: &[u8], now: u64, out: &'o mut [u8]) -> Result<&'o [u8]> {
        let r = decode(b)?;
        let rec = if matches!(r.command, Prepare(_)) {
            prepare_records(b)?
        } else {
            Records::default()
        };
        let result = self.writer(&r, &rec, now);
        match result {
            Ok(reply) => self.frame(&r, self.session, Outcome::Ok(reply), out),
            Err(e) if self.session == 0 => Err(e),
            Err(e) => self.frame(&r, self.session, Outcome::Denied(denied_code(e)), out),
        }
    }
    fn writer(&mut self, r: &Request, rec: &Records, now: u64) -> Result<Reply<'static>> {
        if now < self.clock {
            self.deadline = 0;
            self.prepared = None;
            return Err(Error::State);
        }
        self.clock = now;
        if self.session == 0 || r.id <= self.last {
            return Err(Error::State);
        }
        if r.command == Capabilities {
            if self.last != 0 {
                return Err(Error::State);
            }
            self.last = r.id;
            return Ok(capabilities());
        }
        if self.last == 0 || r.session != self.session || r.network != self.network {
            return Err(Error::State);
        }
        self.last = r.id;
        if r.command == Status {
            return Ok(self.status(now));
        }
        if r.revision != self.revision {
            self.prepared = None;
            self.deadline = 0;
            return Err(Error::State);
        }
        match r.command {
            Prepare(s) => {
                self.deadline = 0;
                self.prepared = None;
                if s != self.trusted || *rec != self.trusted_records {
                    return Err(Error::Access);
                }
                self.prepared = Some(now.checked_add(3).ok_or(Error::State)?);
                Ok(Reply::Prepared {
                    snapshot: s.id,
                    revision: s.revision,
                    checksum: super::sha256(&s.canonical()),
                    section_digest: rec.digest(),
                })
            }
            Commit(id) => {
                self.deadline = 0;
                if self.prepared.take().is_none_or(|until| now >= until) || self.trusted.id != id {
                    return Err(Error::State);
                }
                self.deadline = now.checked_add(3).ok_or(Error::State)?;
                self.revision = self.trusted.revision;
                Ok(Reply::Committed {
                    revision: self.revision,
                    revoked: 0,
                })
            }
            RevokeAll => {
                self.deadline = 0;
                self.prepared = None;
                self.revocations = self.revocations.checked_add(1).ok_or(Error::State)?;
                Ok(Reply::Revoked {
                    number: self.revocations,
                })
            }
            Renew(d) if self.active(now) && d > self.deadline && d - now <= 10 => {
                self.deadline = d;
                Ok(Reply::Renewed { deadline: d })
            }
            Events { cursor, .. } => Ok(Reply::Events {
                next_cursor: cursor,
                lost: 0,
                data: &[],
            }),
            _ => Err(Error::State),
        }
    }
}
