// SPDX-License-Identifier: GPL-3.0-only
use super::{Command::*, Error, Result, Snapshot, decode};

/// Test-only semantics. No device handle, system clock or authorization provider.
pub struct Mock {
    session: u64,
    revision: u64,
    network: u64,
    trusted: Snapshot,
    last: u64,
    clock: u64,
    prepared: Option<u64>,
    deadline: u64,
}
impl Mock {
    pub fn new(session: u64, revision: u64, network: u64, trusted: Snapshot) -> Self {
        Self {
            session,
            revision,
            network,
            trusted,
            last: 0,
            clock: 0,
            prepared: None,
            deadline: 0,
        }
    }
    pub fn active(&self, now: u64) -> bool {
        now >= self.clock && now < self.deadline
    }
    pub fn restart(&mut self, session: u64) -> Result<()> {
        self.deadline = 0;
        self.prepared = None;
        if session <= self.session {
            return Err(Error::State);
        }
        *self = Self::new(session, self.revision, self.network, self.trusted);
        Ok(())
    }
    pub fn read(&mut self, b: &[u8], now: u64) -> Result<u64> {
        if !matches!(decode(b)?.command, Status | Events { .. }) {
            return Err(Error::Access);
        }
        self.call(b, now)
    }
    pub fn call(&mut self, b: &[u8], now: u64) -> Result<u64> {
        let r = decode(b)?;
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
            return Ok(self.session);
        }
        if self.last == 0 || r.session != self.session || r.network != self.network {
            return Err(Error::State);
        }
        self.last = r.id;
        if r.command == Status {
            return Ok(self.revision);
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
                if s != self.trusted {
                    return Err(Error::Access);
                }
                self.prepared = Some(now.checked_add(3).ok_or(Error::State)?);
            }
            Commit(id) => {
                self.deadline = 0;
                if self.prepared.take().is_none_or(|until| now >= until) || self.trusted.id != id {
                    return Err(Error::State);
                }
                self.deadline = now.checked_add(3).ok_or(Error::State)?;
                self.revision = self.trusted.revision;
            }
            RevokeAll => {
                self.deadline = 0;
                self.prepared = None
            }
            Renew(d) if self.active(now) && d > self.deadline && d - now <= 10 => self.deadline = d,
            Events { .. } => (),
            _ => return Err(Error::State),
        }
        Ok(self.revision)
    }
}
