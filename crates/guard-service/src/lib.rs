// SPDX-License-Identifier: GPL-3.0-only
//! Single-writer simulation. No IPC, SCM, filesystem, devices or network.
//! Only the coordinator has access to Model. Caller is trusted transport metadata.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
mod direct;
mod vpn;
pub use direct::DirectEvent;
use guard_driver_api::{
    Command, Mock, Outcome, Records, Reply, Request, Snapshot, decode_response, encode,
    encode_prepare, sha256,
};
use guard_policy::transition::{Control, Fault};

#[derive(Clone, Copy)]
pub struct Caller {
    pub local: bool,
    pub principal: u64,
    pub administrator: bool,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    Access,
    Conflict,
    Closed,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Intent,
    Drained,
    Prepared,
    Reconcile,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Journal {
    previous: u64,
    proposed: u64,
    network: u64,
    phase: Phase,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    pub revision: u64,
    pub pending: Option<Phase>,
    pub active: bool,
}

pub struct Model {
    device: Mock,
    session: u64,
    sequence: u64,
    owner: u64,
    network: u64,
    verified: Snapshot,
    records: Records,
    revision: u64,
    journal: Option<Journal>,
    closed: bool,
    last_flow: u64,
    direct_dns: alloc::vec::Vec<direct::DnsState>,
}
impl Model {
    fn check_flow(&mut self, now: u64, control: &Control) -> Result<(), Fault> {
        if self.closed || self.journal.is_some() || self.revision != self.verified.revision {
            return Err(Fault::Closed);
        }
        if now < self.last_flow || !self.device.active(now) {
            self.closed = true;
            return Err(Fault::Closed);
        }
        self.last_flow = now;
        let epoch = control.epoch();
        if control.session() != self.session
            || epoch.policy != self.revision
            || epoch.network != self.network
        {
            return Err(Fault::Stale);
        }
        Ok(())
    }
    /// The catalog entry is a prequalified fixture, never a request from a client.
    pub fn new(
        session: u64,
        revision: u64,
        network: u64,
        owner: u64,
        verified: Snapshot,
    ) -> Result<Self, Failure> {
        if [session, revision, network, owner, verified.id].contains(&0)
            || verified.revision <= revision
        {
            return Err(Failure::Closed);
        }
        let mut m = Self {
            device: Mock::new(session, revision, network, verified),
            session,
            sequence: 0,
            owner,
            network,
            verified,
            records: Records::default(),
            revision,
            journal: None,
            closed: true,
            last_flow: 0,
            direct_dns: alloc::vec::Vec::new(),
        };
        m.handshake(0)?;
        Ok(m)
    }

    /// The catalog records accompany the prequalified snapshot; clients cannot supply them.
    pub fn with_records(mut self, rec: Records) -> Self {
        // Fixture setup cannot replace the catalog during or after submission.
        if self.closed || self.journal.is_some() || self.revision >= self.verified.revision {
            self.closed = true;
            return self;
        }
        self.device.trust_records(rec.clone());
        self.direct_dns = alloc::vec![direct::DnsState::default(); rec.apps.len()];
        self.records = rec;
        self
    }

    fn send(&mut self, command: Command, now: u64) -> Result<u64, Failure> {
        self.sequence = self.sequence.checked_add(1).ok_or(Failure::Closed)?;
        let first = command == Command::Capabilities;
        let r = Request {
            id: self.sequence,
            command,
            session: if first { 0 } else { self.session },
            revision: if first { 0 } else { self.revision },
            network: if first { 0 } else { self.network },
        };
        let mut buf = [0; 10408];
        let frame = if matches!(command, Command::Prepare(_)) {
            encode_prepare(r, &self.records, &mut buf)
        } else {
            encode(r, &mut buf)
        }
        .map_err(|_| Failure::Closed)?;
        let mut reply = [0; 132];
        let frame = self
            .device
            .call(frame, now, &mut reply)
            .map_err(|_| Failure::Closed)?;
        self.verify_response(command, frame)
    }

    fn verify_response(&self, command: Command, frame: &[u8]) -> Result<u64, Failure> {
        let first = command == Command::Capabilities;
        let resp = decode_response(frame).map_err(|_| Failure::Closed)?;
        if resp.opcode != command.opcode()
            || resp.request_id != self.sequence
            || resp.session != self.session
            || resp.network != self.network
        {
            return Err(Failure::Closed);
        }
        let Outcome::Ok(reply) = resp.outcome else {
            return Err(Failure::Closed);
        };
        // The frame decoder validates syntax. Only the coordinator knows which
        // catalog and base revision the driver was supposed to acknowledge.
        match (command, reply) {
            (
                Command::Prepare(expected),
                Reply::Prepared {
                    snapshot,
                    revision,
                    checksum,
                    section_digest,
                },
            ) if resp.revision == self.revision
                && snapshot == expected.id
                && revision == expected.revision
                && checksum == sha256(&expected.canonical())
                && section_digest == self.records.digest() => {}
            (Command::Commit(id), Reply::Committed { revision, .. })
                if id == self.verified.id && revision == self.verified.revision => {}
            (Command::RevokeAll, Reply::Revoked { .. }) if resp.revision == self.revision => {}
            (Command::Capabilities, Reply::Capabilities { .. })
            | (Command::Status, Reply::Status { .. }) => {}
            _ => return Err(Failure::Closed),
        }
        Ok(if first { resp.session } else { resp.revision })
    }

    fn handshake(&mut self, now: u64) -> Result<(), Failure> {
        if self.send(Command::Capabilities, now)? != self.session {
            return Err(Failure::Closed);
        }
        let observed = self.send(Command::Status, now)?;
        if let Some(j) = self.journal {
            let committed = j.phase == Phase::Reconcile && observed == j.proposed;
            if j.network != self.network || (!committed && observed != j.previous) {
                return Err(Failure::Closed);
            }
        } else if observed != self.revision {
            return Err(Failure::Closed);
        }
        self.revision = observed;
        self.journal = None;
        self.closed = false;
        Ok(())
    }

    pub fn restart(&mut self, new_session: u64, now: u64) -> Result<(), Failure> {
        self.closed = true;
        self.device
            .restart(new_session)
            .map_err(|_| Failure::Closed)?;
        self.session = new_session;
        self.sequence = 0;
        self.handshake(now)?;
        // Recovery can report the observed revision but cannot authorize a stale catalog.
        self.closed = true;
        Ok(())
    }

    /// The public client operation has no snapshot, DNS assertion or raw command parameter.
    pub fn submit(&mut self, who: Caller, expected: u64) -> Result<(), Failure> {
        if !who.local || !who.administrator || who.principal != self.owner {
            return Err(Failure::Access);
        }
        if self.closed {
            return Err(Failure::Closed);
        }
        if self.journal.is_some() || expected != self.revision || self.verified.revision <= expected
        {
            return Err(Failure::Conflict);
        }
        self.journal = Some(Journal {
            previous: expected,
            proposed: self.verified.revision,
            network: self.network,
            phase: Phase::Intent,
        });
        Ok(())
    }

    /// Internal coordinator tick. Each effect is acknowledged separately.
    pub fn step(&mut self, now: u64) -> Result<(), Failure> {
        let j = self.journal.ok_or(Failure::Conflict)?;
        if self.closed {
            return Err(Failure::Closed);
        }
        self.closed = true;
        let next = match j.phase {
            Phase::Intent => {
                self.send(Command::RevokeAll, now)?;
                Phase::Drained
            }
            Phase::Drained => {
                self.send(Command::Prepare(self.verified), now)?;
                Phase::Prepared
            }
            Phase::Prepared => {
                // Journal uncertainty before dispatch. Never infer commit from sending the frame.
                self.journal = Some(Journal {
                    phase: Phase::Reconcile,
                    ..j
                });
                self.send(Command::Commit(self.verified.id), now)?;
                Phase::Reconcile
            }
            Phase::Reconcile => {
                if self.send(Command::Status, now)? != j.proposed || !self.device.active(now) {
                    return Err(Failure::Closed);
                }
                self.revision = j.proposed;
                self.journal = None;
                self.closed = false;
                return Ok(());
            }
        };
        self.journal = Some(Journal { phase: next, ..j });
        self.closed = false;
        Ok(())
    }

    pub fn doctor(&self, who: Caller, now: u64) -> Result<Status, Failure> {
        if !who.local || who.principal != self.owner {
            return Err(Failure::Access);
        }
        Ok(Status {
            revision: self.revision,
            pending: self.journal.map(|j| j.phase),
            active: !self.closed && self.journal.is_none() && self.device.active(now),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guard_driver_api::{LinkRecord, Response, encode_response};

    #[test]
    fn commit_cannot_acknowledge_a_different_revision() {
        let snapshot = Snapshot {
            id: 8,
            revision: 7,
            apps: 0,
            links: 0,
            endpoints: 0,
        };
        let m = Model::new(1, 3, 4, 7, snapshot).unwrap();
        let command = Command::Commit(snapshot.id);
        for revision in [6, 7, 8] {
            let reply = Response {
                opcode: command.opcode(),
                request_id: m.sequence,
                session: m.session,
                network: m.network,
                revision,
                outcome: Outcome::Ok(Reply::Committed {
                    revision,
                    revoked: 0,
                }),
            };
            let mut buf = [0; 68];
            let frame = encode_response(&reply, &mut buf).unwrap();
            let expected = if revision == 7 {
                Ok(7)
            } else {
                Err(Failure::Closed)
            };
            assert_eq!(m.verify_response(command, frame), expected);
        }
    }

    #[test]
    fn prepared_must_acknowledge_the_exact_catalog() {
        let snapshot = Snapshot {
            id: 8,
            revision: 7,
            apps: 0,
            links: 1,
            endpoints: 0,
        };
        let mut records = Records::default();
        records.links.push(LinkRecord {
            interface_guid: [3; 16],
            family: 4,
            priority: 0,
        });
        let m = Model::new(1, 3, 4, 7, snapshot)
            .unwrap()
            .with_records(records);
        let command = Command::Prepare(snapshot);
        let reply = Response {
            opcode: command.opcode(),
            request_id: m.sequence,
            session: m.session,
            network: m.network,
            revision: m.revision,
            outcome: Outcome::Ok(Reply::Prepared {
                snapshot: snapshot.id,
                revision: snapshot.revision,
                checksum: sha256(&snapshot.canonical()),
                section_digest: m.records.digest(),
            }),
        };
        let mut buf = [0; 132];
        encode_response(&reply, &mut buf).unwrap();
        assert_eq!(m.verify_response(command, &buf), Ok(3));
        // Valid ABI frames for a different base, snapshot, revision, header or section.
        for offset in [100, 68, 52, 60, 32] {
            let mut other = buf;
            other[offset] ^= 1;
            assert!(decode_response(&other).is_ok());
            assert_eq!(
                m.verify_response(command, &other),
                Err(Failure::Closed),
                "offset {offset}"
            );
        }
    }
}
