// SPDX-License-Identifier: GPL-3.0-only
//! VG01 control state behind the exclusive Device lease. A live catalog is
//! diagnostic input only. It never grants a D/V/L permit or removes a filter.
use protocol::abi::{self, Command, Outcome, Records, Reply, Request, Snapshot};

#[path = "tun.rs"]
pub(crate) mod tun;
#[path = "tcp.rs"]
pub(crate) mod tcp;
#[path = "../../protocol/src/observation.rs"]
pub(crate) mod wire;

#[derive(Clone, Copy)]
enum Phase {
    Closed,
    Prepared(Snapshot, u64),
    Active(u64),
}

#[derive(Clone, Copy)]
enum Observation {
    Empty,
    Revoked,
    Ready,
    Sample {
        phase: u32,
        pid: u32,
        birth: u64,
        deadline: u64,
    },
}

struct ClockBounds {
    biased: u64,
    awake: u64,
    min_bias: u64,
    max_bias: u64,
}

pub(crate) struct Policy {
    pub(crate) session: u64,
    pub(crate) revision: u64,
    pub(crate) network: u64,
    last: u64,
    last_current_status: bool,
    #[cfg(test)]
    carrier_at: u64,
    clock: u64,
    interrupt: Option<ClockBounds>,
    revocations: u64,
    phase: Phase,
    carrier: Observation,
    tcp: Option<tcp::Attempt>,
    path: Option<tun::Pending>,
    diagnostic: Option<tcp::Window>,
    arm_id: u64,
    // Preserve the existing lab pin across RevokeAll and handle changes.
    // It is not independent attestation of the first writer.
    pinned: Option<(u64, Records)>,
}

impl Policy {
    pub(crate) fn new() -> Self {
        Self {
            session: 0,
            revision: 1,
            network: 1,
            last: 0,
            last_current_status: false,
            #[cfg(test)]
            carrier_at: 0,
            clock: 0,
            interrupt: None,
            revocations: 0,
            phase: Phase::Closed,
            carrier: Observation::Empty,
            tcp: None,
            path: None,
            diagnostic: None,
            arm_id: 0,
            pinned: None,
        }
    }

    pub(crate) fn open(&mut self, session: u64) {
        self.close();
        self.interrupt = None;
        self.session = session;
        self.last = 0;
    }

    pub(crate) fn close(&mut self) {
        self.last_current_status = false;
        self.phase = Phase::Closed;
        self.path = None;
        self.diagnostic = None;
        self.tcp = None;
        self.carrier = Observation::Empty;
    }

    /// Read biased, awake, biased, awake in that order. Each adjacent
    /// pair bounds the sleep bias on one side. Intersect the bounds over
    /// the entire handle. The final pair also detects a jump during sampling.
    pub(crate) fn interrupt_seconds(
        &mut self,
        before: u64,
        awake: u64,
        after: u64,
        end: u64,
    ) -> u64 {
        let lower = before.saturating_sub(awake).max(after.saturating_sub(end));
        let upper = after.saturating_sub(awake);
        let mut next = ClockBounds {
            biased: after,
            awake: end,
            min_bias: lower,
            max_bias: upper,
        };
        let mut invalid = after < before || end < awake || awake > after;
        if let Some(old) = &self.interrupt {
            invalid |= before < old.biased || awake < old.awake;
            next.min_bias = next.min_bias.max(old.min_bias);
            next.max_bias = next.max_bias.min(old.max_bias);
        }
        if invalid || next.min_bias > next.max_bias {
            self.close();
            // Exhaust the request sequence until a new handle opens.
            self.last = u64::MAX;
        } else {
            self.interrupt = Some(next);
        }
        after / 10_000_000
    }

    fn observe(&mut self, now: u64) -> bool {
        if now < self.clock {
            self.close();
            return false;
        }
        self.clock = now;
        match self.phase {
            Phase::Active(d) | Phase::Prepared(_, d) if now >= d => self.close(),
            _ => {}
        }
        true
    }

    // Match the service's target revision (current + 1 before Prepare).
    // A probe never opens or renews a lease, nor consumes a VG01 request.
    pub(crate) fn probe_window(&mut self, q: &crate::instance::Probe, now: u64) -> bool {
        if !self.observe(now)
            || self.session == 0
            || self.last == 0
            || self.last == u64::MAX
            || self.session != q.session
            || self.network != q.network
            || self.last != q.last
            || (matches!(q.phase, 0 | 2) && !self.last_current_status)
            || now >= q.deadline
        {
            return false;
        }
        match (q.phase, self.phase, self.carrier) {
            (0, Phase::Closed, Observation::Ready) => {
                self.revision.checked_add(1) == Some(q.revision)
                    && now.checked_add(3) == Some(q.deadline)
            }
            (
                1,
                Phase::Prepared(s, d),
                Observation::Sample {
                    phase: 0,
                    pid,
                    birth,
                    deadline,
                },
            ) => {
                pid == q.pid
                    && birth == q.birth
                    && deadline == d
                    && s.revision == q.revision
                    && d == q.deadline
                    && now.checked_add(3) == Some(d)
            }
            (
                2,
                Phase::Active(d),
                Observation::Sample {
                    phase: 1 | 2,
                    pid,
                    birth,
                    deadline,
                },
            ) => {
                pid == q.pid
                    && birth == q.birth
                    && deadline == d
                    && self.revision == q.revision
                    && d == q.deadline
            }
            _ => false,
        }
    }

    pub(crate) fn cancel_probe(&mut self) {
        self.diagnostic = None;
        self.tcp = None;
        self.carrier = Observation::Empty;
    }

    // The exclusive device lease keeps the tentative result private.
    // Validate after recording, before returning any bytes to the caller.
    pub(crate) fn finish_probe(
        &mut self,
        q: &crate::instance::Probe,
        now: u64,
        birth: u64,
        epochs: &tcp::Epochs,
        current: impl FnOnce() -> bool,
    ) -> bool {
        let first_active =
            q.phase == 2 && matches!(self.carrier, Observation::Sample { phase: 1, .. });
        if self.record_probe(q, now, birth) && current() {
            if first_active {
                // ALE takes its ticket before acquiring Device. Invalidate
                // tickets issued before the first successful Active sample.
                // Later Active checks must preserve pending fresh attempts.
                epochs.close(0);
            }
            return true;
        }
        self.cancel_probe();
        false
    }

    pub(crate) fn record_probe(
        &mut self,
        q: &crate::instance::Probe,
        now: u64,
        birth: u64,
    ) -> bool {
        if birth == 0 || (q.birth != 0 && q.birth != birth) || !self.probe_window(q, now) {
            self.cancel_probe();
            return false;
        }
        #[cfg(test)]
        {
            self.carrier_at = self.last;
        }
        self.carrier = Observation::Sample {
            phase: q.phase,
            pid: q.pid,
            birth,
            deadline: q.deadline,
        };
        true
    }

    pub(crate) fn active(&mut self, now: u64) -> Option<&Records> {
        if self.observe(now) && matches!(self.phase, Phase::Active(_)) {
            return self.pinned.as_ref().map(|(_, records)| records);
        }
        None
    }

    pub(crate) fn exchange<'a>(
        &mut self,
        frame: &[u8],
        now: u64,
        diagnostics: &[u8],
        out: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let Ok(request) = abi::decode(frame) else {
            self.close();
            return None;
        };
        let records = if matches!(request.command, Command::Prepare(_)) {
            let Ok(records) = abi::prepare_records(frame) else {
                self.close();
                return None;
            };
            records
        } else {
            Records::default()
        };
        let revision = self.revision;
        let outcome = self.apply(request, records, now, diagnostics);
        let response =
            abi::transaction_response(&request, self.session, revision, self.network, outcome);
        match abi::encode_response(&response, out) {
            Ok(encoded) => Some(encoded),
            Err(_) => {
                self.close();
                None
            }
        }
    }

    // Only decoded requests enter here. The codec enforces a strictly newer
    // snapshot revision and canonical section counts and lengths.
    pub(crate) fn apply<'a>(
        &mut self,
        r: Request,
        records: Records,
        now: u64,
        diagnostics: &'a [u8],
    ) -> Outcome<'a> {
        use Command::*;
        // No intervening VG01 command or transition to Prepare can carry a
        // diagnostic sample. RevokeAll still runs through its normal path.
        if self.diagnostic.is_some() {
            self.cancel_probe();
        }
        self.last_current_status = false;
        if !self.observe(now) || self.session == 0 || r.id <= self.last {
            return Outcome::Denied(4);
        }
        if r.command == Capabilities && self.last == 0 {
            self.last = r.id;
            return Outcome::Ok(Reply::Capabilities {
                build: 0x0001_0001,
                families: 3,
                max_apps: 128,
                max_links: 32,
                max_endpoints: 64,
                max_frame: 65536,
                caps: 1,
            });
        }
        if self.last == 0 || r.session != self.session || r.network != self.network {
            self.close();
            return Outcome::Denied(4);
        }
        self.last = r.id;
        if r.command == Status {
            // Status may reconcile an old revision. Such a reply is useful
            // to the controller but cannot establish a fresh probe window.
            self.last_current_status = r.revision == self.revision;
            if self.last_current_status && matches!(self.carrier, Observation::Revoked) {
                self.carrier = Observation::Ready;
            }
            let (deadline, flags) = match self.phase {
                Phase::Active(d) => (d, 1),
                Phase::Prepared(..) => (0, 2),
                Phase::Closed => (0, 0),
            };
            return Outcome::Ok(Reply::Status { deadline, flags });
        }
        if r.revision != self.revision {
            self.close();
            return Outcome::Denied(4);
        }
        match r.command {
            Prepare(s) => {
                let carrier = self.carrier;
                self.close();
                let Some(until) = now.checked_add(3) else {
                    return Outcome::Denied(4);
                };
                let (id, pinned) = self.pinned.get_or_insert_with(|| (s.id, records.clone()));
                if *id != s.id || *pinned != records {
                    return Outcome::Denied(5);
                }
                if matches!(carrier, Observation::Sample { phase: 0, .. }) {
                    self.carrier = carrier;
                }
                self.phase = Phase::Prepared(s, until);
                Outcome::Ok(Reply::Prepared {
                    snapshot: s.id,
                    revision: s.revision,
                    checksum: abi::sha256(&s.canonical()),
                    section_digest: records.digest(),
                })
            }
            Commit(id) => {
                let previous = self.phase;
                let carrier = self.carrier;
                self.close();
                let Phase::Prepared(s, _) = previous else {
                    return Outcome::Denied(4);
                };
                let Some(until) = now.checked_add(3) else {
                    return Outcome::Denied(4);
                };
                if s.id != id {
                    return Outcome::Denied(4);
                }
                if matches!(carrier, Observation::Sample { phase: 1, .. }) {
                    self.carrier = carrier;
                }
                self.phase = Phase::Active(until);
                self.revision = s.revision;
                Outcome::Ok(Reply::Committed {
                    revision: s.revision,
                    revoked: 0,
                })
            }
            RevokeAll => {
                self.close();
                let Some(number) = self.revocations.checked_add(1) else {
                    return Outcome::Denied(4);
                };
                self.revocations = number;
                self.carrier = Observation::Revoked;
                Outcome::Ok(Reply::Revoked { number })
            }
            Renew(d) if matches!(self.phase, Phase::Active(old) if d > old && d - now <= 10) => {
                self.tcp = None;
                self.phase = Phase::Active(d);
                Outcome::Ok(Reply::Renewed { deadline: d })
            }
            Events { cursor, .. } => Outcome::Ok(Reply::Events {
                next_cursor: cursor,
                lost: 0,
                data: diagnostics,
            }),
            _ => Outcome::Denied(4),
        }
    }
}

#[cfg(test)]
#[path = "app.rs"]
pub(crate) mod app;
