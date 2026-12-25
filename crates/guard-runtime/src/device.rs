// SPDX-License-Identifier: GPL-3.0-only
//! Exclusive VG01 session. No Windows calls in the protocol state machine.
use guard_driver_api::{
    AppRecord, Command, EndpointRecord, FlowClass, LinkRecord, Outcome, Records, Reply, Request,
    Snapshot, decode_response, encode, encode_prepare, sha256,
};
use guard_policy::flow::{Identity, Protocol};
pub(crate) mod probe;
use guard_vpn::admission::{Device, Plan};
pub use probe::{InstanceRequest, Phase};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Io,
    Contract,
    Denied,
    Uncertain,
    Closed,
}

/// Single file object. Only a separate, authenticated per-packet engine can
/// bind the complete Plan. VG01 alone has neither that binding nor readback.
pub trait Transport {
    fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, Fault>;
    fn now(&self) -> u64;
    fn clear_local(&mut self) {}
    /// Observation only. Withdraw before reset or a new Status attempt.
    fn observed(&mut self, _active: Option<(Plan<'_>, Binding, u64)>) {}

    /// Local observations can veto, but cannot replace independent attestation.
    fn bound_stamp(
        &mut self,
        _plan: Plan<'_>,
        _binding: Binding,
        _deadline: u64,
    ) -> Option<[u8; 32]> {
        None
    }
    /// Mandatory independent observation of the transport, never an allow.
    fn probe_carrier(&mut self, _carrier: Identity<'_>, _request: InstanceRequest) -> Option<u64> {
        None
    }
    /// Separate held application, never the carrier. BeforePrepare uses
    /// independent pins, BeforeCommit checks the prepared binding, Active
    /// requires the current Status. Retain pins until clear_local or close.
    fn probe_application(
        &mut self,
        _owner: Identity<'_>,
        _request: InstanceRequest,
        _binding: Binding,
        _carrier_key: u64,
    ) -> Option<u64> {
        None
    }
    /// Full independent evidence remains mandatory in addition to object identity.
    fn attest(&mut self, _binding: Binding, _plan: Plan<'_>, _phase: Phase) -> bool {
        false
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Copy)]
struct Staged<'a> {
    plan: Plan<'a>,
    binding: Binding,
    local: [u8; 32],
    keys: (u64, u64),
    checked_at: u64,
    deadline: u64,
}

pub struct Session<'a, T> {
    io: T,
    seq: u64,
    session: u64,
    revision: u64,
    network: u64,
    failed: bool,
    plan: Option<Staged<'a>>,
    committed: bool,
    last_revoke: u64,
    ready: bool,
}

impl<'a, T: Transport> Session<'a, T> {
    pub fn open(io: T) -> Result<Self, Fault> {
        let mut s = Self {
            io,
            seq: 0,
            session: 0,
            revision: 0,
            network: 0,
            failed: false,
            plan: None,
            committed: false,
            last_revoke: 0,
            ready: false,
        };
        s.call(Command::Capabilities, None)?;
        Ok(s)
    }
    // Only the fresh Capabilities reply identifies this open file.
    pub(crate) fn opening(&mut self) -> Option<(&mut T, u64, u64, u64)> {
        if self.failed || self.seq != 1 || self.session == 0 || self.network == 0 {
            return None;
        }
        Some((
            &mut self.io,
            self.session,
            self.network,
            self.revision.checked_add(1)?,
        ))
    }
    fn call(&mut self, command: Command, records: Option<&Records>) -> Result<(u64, u32), Fault> {
        if self.failed {
            return Err(Fault::Closed);
        }
        self.failed = true;
        self.seq = self.seq.checked_add(1).ok_or(Fault::Closed)?;
        let r = Request {
            id: self.seq,
            session: self.session,
            revision: self.revision,
            network: self.network,
            command,
        };
        let mut buf = [0; 256];
        let input = match records {
            Some(rec) => encode_prepare(r, rec, &mut buf),
            None => encode(r, &mut buf),
        }
        .map_err(|_| Fault::Contract)?;
        let mut out = [0; 132];
        let len = self.io.exchange(input, &mut out)?;
        let resp =
            decode_response(out.get(..len).ok_or(Fault::Contract)?).map_err(|_| Fault::Contract)?;
        let expected = if matches!(command, Command::Commit(_)) {
            self.revision.checked_add(1).ok_or(Fault::Closed)?
        } else {
            self.revision
        };
        if resp.request_id != self.seq
            || resp.opcode != command.opcode()
            || resp.revision == 0
            || (self.seq != 1
                && (resp.session != self.session
                    || resp.network != self.network
                    || resp.revision != expected))
        {
            return Err(Fault::Contract);
        }
        let Outcome::Ok(reply) = resp.outcome else {
            return Err(Fault::Denied);
        };
        let mut status = (0, 0);
        match (command, reply) {
            (
                Command::Capabilities,
                Reply::Capabilities {
                    families: 3,
                    max_links: 2..,
                    max_frame: 256..,
                    caps: 1,
                    ..
                },
            ) if self.seq == 1 => {
                self.session = resp.session;
                self.revision = resp.revision;
                self.network = resp.network;
            }
            (Command::Status, Reply::Status { deadline, flags }) => status = (deadline, flags),
            (Command::RevokeAll, Reply::Revoked { number }) if number > self.last_revoke => {
                self.last_revoke = number
            }
            (
                Command::Prepare(s),
                Reply::Prepared {
                    snapshot,
                    revision,
                    checksum,
                    section_digest,
                },
            ) if s.id == snapshot
                && s.revision == revision
                && checksum == sha256(&s.canonical())
                && records.is_some_and(|rec| rec.digest() == section_digest) => {}
            (Command::Commit(_), Reply::Committed { revision, .. }) if revision == expected => {
                self.revision = revision
            }
            _ => return Err(Fault::Contract),
        }
        self.failed = false;
        Ok(status)
    }
    fn probe(
        &mut self,
        plan: Plan<'_>,
        binding: Binding,
        deadline: u64,
        phase: Phase,
        expected: (u64, u64),
    ) -> Option<(u64, u64)> {
        let request = InstanceRequest {
            phase,
            session: binding.session,
            network: binding.network,
            revision: binding.revision,
            deadline,
            last: self.seq,
            expected: expected.0,
        };
        let key = self.io.probe_carrier(plan.carrier.owner, request)?;
        if !request.accepts(key) {
            return None;
        }
        let app = InstanceRequest {
            expected: expected.1,
            ..request
        };
        let birth = self.io.probe_application(plan.owner, app, binding, key)?;
        (birth != key && app.accepts(birth)).then_some((key, birth))
    }
    pub fn empty(&mut self) -> Result<bool, Fault> {
        Ok(self.call(Command::Status, None)? == (0, 0))
    }
    /// One phase-zero observation on a freshly reset file. Consume the session
    /// so neither this key nor a successful reset can stage a Plan.
    pub(crate) fn diagnose(
        mut self,
        query: impl FnOnce(&mut T, InstanceRequest) -> Option<u64>,
    ) -> Result<bool, Fault> {
        if !self.ready || self.failed || !self.empty()? {
            return Err(Fault::Uncertain);
        }
        let start = self.io.now();
        let q = InstanceRequest {
            phase: Phase::BeforePrepare,
            session: self.session,
            network: self.network,
            revision: self.revision.checked_add(1).ok_or(Fault::Closed)?,
            deadline: start.checked_add(3).ok_or(Fault::Closed)?,
            last: self.seq,
            expected: 0,
        };
        let observed =
            query(&mut self.io, q).is_some_and(|key| q.accepts(key)) && self.io.now() == start;
        // A missing response does not imply the driver discarded the request.
        self.reset()?;
        Ok(observed && (start..q.deadline).contains(&self.io.now()))
    }
    pub fn reset(&mut self) -> Result<(), Fault> {
        self.io.observed(None);
        self.ready = false;
        self.plan = None;
        self.committed = false;
        self.call(Command::RevokeAll, None)?;
        if !self.empty()? {
            self.failed = true;
            return Err(Fault::Uncertain);
        }
        // Keep image and process handles through revoke and empty readback.
        // On uncertainty the poisoned channel retains them until close.
        self.io.clear_local();
        self.ready = true;
        Ok(())
    }
}
fn catalog(p: Plan<'_>) -> Records {
    let peer = p.carrier.peer;
    let (family, address) = match peer.ip {
        IpAddr::V4(v) => (4, v.to_ipv6_mapped().octets()),
        IpAddr::V6(v) => (6, v.octets()),
    };
    Records {
        apps: vec![AppRecord {
            image_hash: p.owner.image.sha256,
            sid_hash: sha256(p.owner.principal.sid),
            class: FlowClass::VpnOnly,
            autonomy: false,
        }],
        links: p
            .tun
            .iter()
            .enumerate()
            .map(|(i, t)| LinkRecord {
                interface_guid: t.link.device.to_le_bytes(),
                family: if i == 0 { 4 } else { 6 },
                priority: i as u8,
            })
            .collect(),
        endpoints: vec![EndpointRecord {
            family,
            address,
            port: peer.port,
            protocol: match peer.protocol {
                Protocol::Tcp => 6,
                Protocol::Udp => 17,
            },
        }],
    }
}
impl<'a, T: Transport> Device<'a> for Session<'a, T> {
    fn now(&self) -> u64 {
        self.io.now()
    }
    fn revoke(&mut self) -> bool {
        self.reset().is_ok()
    }
    fn stage(&mut self, p: Plan<'a>, checked_at: u64) -> bool {
        if self.failed
            || self.committed
            || self.plan.is_some()
            || !self.ready
            || p.owner.process.pid == p.carrier.owner.process.pid
            || p.owner.process.boot != p.carrier.owner.process.boot
            || self.last_revoke == 0
            || p.rule == 0
        {
            return false;
        }
        let Some(revision) = self.revision.checked_add(1) else {
            return false;
        };
        // VG01 build 0x00010001 commits a three-second lease. Pin the
        // expected end before I/O, never relative to receipt of Status.
        let Some(deadline) = checked_at.checked_add(3) else {
            return false;
        };
        if !p.carrier.window.covers_lease(checked_at, deadline) {
            return false;
        }
        let rec = catalog(p);
        let b = Binding {
            session: self.session,
            network: self.network,
            revision,
            digest: rec.digest(),
        };
        // A catalog digest does not cover the session, the policy epoch
        // or the carrier's proof window. Check them before the TOFU write.
        if !p
            .carrier
            .window
            .matches_device(b.session, b.network, b.revision, checked_at)
            || p.carrier.link.network != b.network
            || p.tun.iter().any(|t| t.link.network != b.network)
            || self.now() != checked_at
        {
            return false;
        }
        // Only a new revoke + empty Status may start another probe cycle.
        self.ready = false;
        let Some(local) = self.io.bound_stamp(p, b, deadline) else {
            return false;
        };
        if local == [0; 32] || self.now() != checked_at {
            return false;
        }
        let Some(keys) = self.probe(p, b, deadline, Phase::BeforePrepare, (0, 0)) else {
            return false;
        };
        if self.now() != checked_at
            || !self.io.attest(b, p, Phase::BeforePrepare)
            || self.io.bound_stamp(p, b, deadline) != Some(local)
            || self.now() != checked_at
        {
            return false;
        }
        let s = Snapshot {
            id: p.rule,
            revision,
            apps: 1,
            links: 2,
            endpoints: 1,
        };
        if self.call(Command::Prepare(s), Some(&rec)).is_err() {
            return false;
        }
        self.plan = Some(Staged {
            plan: p,
            binding: b,
            local,
            keys,
            checked_at,
            deadline,
        });
        true
    }
    fn commit(&mut self) -> bool {
        let Some(staged) = self.plan.take() else {
            return false;
        };
        if self.failed
            || self.committed
            || self.now() != staged.checked_at
            || self
                .io
                .bound_stamp(staged.plan, staged.binding, staged.deadline)
                != Some(staged.local)
            || self.now() != staged.checked_at
            || self
                .probe(
                    staged.plan,
                    staged.binding,
                    staged.deadline,
                    Phase::BeforeCommit,
                    staged.keys,
                )
                .is_none()
            || self.now() != staged.checked_at
            || !self
                .io
                .attest(staged.binding, staged.plan, Phase::BeforeCommit)
            || self
                .io
                .bound_stamp(staged.plan, staged.binding, staged.deadline)
                != Some(staged.local)
            || self.now() != staged.checked_at
        {
            return false;
        }
        self.committed = self.call(Command::Commit(staged.plan.rule), None).is_ok();
        if self.committed {
            self.plan = Some(staged);
        }
        self.committed
    }
    fn inspect(&mut self) -> Option<Option<Plan<'a>>> {
        self.io.observed(None);
        let (deadline, flags) = self.call(Command::Status, None).ok()?;
        if flags == 0 && self.plan.is_none() && !self.committed {
            return Some(None);
        }
        // This session never sends Renew. A changed deadline cannot be
        // attributed to us. A different clock domain must not extend proof.
        let mut staged = self.plan.take()?;
        let now = self.now();
        if !self.committed
            || now < staged.checked_at
            || !staged.plan.carrier.window.covers_lease(now, deadline)
            || flags != 1
            || staged.binding.revision != self.revision
            || staged.deadline != deadline
            || self
                .io
                .bound_stamp(staged.plan, staged.binding, staged.deadline)
                != Some(staged.local)
        {
            return None;
        }
        let observed = self.now();
        if !(now..deadline).contains(&observed)
            || self
                .probe(
                    staged.plan,
                    staged.binding,
                    deadline,
                    Phase::Active,
                    staged.keys,
                )
                .is_none()
        {
            return None;
        }
        let probed = self.now();
        if !(observed..deadline).contains(&probed)
            || !self.io.attest(staged.binding, staged.plan, Phase::Active)
            || self
                .io
                .bound_stamp(staged.plan, staged.binding, staged.deadline)
                != Some(staged.local)
        {
            return None;
        }
        let completed = self.now();
        if completed < probed || completed >= deadline {
            return None;
        }
        self.io
            .observed(Some((staged.plan, staged.binding, deadline)));
        staged.checked_at = completed;
        self.plan = Some(staged);
        Some(Some(staged.plan))
    }
}
/// Scope a Gate to one open file and one Control. No packet grant is
/// returned. The caller supplies independent evidence, never the lab marker.
/// The context callback validates ownership before each operation and caps
/// any published diagnostic lease at the earlier path expiry after success.
pub fn supervise<'a, const N: usize>(
    driver: &mut impl Device<'a>,
    owner: &std::sync::Mutex<guard_policy::transition::Control>,
    plan: Plan<'a>,
    catalog: &mut impl guard_vpn::admission::Catalog,
    mut sample: impl FnMut() -> Option<(
        guard_policy::transition::Processes<N>,
        guard_vpn::admission::Sample<'a>,
    )>,
    mut current: impl FnMut(Option<u64>) -> bool,
) -> Result<(), guard_vpn::admission::Failure> {
    use guard_vpn::admission::{Failure, Gate};
    let mut gate = Gate::new(driver);
    let mut installed = false;
    loop {
        let next = if current(None) { sample() } else { None };
        let mut control = owner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((live, evidence)) = next.filter(|_| !owner.is_poisoned() && current(None)) {
            let expiry = evidence.paths[0]
                .valid_until
                .min(evidence.paths[1].valid_until);
            if installed {
                gate.refresh(catalog, &mut control, &live, evidence)?;
            } else {
                gate.install(catalog, &mut control, &live, plan, evidence)?;
                installed = true;
            }
            if current(Some(expiry)) {
                continue;
            }
        }
        // Withdraw the claim before the device operation. The caller may
        // only retry with a fresh session and fresh independent observations.
        gate.close(&mut control)?;
        return Err(Failure::Closed);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use guard_driver_api::{Mock, Snapshot, decode};

    struct Fake(Mock, usize, usize, bool, usize);
    impl Transport for Fake {
        fn observed(&mut self, active: Option<(Plan<'_>, Binding, u64)>) {
            assert!(
                active.is_none(),
                "reset or empty Status published a DNS lease"
            );
            self.4 += 1;
        }
        fn clear_local(&mut self) {
            assert_eq!(self.2, 3);
            self.3 = true;
        }
        fn now(&self) -> u64 {
            1
        }
        fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, Fault> {
            let req = decode(frame).unwrap();
            self.2 += 1;
            assert_eq!(req.id as usize, self.2);
            let n = self.0.call(frame, 1, out).unwrap().len();
            if self.2 == 1 {
                match self.1 {
                    1 => out[56] = 1,
                    2 => out[68] = 0,
                    3 => out[0] = 0,
                    4 => out[60] = 1,
                    13 => out[52..56].copy_from_slice(&0x0001_0000u32.to_le_bytes()),
                    14 => out[52..56].copy_from_slice(&0x0001_0002u32.to_le_bytes()),
                    _ => {}
                }
            }
            if self.2 == 2 {
                match self.1 {
                    5 => out[16] += 1,
                    6 => out[24] += 1,
                    7 => out[32] += 1,
                    8 => out[40] += 1,
                    9 => return Ok(n - 1),
                    10 => return Err(Fault::Io),
                    11 => return Ok(usize::MAX),
                    _ => {}
                }
            }
            if self.2 == 3 && self.1 == 12 {
                out[60] = 2
            }
            Ok(n)
        }
    }
    fn fake(fault: usize) -> Fake {
        Fake(
            Mock::new(
                9,
                4,
                2,
                Snapshot {
                    id: 1,
                    revision: 5,
                    apps: 0,
                    links: 0,
                    endpoints: 0,
                },
            ),
            fault,
            0,
            false,
            0,
        )
    }
    #[test]
    fn reset_and_failed_inspect_can_only_withdraw_dns() {
        let mut s = Session::open(fake(0)).unwrap();
        s.reset().unwrap();
        assert_eq!(s.io.4, 1);
        assert!(matches!(s.inspect(), Some(None)));
        assert_eq!(s.io.4, 2);
        let mut failed = Session::open(fake(10)).unwrap();
        assert!(failed.inspect().is_none());
        assert_eq!(failed.io.4, 1);
    }
    #[test]
    fn gate_target_is_bound_to_fresh_capabilities_only() {
        let mut s = Session::open(fake(0)).unwrap();
        let (_, session, network, revision) = s.opening().unwrap();
        assert_eq!((session, network, revision), (9, 2, 5));
        s.reset().unwrap();
        assert!(s.opening().is_none());
    }
    #[test]
    fn exact_revoke_and_empty_readback() {
        let mut s = Session::open(fake(0)).unwrap();
        assert_eq!(s.reset(), Ok(()));
        assert_eq!(s.io.2, 3);
        assert!(s.io.3);
        assert!(s.empty().unwrap());
    }
    #[test]
    fn incompatible_clock_build_is_rejected_at_capabilities() {
        for n in [13, 14] {
            assert!(matches!(Session::open(fake(n)), Err(Fault::Contract)));
        }
    }
    #[test]
    fn wrong_abi_or_insufficient_families_never_revoke() {
        for n in 1..=4 {
            assert!(Session::open(fake(n)).is_err());
        }
    }
    #[test]
    fn mismatches_poison_session_without_retry() {
        for n in 5..=12 {
            let mut s = Session::open(fake(n)).unwrap();
            assert!(s.reset().is_err());
            let calls = s.io.2;
            assert!(s.reset().is_err());
            assert_eq!(s.io.2, calls);
            assert!(!s.io.3);
        }
    }
}
#[cfg(test)]
mod diagnostic_tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    pub(super) struct Wire {
        kernel: guard_driver_api::Mock,
        log: Rc<RefCell<Vec<u16>>>,
        time: u64,
        fail: u64,
    }
    impl Transport for Wire {
        fn now(&self) -> u64 {
            self.time
        }
        fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, Fault> {
            let r = guard_driver_api::decode(frame).unwrap();
            self.log.borrow_mut().push(r.command.opcode());
            if r.id == self.fail {
                return Err(Fault::Io);
            }
            Ok(self.kernel.call(frame, 10, out).unwrap().len())
        }
    }

    pub(super) fn wire(log: Rc<RefCell<Vec<u16>>>, fail: u64) -> Wire {
        Wire {
            log,
            time: 10,
            fail,
            kernel: guard_driver_api::Mock::new(
                11,
                1,
                7,
                Snapshot {
                    id: 9,
                    revision: 2,
                    apps: 0,
                    links: 0,
                    endpoints: 0,
                },
            ),
        }
    }

    #[test]
    fn restart_after_ioctl_cannot_confirm_cleanup() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let mut s = Session::open(wire(log.clone(), 0)).unwrap();
        s.reset().unwrap();
        let result = s.diagnose(|w, _| {
            w.kernel.restart(20).unwrap();
            Some(12)
        });
        assert_eq!(result, Err(Fault::Contract));
        assert_eq!(*log.borrow(), [1, 4, 6, 6, 4]);
    }

    #[test]
    fn one_shot_never_prepares_or_reuses_a_key() {
        for (fail, reply, end) in [
            (0, Some(12), 10),
            (0, None, 10),
            (0, Some(0), 10),
            (0, Some(12), 11),
            (0, Some(12), 13),
            (0, Some(12), 9),
            (2, None, 10),
            (3, None, 10),
            (4, None, 10),
            (5, Some(12), 10),
            (6, Some(12), 10),
        ] {
            let log = Rc::new(RefCell::new(Vec::new()));
            let io = wire(log.clone(), fail);
            let mut s = Session::open(io).unwrap();
            let result = s.reset().and_then(|_| {
                s.diagnose(|w, q| {
                    assert_eq!(
                        q,
                        InstanceRequest {
                            phase: Phase::BeforePrepare,
                            session: 11,
                            network: 7,
                            revision: 2,
                            deadline: 13,
                            last: 4,
                            expected: 0
                        }
                    );
                    w.log.borrow_mut().push(99);
                    w.time = end;
                    reply
                })
            });
            let sequence = [1, 4, 6, 6, 99, 4, 6];
            let n = match fail {
                0 => 7,
                5 | 6 => fail as usize + 1,
                _ => fail as usize,
            };
            assert_eq!(log.borrow().as_slice(), &sequence[..n]);
            if fail != 0 {
                assert_eq!(result, Err(Fault::Io))
            } else {
                assert_eq!(result, Ok(reply == Some(12) && end == 10))
            }
        }
    }
}

#[cfg(all(test, feature = "lab-vgam"))]
#[path = "../../../lab/vgam/tests.rs"]
mod measurement;
