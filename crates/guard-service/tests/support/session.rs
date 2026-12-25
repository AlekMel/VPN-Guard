// SPDX-License-Identifier: GPL-3.0-only
//! Drop replies only after Policy has processed the actual Session frame.
use super::*;
use guard_runtime::device::{
    Binding, Fault as IoFault, InstanceRequest, Phase, Session, Transport,
};
use std::cell::RefCell;

struct File<'a> {
    kernel: &'a RefCell<policy::Policy>,
    owner: &'a device_gate::Owner,
    id: usize,
    lose: u64,
    plan: Plan<'static>,
}

impl Drop for File<'_> {
    fn drop(&mut self) {
        self.owner.cleanup(self.id);
    }
}

impl Transport for File<'_> {
    fn now(&self) -> u64 {
        2
    }

    fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, IoFault> {
        assert!(self.owner.owns(self.id, 41));
        let req = abi::decode(frame).unwrap();
        if self.id == 2 {
            assert!(!matches!(
                req.command,
                abi::Command::Prepare(_) | abi::Command::Commit(_)
            ));
        }
        let reply = self
            .kernel
            .borrow_mut()
            .exchange(frame, self.now(), &[], out)
            .unwrap();
        if req.id == self.lose {
            assert_eq!(
                req.command.opcode(),
                match self.lose {
                    5 => 2,     // Prepare
                    6 => 3,     // Commit
                    7 | 9 => 6, // Status
                    8 => 4,     // RevokeAll
                    _ => unreachable!(),
                }
            );
            assert!(matches!(
                abi::decode_response(reply).unwrap().outcome,
                abi::Outcome::Ok(_)
            ));
            return Err(IoFault::Io);
        }
        Ok(reply.len())
    }

    // Only the fixture supplies identity and attestation. Policy validates
    // the actual phase, session, target revision, deadline and request ID.
    fn probe_carrier(&mut self, carrier: Identity<'_>, q: InstanceRequest) -> Option<u64> {
        assert_eq!(carrier, self.plan.carrier.owner);
        let probe = instance::Probe {
            phase: q.phase as u32,
            pid: carrier.process.pid,
            session: q.session,
            network: q.network,
            revision: q.revision,
            deadline: q.deadline,
            last: q.last,
            process: 100,
            file: 104,
            created: 987,
            birth: q.expected,
        };
        self.kernel
            .borrow_mut()
            .record_probe(&probe, self.now(), 45)
            .then_some(45)
    }

    fn bound_stamp(&mut self, p: Plan<'_>, b: Binding, deadline: u64) -> Option<[u8; 32]> {
        (p == self.plan
            && deadline == 5
            && matches!(
                (self.id, b.session, b.network, b.revision),
                (1, 1, 4, 5) | (3, 3, 4, 6)
            ))
        .then_some(b.digest)
    }

    fn probe_application(
        &mut self,
        owner: Identity<'_>,
        q: InstanceRequest,
        b: Binding,
        carrier: u64,
    ) -> Option<u64> {
        (owner == self.plan.owner
            && carrier == 45
            && self.bound_stamp(self.plan, b, q.deadline).is_some())
        .then_some(57)
    }
    fn attest(&mut self, b: Binding, p: Plan<'_>, _: Phase) -> bool {
        self.bound_stamp(p, b, 5).is_some()
    }
}

#[test]
fn session_policy_after_processed_request_and_file_cleanup() {
    for (lose, changed) in [
        (0, false),
        (5, false),
        (6, false),
        (7, false),
        (8, false),
        (9, false),
        (0, true),
    ] {
        let (mut control, live, plan) = dual_fixture();
        let mut catalog = dual_model();
        let owner = device_gate::Owner::new();
        let kernel = RefCell::new(policy::Policy::new());
        kernel.borrow_mut().revision = 4;
        kernel.borrow_mut().network = 4;
        let open = |id, lose, plan| {
            assert!(owner.open(id, 41));
            kernel.borrow_mut().open(id as u64);
            Session::open(File {
                kernel: &kernel,
                owner: &owner,
                id,
                lose,
                plan,
            })
            .unwrap()
        };
        let mut session = open(1, lose, plan);
        {
            let mut gate = Gate::new(&mut session);
            let result = gate.install(&mut catalog, &mut control, &live, plan, sample(plan));
            if matches!(lose, 5..=7) {
                assert_eq!(result, Err(Failure::Uncertain));
            } else {
                result.unwrap();
                assert!(kernel.borrow_mut().active(2).is_some());
                if changed {
                    // Simulate an incompatible generation on the next Status.
                    // NetIO itself only advances PATHS, not the VG01 header.
                    kernel.borrow_mut().network += 1;
                    assert_eq!(
                        gate.refresh(&mut catalog, &mut control, &live, sample(plan)),
                        Err(Failure::Uncertain)
                    );
                } else if lose == 0 {
                    control.network_change().unwrap();
                    assert!(matches!(
                        gate.refresh(&mut catalog, &mut control, &live, sample(plan)),
                        Err(Failure::Trust(_))
                    ));
                    assert!(kernel.borrow_mut().active(2).is_none());
                } else {
                    assert_eq!(gate.close(&mut control), Err(Failure::Uncertain));
                }
            }
        }
        if lose != 0 || changed {
            assert_eq!(session.reset(), Err(IoFault::Closed));
        }
        // CLEANUP detaches the owner even when Policy retains its catalog.
        // A new CREATE clears that catalog without rolling back revision.
        assert_eq!(
            kernel.borrow_mut().active(2).is_some(),
            matches!(lose, 6 | 7)
        );
        let delayed =
            matches!(lose, 6 | 7).then(|| delayed_completion(&kernel, &owner, lose, plan));
        drop(session);
        assert!(!owner.connected());
        assert_eq!(
            kernel.borrow_mut().active(2).is_some(),
            matches!(lose, 6 | 7)
        );
        let revision = if lose == 5 { 4 } else { 5 };
        assert_eq!(kernel.borrow().revision, revision);
        let mut next = open(2, 0, plan);
        assert!(!owner.owns(1, 41));
        assert_eq!(kernel.borrow().revision, revision);
        assert!(next.empty().unwrap());
        next.reset().unwrap();
        // The previous proof window belongs to file 1. No Prepare on file 2.
        assert!(!next.stage(plan, 2));
        assert!(next.empty().unwrap());
        if let Some((gate, seq, old, row)) = delayed {
            drop(next);
            // Reuse the same tuple, index and tick with a new proof window.
            let mut c = Control::new(
                1,
                3,
                Epoch {
                    policy: 6,
                    network: 4,
                },
            );
            c.establish(1, 12, true).unwrap();
            let mut fresh = plan;
            fresh.carrier.window = c.window(1, 10).unwrap();
            let mut latest = open(3, 0, fresh);
            latest.reset().unwrap();
            assert!(latest.stage(fresh, 2));
            assert!(latest.commit());
            assert_eq!(latest.inspect(), Some(Some(fresh)));
            {
                let _reader = gate.enter().unwrap();
                owner.cleanup(1);
                assert!(gate.probe_current(&owner, 3, 41));
                let current = || gate.route_current(&owner);
                let mut p = kernel.borrow_mut();
                assert!(tcp_candidate(&mut p, &fresh));
                let path = old.path;
                p.note_path(2, Some((path, path.local)), seq.advance());
                let new = p.route_job(seq.capture()).unwrap();
                assert!(!p.finish_route(old, 2, seq.capture(), row, row, current));
                assert!(p.finish_route(new, 2, seq.capture(), row, row, current));
                assert!(p.same_path(2, Some(path), seq.capture(), current));
            }
            assert_eq!(latest.inspect(), Some(Some(fresh)));
            latest.reset().unwrap();
        }
    }
}

// Hold the same exclusive lease used by classify/route_worker. CLEANUP
// can detach the file while that lease prevents another CREATE.
fn delayed_completion(
    kernel: &RefCell<policy::Policy>,
    owner: &device_gate::Owner,
    lose: u64,
    plan: Plan<'static>,
) -> (
    device_gate::Gate,
    policy::tun::Sequence,
    policy::tun::Job,
    policy::tun::Row,
) {
    use policy::tun::{Interface, Path, Row, Sequence};
    let gate = device_gate::Gate::new();
    let seq = Sequence::new();
    let local = Interface {
        luid: 7,
        index: 3,
        sub: 1,
    };
    let path = Path {
        family: 4,
        local,
        compartment: 1,
        flow: 90,
        source: Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped().octets(),
        destination: Ipv4Addr::new(198, 51, 100, 80).to_ipv6_mapped().octets(),
    };
    let row = Row {
        guid: plan.tun[0].link.device.to_le_bytes(),
        luid: local.luid,
        index: local.index,
        source: path.source,
        prefix: [0; 16],
        bits: 0,
        hop: [0; 16],
        metric: 1,
        interface_metric: 1,
        protocol: 3,
    };
    let submit = || {
        let _ale = gate.enter().unwrap();
        assert!(owner.connected());
        let mut p = kernel.borrow_mut();
        p.note_path(2, Some((path, local)), seq.advance());
        p.route_job(seq.capture()).unwrap()
    };
    // A separate worker finished both reads and was descheduled before
    // acquiring Device. Do not complete one work item twice.
    let stalled = submit();
    let (first, second) = stalled.measure(&seq, |_| Some(row)).unwrap();
    assert!(first == second);
    let old = submit();
    let (a, b) = old.measure(&seq, |_| Some(row)).unwrap();
    let current = || gate.route_current(owner);
    if lose == 7 {
        let _worker = gate.enter().unwrap();
        assert!(
            kernel
                .borrow_mut()
                .finish_route(old, 2, seq.capture(), a, b, current)
        );
    }
    {
        let _reader = gate.enter().unwrap();
        assert!(current());
        let ip = seq.capture();
        std::thread::scope(|s| {
            s.spawn(|| owner.cleanup(1));
        });
        assert!(!owner.connected());
        assert!(gate.enter().is_none());
        assert!(!gate.probe_current(owner, 1, 41));
        assert!(old.fresh(seq.capture()));
        let mut p = kernel.borrow_mut();
        assert!(p.active(2).is_some());
        // Even a pre-admitted ALE reader lacks a completed Active probe.
        assert!(!tcp_candidate(&mut p, &plan));
        // Require the owner check to be reached, not just an earlier rejection.
        let mut reached = false;
        let check = || {
            reached = true;
            current()
        };
        if lose == 6 {
            assert!(!p.finish_route(old, 2, seq.capture(), a, b, check));
        } else {
            assert!(!p.same_path(2, Some(path), ip, check));
        }
        assert!(reached);
    }
    // A later borrow can succeed without an owner, but get_device's
    // connected check rejects it. No clock advance or reopen is required.
    {
        let _later = gate.enter().unwrap();
        assert!(!current());
        assert!(!owner.connected());
        assert!(kernel.borrow_mut().active(2).is_some());
    }

    (gate, seq, stalled, first)
}

// Supply a matching flow and process so a missing phase is observable.
// No IOCTL is issued after the poisoned session.
fn tcp_candidate(p: &mut policy::Policy, plan: &Plan<'_>) -> bool {
    use policy::tcp::{Epochs, Flow};
    let epochs = Epochs::new();
    let flow = Flow {
        handle: 91,
        compartment: 1,
        local: Ipv4Addr::new(192, 0, 2, 8).to_ipv6_mapped().octets(),
        port: 44000,
        peer: p.active(2).unwrap().endpoints[0],
    };
    let pid = plan.carrier.owner.process.pid;
    p.note_connect(2, flow, epochs.begin(22, flow.handle), u64::from(pid), 45);
    p.watches_flow(flow.handle)
}

#[path = "preflight.rs"]
mod preflight;
