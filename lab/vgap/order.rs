// SPDX-License-Identifier: GPL-3.0-only
// Negative control for the active-only observer. Included by direct.rs.
#[cfg(windows)]
#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../../crates/guard-runtime/src/device/probe.rs"]
mod codec;
#[cfg(windows)]
mod order {
    use super::*;
    use guard_runtime::device::{Binding, Fault as Io, InstanceRequest, Phase, Session, Transport};
    use policy::app::{Channel, Held};
    use std::{cell::RefCell, rc::Rc};

    // No resolver or object evidence should be reachable in the closed phase.
    struct Never;
    impl Held for Never {
        fn same_objects(&self, _: &Self) -> bool {
            unreachable!()
        }
        fn process(&self) -> (usize, i64, u64, bool) {
            unreachable!()
        }
        fn file_stream(&self) -> usize {
            unreachable!()
        }
        fn loaded_stream(&self, _: u64) -> Option<usize> {
            unreachable!()
        }
        fn image(&self) -> Option<&[u8]> {
            unreachable!()
        }
        fn token_sid(&self) -> Option<&[u8]> {
            unreachable!()
        }
    }

    struct Wire {
        policy: policy::Policy,
        ops: Rc<RefCell<Vec<u16>>>,
        probe: Option<InstanceRequest>,
        target_revision: bool,
    }

    impl Transport for Wire {
        fn now(&self) -> u64 {
            2
        }
        fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, Io> {
            let request = guard_driver_api::decode(frame).unwrap();
            let op = request.command.opcode();
            assert!(!matches!(op, 2 | 3), "unexpected Prepare or Commit");
            self.ops.borrow_mut().push(op);
            let n = self
                .policy
                .exchange(frame, 2, &[], out)
                .ok_or(Io::Io)?
                .len();
            assert!(self.policy.active(2).is_none());
            Ok(n)
        }
        fn bound_stamp(&mut self, _: Plan<'_>, _: Binding, _: u64) -> Option<[u8; 32]> {
            Some([1; 32])
        }
        fn probe_carrier(&mut self, owner: Identity<'_>, q: InstanceRequest) -> Option<u64> {
            assert_eq!(q.phase, Phase::BeforePrepare);
            let carrier = instance::Probe {
                phase: q.phase as u32,
                pid: owner.process.pid,
                session: q.session,
                network: q.network,
                revision: q.revision,
                deadline: q.deadline,
                last: q.last,
                process: 100,
                file: 104,
                created: 222,
                birth: q.expected,
            };
            assert!(self.policy.record_probe(&carrier, 2, 45));
            assert!(self.probe.replace(q).is_none());
            Some(45)
        }
        fn probe_application(
            &mut self,
            app: Identity<'_>,
            request: InstanceRequest,
            b: Binding,
            carrier: u64,
        ) -> Option<u64> {
            assert_eq!(carrier, 45);
            let phase = request.phase;
            assert_eq!(phase, Phase::BeforePrepare);
            let q = self.probe.take().unwrap();
            assert_eq!(q.last, self.ops.borrow().len() as u64);
            assert_eq!(self.ops.borrow().last(), Some(&6));
            assert_eq!(b.revision, self.policy.revision + 1);
            // Even the current revision, which passes Channel's scope check,
            // lacks Active, the pinned app and a phase-two carrier.
            let revision = if self.target_revision {
                b.revision
            } else {
                self.policy.revision
            };
            {
                let body = codec::InstanceRequest {
                    phase: codec::Phase::BeforePrepare,
                    session: b.session,
                    network: b.network,
                    revision,
                    deadline: q.deadline,
                    last: q.last,
                    expected: 0,
                }
                .encode(app.process.pid, 108, 112, 333)
                .unwrap();
                assert!(instance::Probe::parse(&body).is_some());
                let mut frame = [0; 88];
                frame[..8].copy_from_slice(b"VGAP\x01\x00\x58\x00");
                frame[8..].copy_from_slice(&body);
                let mut channel = Channel::new(&self.policy, Never);
                assert!(
                    channel
                        .begin(
                            &self.policy,
                            &frame,
                            2,
                            |_| panic!("carrier reached"),
                            |_, _| panic!("resolver reached")
                        )
                        .is_none()
                );
            }
            assert!(self.policy.active(2).is_none());
            self.ops.borrow_mut().push(0); // test trace only, never on wire
            None
        }
    }

    #[test]
    fn vgap_cannot_bootstrap_gate() {
        // Each rejected begin consumes the VGAP scope. Never retry on that open.
        for target_revision in [true, false] {
            check_fresh_open(target_revision);
        }
    }
    fn check_fresh_open(target_revision: bool) {
        let (mut control, live, plan) = dual_fixture();
        let mut policy = policy::Policy::new();
        policy.network = 4;
        policy.revision = 4;
        policy.open(1);
        let ops = Rc::new(RefCell::new(Vec::new()));
        let mut session = Session::open(Wire {
            policy,
            ops: ops.clone(),
            probe: None,
            target_revision,
        })
        .unwrap();
        let mut gate = Gate::new(&mut session);
        let mut model = dual_model();
        let result = gate.install(&mut model, &mut control, &live, plan, sample(plan));
        assert_eq!(result, Err(Failure::Apply));
        assert_eq!(
            gate.refresh(&mut model, &mut control, &live, sample(plan)),
            Err(Failure::Closed)
        );
        drop(gate);
        assert!(session.empty().unwrap());
        // Capabilities, initial clear, denied attest, failure clear,
        // Gate::drop clear and the explicit empty readback.
        assert_eq!(*ops.borrow(), [1, 4, 6, 6, 0, 4, 6, 6, 4, 6, 6, 6]);
    }
}
