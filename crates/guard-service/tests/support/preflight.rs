// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use policy::app::{
    CreationFile, Held,
    preflight::{Candidate, Pin},
};
use std::rc::Rc;
#[derive(Clone)]
struct Object(Rc<Option<CreationFile>>);
impl Held for Object {
    fn same_objects(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
    fn process(&self) -> (usize, i64, u64, bool) {
        (6, 333, 57, true)
    }
    fn file_stream(&self) -> usize {
        120
    }
    fn loaded_stream(&self, key: u64) -> Option<usize> {
        (key == 57).then_some(120)
    }
    fn creation_file(&self) -> Option<&CreationFile> {
        self.0.as_ref().as_ref()
    }
    fn image(&self) -> Option<&[u8]> {
        Some(b"app fixture")
    }
    fn token_sid(&self) -> Option<&[u8]> {
        Some(b"fixture")
    }
}
struct Trial<'a> {
    file: File<'a>,
    obj: Object,
    pin: Option<Pin<Object>>,
    expected: Candidate,
    fault: &'static str,
    trace: Rc<RefCell<Vec<u16>>>,
}
impl Transport for Trial<'_> {
    fn now(&self) -> u64 {
        2
    }
    fn clear_local(&mut self) {
        self.pin = None;
    }
    fn bound_stamp(&mut self, p: Plan<'_>, b: Binding, d: u64) -> Option<[u8; 32]> {
        self.file.bound_stamp(p, b, d)
    }
    fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, IoFault> {
        let op = abi::decode(frame).unwrap().command.opcode();
        if matches!(op, 2 | 3) {
            let now = if op == 3 && self.fault == "late commit" {
                3
            } else {
                2
            };
            let n = self
                .pin
                .as_mut()
                .unwrap()
                .exchange(&mut self.file.kernel.borrow_mut(), frame, now, out, |key| {
                    key == 45 && self.file.owner.owns(1, 41)
                })
                .ok_or(IoFault::Denied)?;
            self.trace.borrow_mut().push(op);
            return Ok(n);
        }
        self.file.exchange(frame, out)
    }
    fn probe_carrier(&mut self, who: Identity<'_>, q: InstanceRequest) -> Option<u64> {
        self.file.probe_carrier(who, q)
    }
    fn probe_application(
        &mut self,
        who: Identity<'_>,
        q: InstanceRequest,
        b: Binding,
        carrier: u64,
    ) -> Option<u64> {
        let valid = |key| key == 45 && self.file.owner.owns(1, 41);
        assert_eq!(carrier, 45);
        assert_eq!(who, self.file.plan.owner);
        assert_eq!(q.revision, b.revision);
        let obj = self.obj.clone();
        let kernel = self.file.kernel;
        let probe = instance::Probe {
            phase: q.phase as u32,
            pid: who.process.pid,
            session: q.session,
            network: q.network,
            revision: q.revision,
            deadline: q.deadline,
            last: q.last,
            process: 108,
            file: 112,
            created: 333,
            birth: q.expected,
        };
        self.trace.borrow_mut().push(10 + probe.phase as u16);
        if q.phase == Phase::BeforePrepare {
            assert!(kernel.borrow_mut().active(2).is_none());
            self.pin = Pin::new(&kernel.borrow(), obj.clone(), self.expected);
        }
        let pin = self.pin.as_mut()?;
        if q.phase == Phase::Active {
            let mut frame = [0u8; 88];
            frame[..8].copy_from_slice(b"VGAP\x01\x00\x58\x00");
            for (dst, n) in frame[8..].chunks_exact_mut(8).zip([
                (6u64 << 32) | 2,
                q.session,
                q.network,
                q.revision,
                q.deadline,
                q.last,
                108,
                112,
                333,
                q.expected,
            ]) {
                dst.copy_from_slice(&n.to_le_bytes());
            }
            let pending = pin.active(&kernel.borrow(), &probe)?.begin(
                &kernel.borrow(),
                &frame,
                2,
                valid,
                |_, _| Some(obj),
            )?;
            let measured = pending.measure()?;
            let reply = measured.finish(&kernel.borrow(), 2, |key| {
                valid(key) && self.fault != "active loss"
            })?;
            return Some(u64::from_le_bytes(reply[24..].try_into().unwrap()));
        }
        let held = if self.fault == "replacement" && q.phase == Phase::BeforeCommit {
            Object(Rc::new(None))
        } else {
            obj
        };
        let pending = pin.begin(&kernel.borrow(), probe, 2, held, valid)?;
        let measured = pending.measure()?;
        let now = match self.fault {
            "generation" => {
                kernel.borrow_mut().network += 1;
                2
            }
            "reset" => {
                let cmd = abi::Request {
                    id: q.last + 1,
                    session: q.session,
                    network: q.network,
                    revision: 4,
                    command: abi::Command::RevokeAll,
                };
                assert!(matches!(
                    kernel
                        .borrow_mut()
                        .apply(cmd, abi::Records::default(), 2, &[]),
                    abi::Outcome::Ok(_)
                ));
                2
            }
            "expired" => 5,
            _ => 2,
        };
        measured.finish(&kernel.borrow(), now, valid)
    }
    fn attest(&mut self, b: Binding, p: Plan<'_>, phase: Phase) -> bool {
        self.file.attest(b, p, phase) && self.fault != "independent loss"
    }
}

#[test]
fn application_pin_precedes_prepare_and_active_requires_status() {
    for (fault, expected) in [
        ("control", &[10, 2, 11, 3, 12][..]),
        ("file only", &[10]),
        ("digest only", &[10]),
        ("prior image", &[10]),
        ("other process", &[10]),
        ("other stream", &[10]),
        ("generation", &[10]),
        ("reset", &[10]),
        ("expired", &[10]),
        ("replacement", &[10, 2, 11]),
        ("late commit", &[10, 2, 11]),
        ("catalog", &[10]),
        ("wrong image", &[10]),
        ("wrong SID", &[10]),
        ("independent loss", &[10]),
        ("active loss", &[10, 2, 11, 3, 12]),
    ] {
        let (_, _, mut plan) = dual_fixture();
        plan.owner.image.sha256 = sha256(b"app fixture");
        let mut rec = vpn_records();
        rec.apps[0].image_hash = plan.owner.image.sha256;
        rec.links.push(LinkRecord {
            family: 6,
            priority: 1,
            ..rec.links[0]
        });
        let candidate = Candidate {
            rule: 7,
            image: if fault == "wrong image" {
                [1; 32]
            } else {
                rec.apps[0].image_hash
            },
            sid: if fault == "wrong SID" {
                [1; 32]
            } else {
                rec.apps[0].sid_hash
            },
            carrier: 45,
            digest: if fault == "catalog" {
                [8; 32]
            } else {
                rec.digest()
            },
        };
        let owner = device_gate::Owner::new();
        assert!(owner.open(1, 41));
        let kernel = RefCell::new(policy::Policy::new());
        kernel.borrow_mut().revision = 4;
        kernel.borrow_mut().network = 4;
        kernel.borrow_mut().open(1);
        let file = File {
            kernel: &kernel,
            owner: &owner,
            id: 1,
            lose: 0,
            plan,
        };
        let trace = Rc::new(RefCell::new(Vec::new()));
        let witness = Rc::new((fault != "file only").then(|| CreationFile {
            key: if fault == "other process" { 58 } else { 57 },
            stream: if fault == "other stream" { 121 } else { 120 },
            raw: match fault {
                "digest only" => plan.owner.image.sha256.as_slice().into(),
                "prior image" => b"prior bytes".as_slice().into(),
                _ => b"app fixture".as_slice().into(),
            },
        }));
        let mut session = Session::open(Trial {
            file,
            obj: Object(witness.clone()),
            pin: None,
            expected: candidate,
            fault,
            trace: trace.clone(),
        })
        .unwrap();
        session.reset().unwrap();
        let active =
            session.stage(plan, 2) && session.commit() && session.inspect() == Some(Some(plan));
        assert_eq!(&*trace.borrow(), expected, "{fault}");
        assert_eq!(active, fault == "control", "{fault}");
        if active {
            assert_eq!(session.inspect(), Some(Some(plan)));
        }
        assert_eq!(Rc::strong_count(&witness), 3);
        let reset = session.reset();
        if matches!(fault, "generation" | "reset" | "late commit" | "catalog") {
            assert!(reset.is_err(), "{fault}");
            assert_eq!(session.reset(), Err(IoFault::Closed));
            // No empty readback: retain the approved pin until file close.
            assert_eq!(Rc::strong_count(&witness), 3);
        } else {
            reset.unwrap();
            assert!(session.empty().unwrap());
            assert_eq!(Rc::strong_count(&witness), 2);
        }
        drop(session);
        assert_eq!(Rc::strong_count(&witness), 1);
        assert!(!owner.connected());
    }
}
