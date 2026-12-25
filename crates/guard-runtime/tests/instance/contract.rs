// SPDX-License-Identifier: GPL-3.0-only
//! After applying tcp94-instance.patch, compile directly with rustc --test
//! --edition 2021 crates/guard-runtime/tests/instance/contract.rs
//! This links only the two codecs and pure kernel policy, never WDK or SYS.
#![allow(dead_code, unused_imports)]
extern crate self as protocol;
#[path = "../../../../kernel/protocol/src/abi/mod.rs"]
mod abi;
#[path = "../../../../kernel/driver/src/instance.rs"]
mod instance;
#[path = "../../../../kernel/driver/src/policy.rs"]
mod policy;
#[path = "../../src/device/probe.rs"]
mod wire;

use abi::{Command, Outcome, Records, Request, Snapshot};
use wire::{InstanceRequest, Phase::*};

#[test]
fn unchanged_vg01_sequence_and_exact_transport_handle_layout() {
    let mut device = policy::Policy::new();
    device.open(11);
    let send = |device: &mut policy::Policy, id, revision, command| {
        let r = Request {
            id,
            command,
            revision,
            session: if id == 1 { 0 } else { 11 },
            network: if id == 1 { 0 } else { 1 },
        };
        assert!(matches!(
            device.apply(r, Records::default(), 10, &[]),
            Outcome::Ok(_)
        ));
    };
    let request = |phase, last, expected| InstanceRequest {
        phase,
        session: 11,
        network: 1,
        revision: 2,
        deadline: 13,
        last,
        expected,
    };
    let read = |q: InstanceRequest| {
        let b = q.encode(44, 100, 104, 987).unwrap();
        let k = instance::Probe::parse(&b).unwrap();
        assert_eq!((k.pid, k.process, k.file, k.created), (44, 100, 104, 987));
        assert!(k.matches(44, 987, 45, true, 8, 8));
        assert!(!k.matches(44, 987, 45, false, 8, 8));
        assert!(!k.matches(44, 987, 45, true, 8, 9));
        k
    };
    send(&mut device, 1, 0, Command::Capabilities);
    assert!(!device.probe_window(&read(request(BeforePrepare, 1, 0)), 10));
    send(&mut device, 2, 1, Command::RevokeAll);
    send(&mut device, 3, 1, Command::Status);
    send(&mut device, 4, 1, Command::Status);
    let first = request(BeforePrepare, 4, 0);
    let mut wrong = first;
    wrong.session += 1;
    assert!(!device.probe_window(&read(wrong), 10));
    assert!(device.record_probe(&read(first), 10, 45));
    let key = first.response(&45u64.to_le_bytes()).unwrap();
    send(
        &mut device,
        5,
        1,
        Command::Prepare(Snapshot {
            id: 8,
            revision: 2,
            apps: 0,
            links: 0,
            endpoints: 0,
        }),
    );
    let second = request(BeforeCommit, 5, key);
    assert!(!device.probe_window(&read(request(BeforeCommit, 4, key)), 10));
    assert!(device.record_probe(&read(second), 10, key));
    assert_eq!(second.response(&46u64.to_le_bytes()), None);
    send(&mut device, 6, 1, Command::Commit(8));
    for id in [7, 8] {
        send(&mut device, id, 2, Command::Status);
        let q = request(Active, id, key);
        assert!(device.record_probe(&read(q), 10, key));
        assert_eq!(q.response(&key.to_le_bytes()), Some(key));
    }
    send(&mut device, 9, 2, Command::RevokeAll);
    send(&mut device, 10, 2, Command::Status);
    assert!(!device.probe_window(&read(request(Active, 10, key)), 10));
    device.open(12);
    assert!(!device.probe_window(&read(request(Active, 8, key)), 10));
}
