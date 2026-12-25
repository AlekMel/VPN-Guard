// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_driver_api::{Command, Mock, Snapshot};
use std::sync::{Arc, Mutex};

struct Wire(Mock, Arc<Mutex<Vec<u16>>>, bool);
impl Transport for Wire {
    fn now(&self) -> u64 {
        1
    }
    fn exchange(&mut self, input: &[u8], out: &mut [u8]) -> std::result::Result<usize, Fault> {
        let c = guard_driver_api::decode(input).unwrap().command;
        assert!(matches!(
            c,
            Command::Capabilities | Command::RevokeAll | Command::Status
        ));
        self.1.lock().unwrap().push(c.opcode());
        if self.2 && c == Command::Status {
            return Err(Fault::Io);
        }
        Ok(self.0.call(input, 1, out).unwrap().len())
    }
}

#[test]
fn no_independent_producer_never_opens() {
    let mut service = enrollment::Session::new();
    assert_eq!(service.poll(), enrollment::dns::Status::Disabled);
    assert!(service.gate.worker.is_none());
    assert_eq!(service.gate.stopped, Some(Stop::NoApproval));
}

#[test]
fn interruption_after_capabilities_requires_verified_cleanup() {
    use enrollment::dns::Status;
    for loss in [
        "dns", "revoke", "reset", "restart", "epoch", "readback", "missing",
    ] {
        let log = Arc::new(Mutex::new(Vec::new()));
        let io = Wire(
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
            log.clone(),
            loss == "readback",
        );
        let mut service = enrollment::Session::new();
        let active = service.active.clone();
        let ticket = active.test_ticket(1);
        assert!(ticket.gate_channel(None).is_some());
        let (done, result) = std::sync::mpsc::channel();
        let (tx, rx) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        service.gate.dispatch(&active, || {
            Ok(Box::new(move || {
                let answer = with_device(
                    io,
                    |s, n, r| {
                        assert_eq!((s, n, r), (9, 2, 5));
                        tx.send(()).unwrap();
                        wait.recv_timeout(Duration::from_secs(3)).unwrap();
                        (loss != "missing").then_some(())
                    },
                    || ticket.gate_channel(None).is_some(),
                    |_, _| panic!("retired session dispatched"),
                );
                drop(ticket);
                done.send(answer).unwrap();
                answer
            }))
        });
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(log.lock().unwrap().len(), 1);
        assert!(
            service
                .gate
                .launch(Box::new(|| panic!("duplicate worker")))
                .is_err()
        );
        service
            .gate
            .dispatch(&active, || panic!("duplicate source"));
        let mut replacement = None;
        match loss {
            "dns" => active.dns_veto(&Status::Failed),
            "revoke" | "readback" => active.invalidate(),
            "reset" => active.cancel_gate(),
            "restart" => drop(service),
            "epoch" => {
                service.poll();
            }
            "missing" => {}
            _ => unreachable!(),
        }
        if loss == "revoke" {
            replacement = Some(active.test_ticket(2));
        }
        release.send(()).unwrap();
        let expected = match loss {
            "missing" => Error::Unverified,
            "readback" => Error::Unavailable,
            _ => Error::Conflict,
        };
        assert_eq!(
            result.recv_timeout(Duration::from_secs(3)).unwrap(),
            Err(expected),
            "{loss}"
        );
        if let Some(ticket) = replacement {
            assert!(ticket.gate_channel(None).is_some());
        }
        assert_eq!(
            &*log.lock().unwrap(),
            &[
                Command::Capabilities.opcode(),
                Command::RevokeAll.opcode(),
                Command::Status.opcode()
            ]
        );
    }
}

#[test]
fn shutdown_does_not_report_success_after_worker_error() {
    let mut service = enrollment::Session::new();
    let ticket = service.active.test_ticket(9);
    service.gate.dispatch(&service.active, || {
        Ok(Box::new(move || {
            let start = Instant::now();
            while ticket.gate_channel(None).is_some() {
                assert!(start.elapsed() < Duration::from_secs(2));
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(Error::Conflict)
        }))
    });
    assert_eq!(service.shutdown(), Err(Error::Conflict));
    assert_eq!(service.shutdown(), Err(Error::Conflict));
}

#[test]
fn observer_cannot_bootstrap_or_reapprove() {
    use enrollment::dns::Status;
    let service = enrollment::Session::new();
    let active = &service.active;
    let ticket = active.test_ticket(1);
    // Before installation this observer has no lease to check.
    active.dns_veto(&Status::Unavailable);
    assert!(ticket.gate_channel(None).is_some());
    active.dns_veto(&Status::Failed);
    assert!(ticket.gate_channel(None).is_none());
    active.dns_veto(&Status::Matched);
    assert!(ticket.gate_channel(None).is_none());
    assert!(active.channel().gate_channel(None).is_none());
}
