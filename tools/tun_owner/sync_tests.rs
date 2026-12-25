// SPDX-License-Identifier: GPL-3.0-only
#![allow(dead_code)]
use super::*;
use std::{process::Command, time::Duration};
#[path = "../../crates/guard-runtime/src/windows/kext/preconnect/bridge.rs"]
mod bridge;
#[path = "../../crates/guard-runtime/src/windows/kext/preconnect/events.rs"]
mod events;
#[path = "../tcp_window.rs"]
mod tcp_window;
#[path = "../../kernel/protocol/src/observation.rs"]
mod wire;
const RUN: &str = "0123456789abcdef0123456789abcdef";
const SECOND: Duration = Duration::from_secs(1);

fn marker(pid: u32, kind: &str, a: u64, b: u64) -> Vec<u8> {
    let mut data = 123u32.to_le_bytes().to_vec();
    data.extend_from_slice(format!("VGTC1 {pid} {kind} {a} {b}\0").as_bytes());
    data
}

#[test]
fn isolated_windows() {
    let mut w = tcp_window::Window::after(100000001);
    assert!(!w.accept(&marker(9, "ARM", 100000000, 100000010), 123, 9));
    assert!(!w.accept(&marker(9, "ARM", 100000011, 100000020), 123, 9));
    let mut w = tcp_window::Window::after(100000001);
    let arm = marker(9, "ARM", 100000010, 100000020);
    assert!(!w.accept(&arm, 124, 9));
    assert!(!w.accept(&arm, 123, 8));
    assert!(w.accept(&arm, 123, 9));
    assert!(w.fresh_at(100750019));
    assert!(!w.fresh_at(100750020));
    assert!(!w.accept(&arm, 123, 9));
    assert!(!w.fresh_at(100000021));
    let mut current = tcp_window::Window::after(100000001);
    assert!(current.accept(&arm, 123, 9));
    assert!(!current.accept(&marker(8, "READ", 100000031, 100000032), 123, 9));
    assert!(!current.contains(100000021));
    assert!(!current.accept(&marker(9, "READ", 110000000, 110000001), 123, 9));
    assert!(!current.contains(100000021));
}

#[test]
#[ignore]
fn watcher() {
    let case = std::env::var("OWNER_CASE").unwrap();
    println!();
    let t = std::time::Instant::now();
    if case == "missing" {
        while owner_gate::connected() && t.elapsed() < SECOND {
            std::thread::sleep(SECOND / 100);
        }
        std::process::exit(5)
    }

    if owner_gate::wait_start(if case == "wrong" { "wrong" } else { RUN }, SECOND * 4).is_err() {
        std::process::exit(4)
    }
    if case == "slow" {
        assert!(t.elapsed() >= SECOND)
    }
    if case == "early" {
        std::process::exit(3)
    }
    if case != "silent" {
        owner_gate::ready(RUN).unwrap();
    }
    if case == "repeat" {
        owner_gate::ready(RUN).unwrap();
        std::thread::sleep(SECOND / 10);
        return;
    }
    std::thread::sleep(Duration::from_millis(100));
    if matches!(case.as_str(), "silent" | "cancel" | "ready-loss") {
        while owner_gate::connected() && t.elapsed() < SECOND * 3 {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!owner_gate::connected());
        return;
    }
    assert!(owner_gate::connected());
    let pid = std::process::id();
    let scope = events::Scope {
        session: 11,
        network: 1,
        revision: 2,
        last: 4,
        deadline: 13,
        pid,
        birth: 45,
        created: 987,
        approval: [1; 32],
        epoch: 5,
        peer: "192.0.2.2:443".parse().unwrap(),
    };
    let mut w = tcp_window::Window::after(100000001);
    let tick = Cell::new(10);
    let n = Cell::new(0);
    let result = bridge::observe(
        scope,
        10,
        || tick.get(),
        |buf| {
            let q = wire::Request::decode(buf)?;
            assert_eq!(q.id, if n.get() == 0 { 0 } else { 99 });
            n.set(n.get() + 1);
            Some(
                wire::Reply {
                    id: 99,
                    at: 10,
                    ..Default::default()
                }
                .encode(q),
            )
        },
        || {
            assert_eq!(n.get(), 1);
            assert!(w.accept(&marker(pid, "ARM", 100000010, 100000020), 123, pid));
            assert!(w.fresh_at(100000021));
            if case == "tick" {
                tick.set(11);
            }
            Some(())
        },
    );
    if case == "tick" {
        assert!(result.is_none());
        assert_eq!(n.get(), 1);
        assert!(!w.contains(100000021));
        std::process::exit(2)
    }
    assert!(result.is_some());
    assert_eq!(n.get(), 2);
    assert!(!w.accept(&marker(pid, "READ", 100750020, 100750030), 123, pid));
    assert!(w.contains(100000021));
}

#[test]
fn sequence() {
    for case in [
        "ready-loss",
        "slow",
        "repeat",
        "wrong",
        "missing",
        "silent",
        "early",
        "cancel",
        "tick",
    ] {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--ignored",
            "--exact",
            "tests::sync_tests::watcher",
            "--nocapture",
        ])
        .env("OWNER_CASE", case);
        let peer = owner_gate::Peer::spawn(
            &mut cmd,
            RUN,
            if case == "missing" {
                SECOND / 5
            } else {
                SECOND * 3
            },
        );
        if matches!(case, "wrong" | "missing") {
            assert!(peer.is_err());
            continue;
        }
        let mut peer = peer.unwrap();
        let f = Fake {
            failure: case,
            calls: RefCell::new(vec![]),
            reads: Cell::new(0),
        };
        let mut polls = 0;
        let result = supervised(
            &&f,
            &mut peer,
            || {
                polls += 1;
                Ok((case == "cancel" && polls >= 6).then_some(Stop::Cancelled))
            },
            SECOND / 2,
        );
        assert_eq!(&*f.calls.borrow(), &["create", "start", "end", "close"]);
        match case {
            "ready-loss" => {
                assert_eq!(result.unwrap_err().to_string(), "lost at READY");
                assert_eq!(f.reads.get(), 9);
            }
            "slow" => assert_eq!(result.unwrap(), Stop::Exited),
            "cancel" => assert_eq!(result.unwrap(), Stop::Cancelled),
            _ => assert!(result.is_err()),
        }
        let status = peer.finish().unwrap();
        assert_eq!(
            status.code(),
            Some(match case {
                "early" => 3,
                "tick" => 2,
                _ => 0,
            })
        );
    }
}
