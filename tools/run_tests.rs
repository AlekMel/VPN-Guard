// SPDX-License-Identifier: GPL-3.0-only
//! No sockets, DBWIN, service, DLL or driver. One local child acts as two
//! overlapping handlers. The real SCM dispatcher serializes Reset.
#![allow(dead_code)]
use super::{
    run_window::{Reader, Signal},
    tcp_window::Window,
};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};
#[path = "../crates/guard-runtime/src/windows/kext/preconnect/bridge.rs"]
mod bridge;
#[path = "../crates/guard-runtime/src/windows/kext/preconnect/events.rs"]
mod events;
#[path = "../crates/guard-runtime/src/windows/run_id.rs"]
mod run_id;
#[path = "../kernel/protocol/src/observation.rs"]
mod wire;
use run_id::{Id, Trace};
const A: &str = "0123456789abcdef0123456789abcdef";
const B: &str = "0123456789abcdef0123456789abcdee";
fn id(s: &str) -> Id {
    Id::parse(s.as_bytes()).unwrap()
}
fn request() -> Vec<u8> {
    let mut b = b"VGI1\x14\0\0\0".to_vec();
    b.extend(2u64.to_le_bytes());
    b.extend(br"C:\Windows\System32\taskmgr.exe");
    b
}
fn fake_device(t: &Trace, pid: u32, n: u64, during: impl FnOnce()) {
    let scope = events::Scope {
        session: n,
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
    let mut calls = 0;
    let snapshot = bridge::observe(
        scope,
        10,
        || 10,
        |buf| {
            let q = wire::Request::decode(buf)?;
            assert_eq!(q.id, if calls == 0 { 0 } else { n });
            calls += 1;
            if calls == 2 {
                println!("{}", t.timing(pid, "READ", 100750020, 100750030)?);
            }
            Some(
                wire::Reply {
                    id: n,
                    at: 10,
                    ..Default::default()
                }
                .encode(q),
            )
        },
        || {
            println!("{}", t.timing(pid, "ARM", 100000010, 100000020)?);
            during();
            Some(())
        },
    );
    assert!(snapshot.is_some() && calls == 2);
    t.message
        .set("VPN Guard: instance verified, no ALE, reset verified")
        .unwrap();
    println!("{}", t.finish(100750040).unwrap());
    // Opaque test payload. Real client additionally requires Review::decode.
    println!("{}", String::from_utf8(t.id.reply(&[b'R'; 40])).unwrap());
}

#[test]
#[ignore]
fn service_fixture() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let frame = 36 + request().len();
    assert_eq!(input.len(), frame * 3);
    let mut runs = input.chunks_exact(frame).map(|b| {
        let (run, payload) = Id::split(b).unwrap();
        assert_eq!(payload, request());
        run.reserve()
    });
    let first = runs.next().unwrap().unwrap();
    let second = runs.next().unwrap().unwrap();
    assert!(runs.next().unwrap().is_none());
    println!();
    let pid = std::env::var("LAB_PID").unwrap().parse().unwrap();
    fake_device(&first, pid, 11, || fake_device(&second, pid, 12, || {}));
    println!("REPLAY_DENIED");
    println!("VGTC1 {pid} ARM 100000010 100000020");
    println!("{}", String::from_utf8(vec![b'R'; 40]).unwrap());
}

#[test]
fn overlapping_same_pids() {
    let pid = std::process::id();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--ignored",
            "run_tests::service_fixture",
            "--nocapture",
        ])
        .env("LAB_PID", pid.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let scm = child.id();
    let mut pipe = child.stdin.take().unwrap();
    for s in [A, B, A] {
        pipe.write_all(&id(s).request(&request())).unwrap();
    }
    drop(pipe);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let lines = String::from_utf8(out.stdout).unwrap();
    assert!(lines.lines().any(|l| l == "REPLAY_DENIED"));
    let replies: Vec<_> = lines.lines().filter(|l| l.starts_with("VGR2")).collect();
    assert_eq!(replies.len(), 2);
    for (i, s) in [B, A].into_iter().enumerate() {
        assert_eq!(
            id(s).review(replies[i].as_bytes()),
            Some([b'R'; 40].as_slice())
        );
        assert!(id(s).review(replies[1 - i].as_bytes()).is_none());
        assert!(id(s).review(&replies[i].as_bytes()[..75]).is_none());
        assert!(id(s).review(&[b'R'; 40]).is_none());
    }
    let frames: Vec<_> = lines
        .lines()
        .filter(|l| l.starts_with("VGTC2 "))
        .map(|l| {
            let mut b = scm.to_le_bytes().to_vec();
            b.extend(l.as_bytes());
            b.push(0);
            b
        })
        .collect();
    assert_eq!(frames.len(), 6);
    // A.arm B.arm B.read B.final A.read A.final
    let run = |s: &str, order: &[usize], cancel: usize, late: usize| {
        let mut w = Window::after(100000001);
        let mut r = Reader::new(s.as_bytes().try_into().unwrap(), scm, pid);
        let mut signals = Vec::new();
        for &i in order {
            let now = if i == late {
                120000010
            } else if i < 2 {
                100000021
            } else {
                100750042
            };
            let signal = r.accept(&mut w, &frames[i], now, i != cancel);
            if signal != Signal::Ignore {
                signals.push(signal)
            }
        }
        signals == [Signal::Arm, Signal::Final("NO_ALE")] && w.contains(100000021)
    };
    let all = [0, 1, 2, 3, 4, 5];
    for s in [A, B] {
        assert!(run(s, &all, 9, 9))
    }
    assert!(!run(A, &[0, 2, 3], 9, 9)); // late B cannot finish A
    assert!(!run(A, &[0, 4], 9, 9));
    assert!(!run(A, &[0, 5], 9, 9));
    assert!(!run(A, &[4, 0, 5], 9, 9));
    assert!(!run(A, &[0, 0, 4, 5], 9, 9));
    assert!(!run(A, &[0, 4, 4, 5], 9, 9));
    assert!(!run(A, &[0, 4, 5, 5], 9, 9));
    assert!(!run(A, &all, 4, 9));
    assert!(!run(A, &all, 5, 9));
    assert!(!run(A, &all, 9, 5));
    let mut r = Reader::new(*A.as_bytes().first_chunk().unwrap(), scm, pid);
    let mut w = Window::after(100000001);
    let mut old = scm.to_le_bytes().to_vec();
    old.extend(
        lines
            .lines()
            .find(|l| l.starts_with("VGTC1 "))
            .unwrap()
            .as_bytes(),
    );
    old.push(0);
    let old_reply = lines.lines().find(|l| l.starts_with("RRRR")).unwrap();
    assert!(id(A).review(old_reply.as_bytes()).is_none());
    assert_eq!(r.accept(&mut w, &old, 100000021, true), Signal::Ignore);
    assert!(!w.fresh_at(100000021));
    assert!(Id::split(&request()).is_none());
    assert!(Id::parse(&[b'0'; 32]).is_none());
    assert!(Id::parse(&[b'A'; 32]).is_none());
}

#[test]
#[ignore]
fn lost_owner() {
    let pid = std::process::id();
    let mut r = Reader::new(A.as_bytes().try_into().unwrap(), pid, pid);
    let mut w = Window::after(100000001);
    let t = id(A).reserve().unwrap();
    let frame = |line: String| {
        let mut b = pid.to_le_bytes().to_vec();
        b.extend(line.as_bytes());
        b.push(0);
        b
    };
    assert_eq!(
        r.accept(
            &mut w,
            &frame(t.timing(pid, "ARM", 100000010, 100000020).unwrap()),
            100000021,
            super::owner_gate::connected()
        ),
        Signal::Arm
    );
    println!("\nARMED");
    std::io::stdout().flush().unwrap();
    let start = std::time::Instant::now();
    while super::owner_gate::connected() && start.elapsed().as_secs() < 3 {
        std::thread::sleep(std::time::Duration::from_millis(5))
    }
    assert_eq!(
        r.accept(
            &mut w,
            &frame(t.timing(pid, "READ", 100750020, 100750030).unwrap()),
            100750031,
            super::owner_gate::connected()
        ),
        Signal::Abort
    );
    t.message
        .set("VPN Guard: instance verified, no ALE, reset verified")
        .unwrap();
    assert_eq!(
        r.accept(
            &mut w,
            &frame(t.finish(100750040).unwrap()),
            100750041,
            true
        ),
        Signal::Abort
    );
}
#[test]
fn cancel_on_pipe_close() {
    use std::io::BufRead;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--ignored",
            "run_tests::lost_owner",
            "--nocapture",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    assert!(
        output
            .by_ref()
            .lines()
            .map_while(Result::ok)
            .any(|l| l == "ARMED")
    );
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
}

#[test]
fn keep_only_whitelisted_labels_for_an_ordered_read() {
    for (msg, expected) in [
        ("ALE only, reset verified", Signal::Final("ALE_ONLY")),
        (
            "ALE and STREAM observed, reset verified",
            Signal::Final("PAIRED"),
        ),
        ("instance only, revoked, TCP unconfirmed", Signal::Abort),
        ("reset only", Signal::Abort),
        ("unknown", Signal::Abort),
    ] {
        let mut r = Reader::new(A.as_bytes().try_into().unwrap(), 17, 44);
        let mut w = Window::after(100000001);
        let mut emit = |body: &str, now| {
            let mut frame = 17u32.to_le_bytes().to_vec();
            frame.extend(format!("VGTC2 {A} 44 {body}\0").as_bytes());
            r.accept(&mut w, &frame, now, true)
        };
        assert_eq!(emit("ARM 100000010 100000020", 100000021), Signal::Arm);
        assert_eq!(emit("READ 100750020 100750030", 100750031), Signal::Ignore);
        assert_eq!(
            emit(&format!("FINAL 100750040 VPN Guard: {msg}"), 100750041),
            expected
        );
    }
}
