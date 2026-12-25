// SPDX-License-Identifier: GPL-3.0-only
//! Only injected into private test builds. No SCM, named pipe, registry or DNS.
use super::*;
use crate::{
    approval::{Action, Phase},
    dns_policy as dns, profile_operations as ops,
};
use std::{
    cell::RefCell,
    fs,
    io::{self, BufRead, Read, Write},
    mem::ManuallyDrop,
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

pub(super) fn get(name: &str) -> Result<Vec<u8>> {
    fs::read(name).map_err(|_| Error::Storage)
}
pub(super) fn put(name: &str, b: &[u8]) -> Result<()> {
    writeln!(
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("writes")
            .unwrap(),
        "{name}"
    )
    .unwrap();
    fs::write(name, b).map_err(|_| Error::Storage)
}
fn snapshot() -> Vec<Option<Vec<u8>>> {
    ["intent", "tcp", "dns", "history", "writes"]
        .map(|p| {
            if Path::new(p).try_exists().unwrap() {
                Some(fs::read(p).unwrap())
            } else {
                None
            }
        })
        .to_vec()
}
struct Pipe {
    child: Child,
    out: io::BufReader<ChildStdout>,
    lose: bool,
    last_op: u8,
}
thread_local! {
    static PIPE:RefCell<Option<Pipe>>=const{RefCell::new(None)};
    static ADMIN:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
    static REQUEST:RefCell<Vec<u8>>=const{RefCell::new(Vec::new())};
}
pub(super) fn service_role() -> bool {
    true
}
pub(super) fn incoming() -> (Vec<u8>, [u8; 32], bool) {
    let data = REQUEST.take();
    assert!(data.starts_with(b"VGQ2"));
    let admin = ADMIN.get();
    (
        data,
        if admin {
            [4; 32]
        } else {
            approval::tests::fixture().0.owner
        },
        admin,
    )
}

#[test]
fn server() {
    assert!(std::env::var_os("MIX_CASE").is_some());
    let mut session = enrollment::Session::new();
    let mut tracker = Tracker::default();
    // Sentinels are never used or closed. All OS seams are replaced in scratch.
    let server = ManuallyDrop::new(Server {
        pipe: Handle(0),
        store: storage::Store::Machine(0),
        preview: None,
        readonly: false,
        mode: AccessMode::Journal,
    });
    let mut input = io::stdin();
    let mut size = [0; 4];
    while input.read_exact(&mut size).is_ok() {
        let n = u32::from_le_bytes(size) as usize;
        assert!((5..=MAX_FRAME).contains(&n));
        let mut b = vec![0; n];
        input.read_exact(&mut b).unwrap();
        let mut role = [0];
        input.read_exact(&mut role).unwrap();
        ADMIN.set(role[0] == 1);
        REQUEST.set(b);
        let result = server
            .exchange(&mut tracker, &mut session)
            .unwrap_or_else(|e| reply(Err(e)).to_vec());
        println!("\nFRAME {}", result.len());
        let mut out = io::stdout().lock();
        out.write_all(&result).unwrap();
        out.flush().unwrap();
    }
}

fn start() {
    start_at("MIX_PEER")
}
fn start_at(peer: &str) {
    let mut child = Command::new(std::env::var_os(peer).unwrap())
        .args(["--exact", "windows::mixed::server", "--nocapture"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = io::BufReader::new(child.stdout.take().unwrap());
    PIPE.set(Some(Pipe {
        child,
        out,
        lose: false,
        last_op: 0,
    }));
}
fn stop() {
    let mut peer = PIPE.take().unwrap();
    drop(peer.child.stdin.take());
    assert!(peer.child.wait().unwrap().success());
}
pub(super) fn send_frame(
    console: Option<u32>,
    data: &[u8],
    limit: usize,
    _: u64,
) -> Result<Vec<u8>> {
    assert!(console.is_none() && data.len() <= MAX_FRAME);
    if data.starts_with(b"VGQ2\xf1") && matrix::SWITCH.take() {
        stop();
        start_at("REPLACEMENT");
    }
    PIPE.with_borrow_mut(|slot| {
        let p = slot.as_mut().unwrap();
        let inner = if data.starts_with(b"VGQ2\xf1") {
            &data[37..]
        } else {
            data
        };
        let write = inner.starts_with(b"VGQ2DNS1") && matches!(inner.get(8), Some(5 | 7));
        if write {
            p.last_op = inner[8];
        }
        let input = p.child.stdin.as_mut().unwrap();
        input.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
        input.write_all(data).unwrap();
        input.write_all(&[u8::from(ADMIN.get())]).unwrap();
        input.flush().unwrap();
        loop {
            let mut line = String::new();
            assert!(
                p.out.read_line(&mut line).unwrap() > 0,
                "server ended before reply"
            );
            if let Some(size) = line.strip_prefix("FRAME ") {
                let n: usize = size.trim().parse().unwrap();
                assert!(n <= limit);
                let mut b = vec![0; n];
                p.out.read_exact(&mut b).unwrap();
                if write && std::mem::take(&mut p.lose) {
                    assert_eq!(b, b"DTB1");
                    return Err(Error::Unavailable);
                }
                return Ok(b);
            }
        }
    })
}

fn approve(policy: dns::Policy) {
    let user = dns::review().unwrap();
    let before = snapshot();
    ADMIN.set(true);
    assert_eq!(
        dns::change(&user, dns::Change::Approve(policy)),
        Err(Error::Conflict)
    );
    assert_eq!(before, snapshot());
    dns::change(&dns::review().unwrap(), dns::Change::Approve(policy)).unwrap();
    ADMIN.set(false);
}

#[test]
fn client() {
    let case = std::env::var("MIX_CASE").unwrap();
    let client = case.as_bytes()[5] - b'0';
    let server = case.as_bytes()[7] - b'0';
    let (j, mut p) = approval::tests::fixture();
    put("intent", &j.encode()).unwrap();
    start();
    let policy = dns::Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: p.tun,
        ipv4: [10, 0, 0, 53].into(),
        ipv6: "fd00::53".parse().unwrap(),
    };
    dns::change(&dns::review().unwrap(), dns::Change::Draft(policy)).unwrap();
    approve(policy);
    let dns = dns::review().unwrap();
    (p.dns_profile, p.dns) = dns::recheck(&dns, policy).unwrap();
    let first = profile_status().unwrap();
    assert_eq!(first.phase, Phase::Empty);
    let bind = |r: &approval::Decision| dns::bind_tcp(&dns, r, &p);
    let before = snapshot();
    let result = bind(&first);
    assert_eq!(
        PIPE.with_borrow(|slot| slot.as_ref().unwrap().last_op),
        client
    );
    if client != server {
        let expected = if server == 7 {
            Error::Unsupported
        } else {
            Error::Access
        };
        assert_eq!(result.err(), Some(expected));
        assert_eq!(before, snapshot());
        let legacy = change_profile(&first, Action::Draft(p.clone())).unwrap();
        let (revoked, op) = ops::change_tracked(
            ops::tracking_available().unwrap(),
            &legacy,
            Action::Revoke,
            Path::new("receipt"),
        )
        .unwrap();
        assert_eq!(revoked.phase, Phase::Revoked);
        // Revoke also withdraws the DNS session. Establish a fresh selection.
        approve(policy);
        let dns = dns::review().unwrap();
        let legacy = change_profile(&revoked, Action::Draft(p.clone())).unwrap();
        let before = snapshot();
        assert!(before.iter().all(Option::is_some));
        assert_eq!(dns::bind_tcp(&dns, &legacy, &p).err(), Some(expected));
        assert_eq!(before, snapshot());
        assert_eq!(
            ops::operation_status(&legacy, op),
            Ok(ops::Outcome::Recorded)
        );
        assert_eq!(dns::recheck(&dns, policy).unwrap(), (p.dns_profile, p.dns));
        assert_eq!(profile_status().unwrap().sequence, legacy.sequence);
        println!("mixed: {expected:?}, empty and populated snapshots unchanged");
    } else {
        let draft = result.unwrap();
        assert_eq!(draft.phase, Phase::Draft);
        assert!(!draft.confirmed);
        dns::check_tcp(&dns, &draft, &p).unwrap();
        PIPE.with_borrow_mut(|slot| slot.as_mut().unwrap().lose = true);
        assert_eq!(bind(&draft).err(), Some(Error::Unavailable));
        let after = snapshot();
        assert_eq!(bind(&draft).err(), Some(Error::Conflict));
        assert_eq!(after, snapshot());
        let observed = profile_status().unwrap();
        assert_eq!(observed.sequence, draft.sequence + 1);
        assert_eq!(observed.fingerprint, p.fingerprint().unwrap());
        assert_eq!(observed.phase, Phase::Draft);
        assert!(!observed.confirmed);
        dns::check_tcp(&dns, &observed, &p).unwrap();
        let (revoked, op) = ops::change_tracked(
            ops::tracking_available().unwrap(),
            &observed,
            Action::Revoke,
            Path::new("receipt"),
        )
        .unwrap();
        assert_eq!(revoked.phase, Phase::Revoked);
        assert!(!revoked.confirmed);
        let after = snapshot();
        stop();
        start();
        let fresh = profile_status().unwrap();
        assert_eq!(fresh.phase, Phase::Revoked);
        assert!(!fresh.confirmed);
        assert!(!dns::review().unwrap().confirmed);
        assert!(dns::check_tcp(&dns, &observed, &p).is_err());
        assert_eq!(
            ops::operation_status(&fresh, op),
            Ok(ops::Outcome::Recorded)
        );
        assert_eq!(after, snapshot());
        println!("matched: draft, lost ack, replay refused, revoke and restart verified");
    }
    stop();
}

#[path = "matrix.rs"]
mod matrix;

pub(super) fn challenge(ack: &[u8]) -> Result<(Vec<u8>, ([u8; 32], bool))> {
    println!("\nFRAME {}", ack.len());
    let mut out = io::stdout().lock();
    out.write_all(ack).unwrap();
    out.flush().unwrap();
    let mut input = io::stdin();
    let mut size = [0; 4];
    input
        .read_exact(&mut size)
        .map_err(|_| Error::Unavailable)?;
    let n = u32::from_le_bytes(size) as usize;
    assert!((5..=MAX_FRAME).contains(&n));
    let mut data = vec![0; n];
    input.read_exact(&mut data).unwrap();
    let mut role = [0];
    input.read_exact(&mut role).unwrap();
    ADMIN.set(role[0] == 1);
    REQUEST.set(data);
    let (b, id, admin) = incoming();
    Ok((b, (id, admin)))
}
