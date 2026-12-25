// SPDX-License-Identifier: GPL-3.0-only
//! Only injected into private test builds. Storage helpers appended by named.py.
use super::*;
use crate::{
    approval::{Action, Phase},
    dns_policy as dns, profile_operations as ops,
};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Child, Command},
    sync::atomic::AtomicU32,
    thread,
};

pub(super) static EXPECTED: AtomicU32 = AtomicU32::new(0);

pub(super) fn user_acl() -> Vec<u16> {
    // SAFETY: user mode. Own the queried token through SID conversion. The
    // aligned array holds TOKEN_USER and its SID, and the OS returns a
    // terminated string owned until LocalFree. Nothing leaves this process.
    unsafe {
        let mut raw = 0;
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw),
            0
        );
        let token = Handle(raw);
        let mut b = [0u64; 128];
        let mut len = 0;
        assert_ne!(
            GetTokenInformation(token.0, TokenUser, b.as_mut_ptr().cast(), 1024, &mut len),
            0
        );
        let sid = (*b.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        assert_ne!(IsValidSid(sid), 0);
        let mut ptr = null_mut();
        assert_ne!(ConvertSidToStringSidW(sid, &mut ptr), 0);
        let mut n = 0;
        while *ptr.add(n) != 0 {
            n += 1;
        }
        let text = String::from_utf16(std::slice::from_raw_parts(ptr, n));
        LocalFree(ptr.cast());
        wide(&format!("D:P(A;;0x00100083;;;{})", text.unwrap()))
    }
}

pub(super) fn role(pipe: &Handle, actual: [u8; 32]) -> Result<([u8; 32], bool)> {
    let mut pid = 0;
    // SAFETY: user mode, synchronous PID query on the live server pipe.
    if unsafe { GetNamedPipeClientProcessId(pipe.0, &mut pid) } == 0
        || pid != client_pid()
        || actual != process_user()?
    {
        return Err(Error::Access);
    }
    let admin = Path::new("elevated-fixture").exists();
    Ok((
        if admin {
            [4; 32]
        } else {
            approval::tests::fixture().0.owner
        },
        admin,
    ))
}
fn client_pid() -> u32 {
    std::env::var("TEST_CLIENT").unwrap().parse().unwrap()
}
pub(super) fn service_role() -> bool {
    client_pid() != std::process::id()
}
fn flag(which: &str, pid: u32) -> String {
    format!("{which}-{pid}")
}
pub(super) fn running(start: Instant) -> bool {
    assert!(start.elapsed() < Duration::from_secs(30), "server watchdog");
    !Path::new(&flag("stop", std::process::id())).exists()
}
pub(super) fn drop_reply(b: &[u8]) -> bool {
    if b.starts_with(b"VGOR1") && Path::new("drop-next").exists() {
        fs::rename("drop-next", "dropped").unwrap();
        true
    } else {
        false
    }
}
#[test]
fn server() {
    let _ = client_pid();
    let service = Server {
        pipe: create(None).unwrap(),
        store: storage::Store::Machine(0),
        preview: None,
        readonly: false,
        mode: AccessMode::Journal,
    };
    fs::write(flag("ready", std::process::id()), []).unwrap();
    let result = service.serve();
    std::mem::forget(service.store); // fixture sentinel, never a registry handle
    drop(service.pipe);
    result.unwrap();
}

struct Peer(Child);
impl Peer {
    fn start() -> Self {
        let mut c = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "windows::mixed::server", "--nocapture"])
            .env("TEST_CLIENT", std::process::id().to_string())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !Path::new(&flag("ready", c.id())).exists() {
            assert!(c.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(8));
            thread::sleep(Duration::from_millis(10));
        }
        EXPECTED.store(c.id(), Ordering::Release);
        Self(c)
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = fs::write(flag("stop", self.0.id()), []);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            if let Ok(Some(status)) = self.0.try_wait() {
                if !thread::panicking() {
                    assert!(status.success())
                }
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
        if !thread::panicking() {
            panic!("stuck peer")
        }
    }
}

fn handshake() -> (Handle, Vec<u8>) {
    let h = open_test_channel(None).unwrap();
    write(&h, b"VGQ2\xf0DNS2").unwrap();
    let ack = read(&h, 36, 2000).unwrap();
    assert!(ack.len() == 36 && ack.starts_with(b"VGC2"));
    (h, ack[4..].to_vec())
}
fn submit(raw: &[u8], token: &[u8]) -> Vec<u8> {
    [b"VGQ2\xf1".as_slice(), token, raw].concat()
}
fn draft() -> Vec<u8> {
    let d = profile_status().unwrap();
    let p = approval::tests::fixture().1;
    [b"VGQ2\x01".as_slice(), &d.ticket, &p.encode()].concat()
}
fn init() -> Peer {
    put("intent", &approval::tests::fixture().0.encode()).unwrap();
    Peer::start()
}
#[test]
fn interrupt() {
    let peer = init();
    let before = snapshot();
    let raw = draft();
    let h = open_test_channel(None).unwrap();
    write(&h, &raw).unwrap();
    assert_eq!(
        response(&read(&h, 18, 2000).unwrap()).err(),
        Some(Error::Unsupported)
    );
    drop(h);
    let (h, old) = handshake();
    assert_eq!(before, snapshot());
    drop(h);
    let (h, next) = handshake();
    assert_ne!(old, next);
    write(&h, &submit(&raw, &old)).unwrap();
    assert_eq!(
        response(&read(&h, 18, 2000).unwrap()).err(),
        Some(Error::Conflict)
    );
    drop(h);
    let (h, _) = handshake();
    let start = Instant::now();
    assert_eq!(
        response(&read(&h, 18, 2500).unwrap()).err(),
        Some(Error::Unavailable)
    );
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(350) && elapsed < Duration::from_secs(3));
    println!("silent continuation expired in {} ms", elapsed.as_millis());
    drop(h);
    let (h, token) = handshake();
    drop(h);
    let old_pid = peer.0.id();
    drop(peer);
    let replacement = Peer::start();
    assert_ne!(replacement.0.id(), old_pid);
    EXPECTED.store(old_pid, Ordering::Release);
    assert!(matches!(open_test_channel(None), Err(Error::Access)));
    EXPECTED.store(replacement.0.id(), Ordering::Release);
    let fresh = draft();
    let (h, _) = handshake();
    write(&h, &submit(&fresh, &token)).unwrap();
    assert_eq!(
        response(&read(&h, 18, 2000).unwrap()).err(),
        Some(Error::Conflict)
    );
    drop(h);
    assert_eq!(profile_status().unwrap().phase, Phase::Empty);
    assert_eq!(before, snapshot());

    // A real successful write consumes its challenge. Use a fresh review
    // ticket so the replay cannot be rejected merely for stale review.
    let fresh = draft();
    let (h, used) = handshake();
    assert_eq!(before, snapshot());
    write(&h, &submit(&fresh, &used)).unwrap();
    assert_eq!(read(&h, 118, 2000).unwrap().len(), 118);
    drop(h);
    let status = profile_status().unwrap();
    assert_eq!(status.phase, Phase::Draft);
    assert_eq!(status.sequence, 1);
    let before = snapshot();
    let fresh = draft();
    let (h, new) = handshake();
    assert_ne!(new, used);
    write(&h, &submit(&fresh, &used)).unwrap();
    assert_eq!(
        response(&read(&h, 18, 2000).unwrap()).err(),
        Some(Error::Conflict)
    );
    drop(h);
    assert_eq!(profile_status().unwrap().sequence, 1);
    assert_eq!(before, snapshot());
}

#[test]
fn commit() {
    let peer = init();
    let before = snapshot();
    let mut p = approval::tests::fixture().1;
    let policy = dns::Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: p.tun,
        ipv4: [10, 0, 0, 53].into(),
        ipv6: "fd00::53".parse().unwrap(),
    };
    let first = profile_status().unwrap();
    let initial = dns::review().unwrap();
    assert_eq!(before, snapshot());
    dns::change(&initial, dns::Change::Draft(policy)).unwrap();
    fs::write("elevated-fixture", []).unwrap();
    dns::change(&dns::review().unwrap(), dns::Change::Approve(policy)).unwrap();
    fs::remove_file("elevated-fixture").unwrap();
    let selected = dns::review().unwrap();
    (p.dns_profile, p.dns) = dns::recheck(&selected, policy).unwrap();
    let bound = dns::bind_tcp(&selected, &first, &p).unwrap();
    dns::check_tcp(&selected, &bound, &p).unwrap();
    assert_eq!(bound.phase, Phase::Draft);
    assert!(!bound.confirmed);
    let saved = snapshot();
    let tracking = ops::tracking_available().unwrap();
    assert_eq!(saved, snapshot());
    fs::write("drop-next", []).unwrap();
    let path = Path::new("receipt");
    let outcome = ops::change_tracked(tracking, &bound, Action::Revoke, path);
    assert_eq!(outcome.err(), Some(Error::Unavailable));
    assert!(Path::new("dropped").exists());
    let op = ops::Operation::decode(&fs::read(path).unwrap()).unwrap();
    let committed = snapshot();
    drop(peer);
    let _replacement = Peer::start();
    let recovered = profile_status().unwrap();
    assert_eq!(recovered.phase, Phase::Revoked);
    assert_eq!(recovered.sequence, bound.sequence + 1);
    assert!(!recovered.confirmed);
    assert!(!dns::review().unwrap().confirmed);
    assert_eq!(
        ops::operation_status(&recovered, op),
        Ok(ops::Outcome::Recorded)
    );
    assert_eq!(committed, snapshot());
}
