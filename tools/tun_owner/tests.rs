// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::cell::{Cell, RefCell};
struct Fake {
    failure: &'static str,
    calls: RefCell<Vec<&'static str>>,
    reads: Cell<usize>,
}
struct Handle<'a>(&'a Fake, &'static str);
impl Drop for Handle<'_> {
    fn drop(&mut self) {
        self.0.calls.borrow_mut().push(self.1);
    }
}
impl Fake {
    fn get(&self, op: &'static str, close: &'static str) -> io::Result<Handle<'_>> {
        self.calls.borrow_mut().push(op);
        check(self.failure != op, "test API failure")?;
        Ok(Handle(self, close))
    }
}
impl<'a> Api for &'a Fake {
    type Adapter = Handle<'a>;
    type Session = Handle<'a>;
    fn create(&self) -> io::Result<Self::Adapter> {
        self.get("create", "close")
    }
    fn open(&self) -> io::Result<Self::Adapter> {
        self.get("open", "close-open")
    }
    fn luid(&self, _: &Self::Adapter) -> u64 {
        let n = self.reads.get();
        self.reads.set(n + 1);
        match self.failure {
            "zero" => 0,
            "changed" if n >= 2 => 8,
            _ => 7,
        }
    }
    fn mapping(&self, luid: u64) -> io::Result<(Guid, u32, u64, u64)> {
        assert!(!self.calls.borrow().contains(&"end"));
        let n = self.reads.get();
        let mut guid = Guid([1, 2, 3, 4]);
        let mut index = 12;
        let mut by_guid = luid;
        let mut by_index = luid;
        match self.failure {
            "missing" => return Err(io::Error::other("no mapping")),
            "null-guid" => guid = Guid([0; 4]),
            "zero-index" => index = 0,
            "guid-reused" => by_guid += 1,
            "index-reused" => by_index += 1,
            "guid-change" if n >= 5 => guid.0[3] += 1,
            "index-change" if n >= 5 => index += 1,
            "ready-loss" if n >= 9 => return Err(io::Error::other("lost at READY")),
            "final-loss" if n >= 9 => index += 1,
            _ => {}
        }
        Ok((guid, index, by_guid, by_index))
    }
    fn start(&self, h: &Self::Adapter) -> io::Result<Self::Session> {
        assert_eq!(h.1, "close");
        if self.failure == "slow" {
            std::thread::sleep(std::time::Duration::from_millis(1100));
        }
        self.get("start", "end")
    }
}
fn run(
    failure: &'static str,
    reopen: bool,
    at: u8,
    stop: Stop,
    expected: &[&str],
) -> io::Result<Stop> {
    let f = Fake {
        failure,
        calls: RefCell::new(vec![]),
        reads: Cell::new(0),
    };
    let mut count = 0;
    let r = trial(&&f, reopen, |hold| {
        let waiting = hold.is_some();
        count += 1;
        assert_eq!(waiting, count > 3);
        if waiting {
            assert_eq!(&*f.calls.borrow(), &["create", "start"]);
        }
        if count == at {
            check(failure != "wait", "wait failed")?;
            return Ok(Some(stop));
        }
        assert!(count < 7);
        Ok(None)
    });
    assert_eq!(&*f.calls.borrow(), expected);
    r
}
#[test]
fn pin_and_exact_path() {
    assert!(include_str!("../test_guest_wintun.ps1").contains(PIN));
    let path = r"\\?\C:\VG73\wintun.dll";
    assert!(approved(path, PIN).is_ok());
    assert!(approved(path, &"0".repeat(64)).is_err());
    for bad in [
        DLL,
        r"\\?\C:\other\wintun.dll",
        r"\\?\C:\VG73\wintun.dll.bak",
        r"\\?\C:\VG73\x\..\wintun.dll",
    ] {
        assert!(approved(bad, PIN).is_err());
    }
}
#[test]
fn create_and_start_failures() {
    for (failure, expected) in [
        ("create", &["create"][..]),
        ("zero", &["create", "close"]),
        ("start", &["create", "start", "close"]),
        ("changed", &["create", "close"]),
        ("wait", &["create", "start", "end", "close"]),
    ] {
        assert!(run(failure, false, 4, Stop::Exited, expected).is_err());
    }
}
#[test]
fn open_is_never_started() {
    assert_eq!(
        run(
            "",
            true,
            3,
            Stop::Cancelled,
            &["create", "open", "close-open", "close"]
        )
        .unwrap(),
        Stop::Cancelled
    );
    for failure in ["", "changed", "open"] {
        let expected = if failure == "open" {
            &["create", "open", "close"][..]
        } else {
            &["create", "open", "close-open", "close"]
        };
        let r = run(failure, true, 4, Stop::Exited, expected);
        if failure.is_empty() {
            assert_eq!(r.unwrap(), Stop::Reopened)
        } else {
            assert!(r.is_err())
        }
    }
}
#[test]
fn stop_at_every_boundary() {
    for reason in [Stop::Cancelled, Stop::Exited, Stop::Timeout] {
        for at in 1..=6 {
            let expected = match at {
                1 => &[][..],
                2 => &["create", "close"],
                _ => &["create", "start", "end", "close"],
            };
            let result = run("", false, at, reason, expected);
            if reason == Stop::Exited && at <= 3 {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), reason);
            }
        }
    }
}

#[test]
#[ignore = "started only by the synthetic process lifetime test"]
fn peer() {
    use std::io::{Read, Write};
    io::stdout().write_all(b"#").unwrap();
    io::stdout().flush().unwrap();
    let mut status = [0];
    io::stdin().read_exact(&mut status).unwrap();
    if status[0] != 0 {
        std::process::exit(7)
    }
}

#[test]
fn separate_process_exit_ends_before_close() {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    for status in [0, 7] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "tests::peer", "--nocapture"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0];
        while ready[0] != b'#' {
            child
                .stdout
                .as_mut()
                .unwrap()
                .read_exact(&mut ready)
                .unwrap();
        }
        let fake = Fake {
            failure: "",
            calls: RefCell::new(vec![]),
            reads: Cell::new(0),
        };
        let mut sent = false;
        let began = std::time::Instant::now();
        let result = trial(&&fake, false, |hold| {
            let waiting = hold.is_some();
            assert!(began.elapsed() < std::time::Duration::from_secs(5));
            if waiting && !sent {
                assert_eq!(&*fake.calls.borrow(), &["create", "start"]);
                assert!(!exited(&child, false)?);
                child.stdin.take().unwrap().write_all(&[status])?;
                sent = true;
            }
            Ok(exited(&child, waiting)?.then_some(Stop::Exited))
        });
        if status == 0 {
            assert_eq!(result.unwrap(), Stop::Exited);
        } else {
            assert!(result.is_err());
        }
        assert!(sent && child.wait().unwrap().code() == Some(status as i32));
        assert_eq!(&*fake.calls.borrow(), &["create", "start", "end", "close"]);
    }
}

#[cfg(vg_owner_sync)]
#[path = "sync_tests.rs"]
mod sync_tests;

#[test]
fn round_trip_and_loss_while_held() {
    for fault in [
        "missing",
        "null-guid",
        "zero-index",
        "guid-reused",
        "index-reused",
    ] {
        assert!(run(fault, false, 4, Stop::Exited, &["create", "close"]).is_err());
    }
    for fault in ["guid-change", "index-change", "final-loss"] {
        assert!(
            run(
                fault,
                false,
                4,
                Stop::Exited,
                &["create", "start", "end", "close"]
            )
            .is_err()
        );
    }
}

#[test]
fn native_guid_layout() {
    assert_eq!(
        Guid([0x00112233, 0x66774455, 0xbbaa9988, 0xffeeddcc]).to_string(),
        "00112233-4455-6677-8899-aabbccddeeff"
    );
}
