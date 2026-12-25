// SPDX-License-Identifier: GPL-3.0-only
//! Only linked into guard-ui unit tests. No machine endpoint or live credentials.
use super::*;
use std::cell::{Cell, RefCell};
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

struct Peer(Child, BufReader<ChildStdout>);
impl Peer {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO"))
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .args([
                "test",
                "--locked",
                "--offline",
                "-p",
                "guard-runtime",
                "--lib",
                "-j",
                "1",
                "--",
                "window_dns_peer",
                "--ignored",
                "--nocapture",
            ])
            .env("VG_DNS_PEER", "fixture")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut peer = Self(child, stdout);
        assert_eq!(peer.reply(), "ready");
        peer
    }
    fn reply(&mut self) -> String {
        loop {
            let mut s = String::new();
            assert_ne!(self.1.read_line(&mut s).unwrap(), 0, "peer exited");
            if let Some(s) = s.trim().strip_prefix("VG ") {
                return s.into();
            }
        }
    }
    fn ask(&mut self, s: &str) -> String {
        writeln!(self.0.stdin.as_mut().unwrap(), "{s}").unwrap();
        self.reply()
    }
}
#[derive(Clone)]
struct Pipe {
    peer: Arc<Mutex<Peer>>,
    admin: bool,
    edit_before_reply: Option<HWND>,
}
fn fixture() -> Policy {
    Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: 42,
        ipv4: [10, 0, 0, 53].into(),
        ipv6: "fd00::53".parse().unwrap(),
    }
}
impl Channel for Pipe {
    type Ticket = ();
    fn read(self) -> Reply<Snapshot<()>> {
        let reply = self
            .peer
            .lock()
            .unwrap()
            .ask(if self.admin { "admin" } else { "read" });
        let v: Vec<_> = reply.split_whitespace().collect();
        let phase = match v[0] {
            "0" => Phase::Empty,
            "1" => Phase::Draft,
            "2" => Phase::Approved,
            "3" => Phase::Revoked,
            _ => panic!(),
        };
        Ok(Snapshot {
            token: (),
            owner: [5; 32],
            revision: v[1].parse().unwrap(),
            sequence: v[2].parse().unwrap(),
            current: v[3].parse().unwrap(),
            confirmed: v[4].parse().unwrap(),
            phase,
            policy: (phase != Phase::Empty).then(fixture),
        })
    }
    fn write(self, _: (), c: Change) -> Reply<()> {
        let op = match c {
            Change::Draft(p) if p == fixture() => "draft",
            Change::Approve(p) if p == fixture() => "approve",
            Change::Revoke => "revoke",
            _ => panic!("wrong policy"),
        };
        match self.peer.lock().unwrap().ask(op).as_str() {
            "saved" => Ok(()),
            "conflict" => Err(Error::Conflict),
            _ => panic!(),
        }
    }
    fn check(self, _: (), p: Policy) -> Reply<Pair> {
        assert!(p == fixture());
        let digest = self.peer.lock().unwrap().ask("check");
        if let Some(h) = self.edit_before_reply {
            // The test owner pumps messages during exchange. Delay the valid
            // result until WM_SETTEXT has synchronously changed the form.
            set(h, 108, "19");
        }
        Ok((17, hash(&digest).unwrap()))
    }
}

thread_local! {
    static ACTIVE:RefCell<Option<Pipe>>=const{RefCell::new(None)};
    static ANSWER:Cell<i32>=const{Cell::new(0)};
    static REVISION:Cell<bool>=const{Cell::new(false)};
    static QUESTION:RefCell<String>=const{RefCell::new(String::new())};
}
unsafe extern "system" fn answer(h: HWND, _: u32, _: usize, _: u32) {
    // SAFETY: user mode. Only answer this private dialog's owned modal.
    unsafe {
        let popup = GetWindow(h, GW_ENABLEDPOPUP);
        let id = ANSWER.get();
        if popup != 0 && popup != h && GetWindow(popup, GW_OWNER) == h && id != 0 {
            if id == IDOK {
                if PostMessageW(popup, WM_CLOSE, 0, 0) != 0 {
                    ANSWER.set(0);
                }
                return;
            }
            let button = GetDlgItem(popup, id);
            if button != 0
                && IsWindowVisible(button) != 0
                && PostMessageW(button, BM_CLICK, 0, 0) != 0
            {
                ANSWER.set(0);
            }
        }
    }
}
pub(super) fn dispatch(h: HWND, id: i32) -> Option<Result<&'static str>> {
    let channel = ACTIVE.with_borrow(Clone::clone)?;
    let admin = channel.admin;
    let peer = channel.peer.clone();
    Some(execute(h, id, channel, admin, |text, confirm| {
        eprintln!("dialog {id}");
        QUESTION.replace(text.into());
        if REVISION.replace(false) {
            assert_eq!(peer.lock().unwrap().ask("revision"), "changed");
        }
        // SAFETY: user mode. Timer callback has static lifetime. No global input.
        unsafe {
            assert_ne!(SetTimer(h, 871, 20, Some(answer)), 0);
            let accepted = dialog(h, text, confirm);
            KillTimer(h, 871);
            accepted
        }
    }))
}

pub(in super::super) fn cycle(h: HWND, shot: impl Fn(i32)) {
    let (done, stop) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        if matches!(
            stop.recv_timeout(std::time::Duration::from_secs(180)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            eprintln!("DNS cycle stalled");
            std::process::exit(2);
        }
    });
    let peer = Arc::new(Mutex::new(Peer::start()));
    let click = |id: i32| {
        // SAFETY: user mode. Synchronous click on a visible private child.
        unsafe {
            let control = GetDlgItem(h, id);
            assert_ne!(IsWindowVisible(control), 0);
            assert_eq!(GetWindowLongW(control, GWL_STYLE) as u32 & WS_DISABLED, 0);
            SendMessageW(control, BM_CLICK, 0, 0);
        }
    };
    let act = |id, admin, answer, late: bool, expect: &str| {
        ANSWER.set(answer);
        QUESTION.replace(String::new());
        ACTIVE.replace(Some(Pipe {
            peer: peer.clone(),
            admin,
            edit_before_reply: late.then_some(h),
        }));
        click(id);
        ACTIVE.replace(None);
        assert_eq!(ANSWER.get(), 0, "missing confirmation {id}");
        let mut buf = [0u16; 512];
        // SAFETY: live local child and writable buffer for this synchronous read.
        let n = unsafe { GetDlgItemTextW(h, 302, buf.as_mut_ptr(), 512) };
        let msg = String::from_utf16(&buf[..n as usize]).unwrap();
        eprintln!("{id}: {msg}");
        assert!(msg.contains(expect), "{id}: {msg}");
        let text = QUESTION.take();
        if answer != 0 {
            assert!(text.contains("Изоляция DNS не проверена"));
        }
        text
    };
    click(501);
    set(h, 108, "17");
    set(h, 110, &display_guid(42));
    click(214);
    set(h, 114, "10.0.0.53");
    set(h, 115, "fd00::53");
    let accepted = "Служба приняла команду";
    act(216, false, IDNO, false, CANCEL);
    REVISION.set(true);
    act(216, false, IDYES, false, STALE);
    shot(21);
    act(216, false, IDYES, false, accepted);
    assert!(act(215, false, IDOK, false, "Показан снимок").contains("Политика DNS · черновик"));
    act(217, false, 0, false, "Утверждает администратор");
    act(217, true, IDNO, false, CANCEL);
    assert!(act(217, true, IDYES, false, accepted).contains("Утвердить именно"));
    assert!(
        act(215, false, IDOK, false, "Показан снимок").contains("подтверждена на момент чтения")
    );
    shot(22);
    set(h, 108, "18");
    let manual = fields(h).unwrap();
    act(219, false, IDNO, false, CANCEL);
    assert_eq!(fields(h).unwrap(), manual);
    act(219, false, IDYES, true, STALE);
    assert_eq!(fields(h).unwrap()[8], "19");
    assert_eq!(fields(h).unwrap()[12], manual[12]);
    shot(23);
    act(219, false, IDYES, false, "Изоляция DNS не проверена");
    let filled = fields(h).unwrap();
    assert_eq!(filled[8], "17");
    assert_eq!(
        filled[12],
        "b51382e1ee111568994c4c12b08571d834ea0fcf7824dbd7df8454fff87cd4d6"
    );
    shot(24);
    click(502);
    shot(25);
    click(501);
    click(214);
    act(218, false, IDNO, false, CANCEL);
    act(218, false, IDYES, false, accepted);
    assert!(act(215, false, IDOK, false, "Показан снимок").contains("отозвана"));
    set(h, 108, "20");
    let revoked = fields(h).unwrap();
    act(219, false, 0, false, STALE);
    assert_eq!(fields(h).unwrap(), revoked);
    shot(26);
    let mut peer = peer.lock().unwrap();
    assert_eq!(peer.ask("done"), "done");
    assert!(peer.0.wait().unwrap().success());
    drop(done);
}
