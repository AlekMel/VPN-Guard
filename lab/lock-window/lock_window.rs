// SPDX-License-Identifier: GPL-3.0-only
//! Injected only into a private guard-ui test build. No service or WFP.
use super::*;
use guard_runtime::InstalledLock;
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::io::FromRawHandle,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc::{self, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Pipes::CreatePipe;
const A: &str = r"c:\program files\fixture\deleted.exe";
const B: &str = r"c:\program files\fixture\other.exe";
const WAIT: Duration = Duration::from_secs(3);
static TX: OnceLock<Sender<Event>> = OnceLock::new();
static RETIRED: AtomicUsize = AtomicUsize::new(0);
pub(super) fn retired() {
    RETIRED.fetch_add(1, Ordering::SeqCst);
}
pub(super) fn target() -> Result<Option<u32>, Error> {
    Ok(None)
}
enum Event {
    Start(bool),
    Pause(Sender<()>),
    Restore,
    Release,
    Ask(Request, File),
    Stop,
}
fn send(e: Event) {
    TX.get().unwrap().send(e).unwrap()
}

fn server(rx: mpsc::Receiver<Event>) {
    let mut present = true;
    let mut online = true;
    let mut commit = false;
    let mut pause = None;
    let mut held: Option<File> = None;
    let mut removes = 0;
    for event in rx {
        match event {
            Event::Start(outcome) => {
                assert_eq!(removes, usize::from(outcome));
                present = true;
                commit = outcome;
                online = true;
            }
            Event::Pause(tx) => pause = Some(tx),
            Event::Release => held.take().unwrap().write_all(&[1]).unwrap(),
            Event::Restore => online = true,
            Event::Ask(q, mut pipe) => {
                if matches!(q, Request::Block(..) | Request::VpnLock(..)) {
                    assert_eq!(q, Request::Block(8, Barrier::Remove, A.into()));
                    removes += 1;
                    assert!(online && present);
                    present = !commit;
                    online = false;
                    // Close the real response pipe without sending any acknowledgement.
                    drop(pipe);
                    continue;
                }
                if !online {
                    continue;
                }
                match q {
                    Request::Status => pipe.write_all(&[8]).unwrap(),
                    Request::LockState(8) => {
                        if let Some(tx) = pause.take() {
                            assert!(present && held.is_none());
                            held = Some(pipe);
                            tx.send(()).unwrap();
                        } else {
                            pipe.write_all(&[u8::from(present)]).unwrap();
                        }
                    }
                    _ => panic!("unexpected request: {q:?}"),
                }
            }
            Event::Stop => {
                assert_eq!(removes, 2);
                assert!(held.is_none());
                return;
            }
        }
    }
}

fn call(q: Request) -> Result<u8, Error> {
    // SAFETY: user mode. Non-inheritable, anonymous pipe. Each owned handle
    // moves into exactly one File; the server receives only its writer.
    let (mut reader, writer) = unsafe {
        let (mut r, mut w) = (0, 0);
        assert_ne!(CreatePipe(&mut r, &mut w, null(), 0), 0);
        (File::from_raw_handle(r as _), File::from_raw_handle(w as _))
    };
    send(Event::Ask(q, writer));
    let mut b = [0];
    reader.read_exact(&mut b).map_err(|_| Error::Unavailable)?;
    Ok(b[0])
}
pub(super) fn request(pid: Option<u32>, q: &Request) -> Result<Status, Error> {
    assert!(pid.is_none());
    assert_eq!(call(q.clone())?, 8);
    Ok(Status {
        revision: 8,
        count: 1,
        writable: true,
        recoverable: false,
    })
}
pub(super) fn inventory(rev: u64) -> Result<Option<InstalledLock>, Error> {
    Ok(
        (call(Request::LockState(rev))? == 1).then(|| InstalledLock {
            vpn: false,
            path: A.into(),
        }),
    )
}

thread_local! {static MESSAGES:RefCell<Vec<String>>=const{RefCell::new(Vec::new())};}
unsafe extern "system" fn answer(h: HWND, _: u32, _: usize, _: u32) {
    // SAFETY: user mode. Only inspect the popup owned by the private test
    // window. Read its child labels synchronously into a bounded local buffer.
    unsafe {
        let p = GetWindow(h, GW_ENABLEDPOPUP);
        if p == 0 || p == h || GetWindow(p, GW_OWNER) != h || IsWindowVisible(p) == 0 {
            return;
        }
        let mut c = GetWindow(p, GW_CHILD);
        let mut msg = String::new();
        while c != 0 {
            let mut s = [0u16; 2048];
            let n = GetWindowTextW(c, s.as_mut_ptr(), 2048);
            msg.push_str(&String::from_utf16_lossy(&s[..n as usize]));
            c = GetWindow(c, GW_HWNDNEXT);
        }
        let yes = GetDlgItem(p, IDYES);
        if yes != 0 {
            let choice = if msg.contains(A) && !msg.contains(B) {
                yes
            } else {
                GetDlgItem(p, IDNO)
            };
            PostMessageW(choice, BM_CLICK, 0, 0);
        } else {
            PostMessageW(p, WM_CLOSE, 0, 0);
        }
        MESSAGES.with_borrow_mut(|m| m.push(msg));
    }
}
fn click(h: HWND, id: usize) -> Vec<String> {
    // SAFETY: synchronous input addressed only to our private HWND. Timer
    // callback lives until the executable exits and is disarmed on return.
    unsafe {
        InvalidateRect(h, null(), 0);
        UpdateWindow(h);
        let pos = APP.with_borrow(|a| {
            let (r, _) = a
                .buttons
                .iter()
                .find(|(_, i)| *i == id)
                .unwrap_or_else(|| panic!("missing {id}"));
            (((r.left + r.right) / 2) | (((r.top + r.bottom) / 2) << 16)) as isize
        });
        assert_ne!(SetTimer(h, 871, 40, Some(answer)), 0);
        SendMessageW(h, WM_LBUTTONDOWN, 1, pos);
        SendMessageW(h, WM_LBUTTONUP, 0, pos);
        KillTimer(h, 871);
        MESSAGES.take()
    }
}
fn wait(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < WAIT);
        thread::sleep(Duration::from_millis(5));
    }
}
fn settle(h: HWND) {
    wait(|| {
        // SAFETY: user mode. Our own timer tick, without pointer parameters.
        unsafe {
            SendMessageW(h, WM_TIMER, 1, 0);
        }
        APP.with_borrow(|a| a.refresh.is_none())
    });
}
fn select(path: &str) {
    let d = Draft {
        rules: vec![Rule {
            path: path.into(),
            id: 1,
            hash: "ab".repeat(32),
            mode: Mode::Block,
            hold: false,
        }],
        ..Draft::default()
    };
    save(d, "").unwrap();
}
fn state(expected: Option<bool>) {
    APP.with_borrow(|a| {
        assert_eq!(a.block, expected);
        assert_eq!(a.intent.is_err(), expected.is_none());
        assert_eq!(
            a.installed.as_ref().map(|l| l.path.as_str()),
            expected.filter(|v| *v).map(|_| A)
        );
    });
}
pub(super) fn run(h: HWND, capture: impl Fn(HWND, &str)) {
    let (tx, rx) = mpsc::channel();
    TX.set(tx).unwrap();
    let worker = thread::spawn(move || server(rx));
    for (index, commit) in [false, true].into_iter().enumerate() {
        send(Event::Start(commit));
        select(A);
        click(h, 6);
        settle(h);
        state(Some(true));
        let (ready, paused) = mpsc::channel();
        send(Event::Pause(ready));
        click(h, 10);
        paused.recv_timeout(WAIT).unwrap();
        select(B);
        assert!(
            APP.with_borrow(|a| a.refresh.is_none() && a.installed.is_none() && a.block.is_none())
        );
        let msg = click(h, 46);
        assert_eq!(msg.len(), 2, "{msg:?}");
        assert!(msg[0].contains(A) && !msg[0].contains(B) && msg[0].contains("редакция 8"));
        assert!(msg[1].contains("Состояние запрета неизвестно") && !msg[1].contains("отсутствуют"));
        settle(h);
        state(None);
        capture(h, "unknown.bmp");
        send(Event::Restore);
        click(h, 10);
        settle(h);
        state(Some(!commit));
        let msg = click(h, 45);
        assert_eq!(msg.len(), 1);
        if commit {
            assert!(msg[0].contains("Объекты Block отсутствуют"));
        } else {
            assert!(msg[0].contains(A) && !msg[0].contains(B));
        }
        settle(h);
        send(Event::Release);
        wait(|| RETIRED.load(Ordering::SeqCst) == index + 1);
        assert!(!poll_service());
        state(Some(!commit));
        capture(h, if commit { "absent.bmp" } else { "remains.bmp" });
        eprintln!(
            "commit={commit}, unknown then checked present={}, retired={}",
            !commit,
            index + 1
        );
    }
    send(Event::Stop);
    worker.join().unwrap();
}
