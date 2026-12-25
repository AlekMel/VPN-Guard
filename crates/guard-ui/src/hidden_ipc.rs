// SPDX-License-Identifier: GPL-3.0-only
//! Run alone with cargo test -p guard-ui --lib hidden_ipc -- --nocapture
//! No production init, APP, owner files, SCM, credentials or interactive dialogs.
use super::*;
use std::{
    cell::Cell,
    fs::File,
    os::windows::io::FromRawHandle,
    ptr::null,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Pipes::CreatePipe;

// Timing tests share the production four-worker limit in one test process.
static WINDOW_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
thread_local! {
    static UNEXPECTED: Cell<bool> = const { Cell::new(false) };
    static PING: Cell<Option<Instant>> = const { Cell::new(None) };
    static LATE: Cell<Option<mpsc::Sender<Instant>>> = const { Cell::new(None) };
    static DUPLICATES: Cell<usize> = const { Cell::new(0) };
}

extern "system" fn hidden(h: HWND, msg: u32, wp: usize, lp: isize) -> isize {
    match msg {
        WM_APP => {
            PING.set(Some(Instant::now()));
            1
        }
        WM_APP_EDIT => {
            set(h, 100, "second.exe");
            1
        }
        WM_TIMER if wp == 42 => {
            // SAFETY: user mode. Synchronous, scalar command on our own thread.
            unsafe {
                KillTimer(h, 42);
                SendMessageW(h, WM_COMMAND, 204, 0);
            }
            if let Some(tx) = LATE.take() {
                let _ = tx.send(Instant::now());
            }
            1
        }
        WM_CLOSE if RUNNING.get() => callback(h, msg, wp, lp),
        WM_COMMAND if wp == 204 && !RUNNING.get() => {
            DUPLICATES.set(DUPLICATES.get() + 1);
            command(h, 204, || {
                UNEXPECTED.set(true);
                Ok("unexpected")
            });
            1
        }
        WM_COMMAND if RUNNING.get() => {
            if wp == 204 {
                DUPLICATES.set(DUPLICATES.get() + 1);
            }
            // RUNNING discards nested actions. Never forward a command at idle.
            callback(h, msg, wp, lp)
        }
        _ => 0,
    }
}
const WM_APP_EDIT: u32 = WM_APP + 1;

struct Window(HWND);
impl Window {
    fn new() -> Self {
        // SAFETY: user mode. DWORD-aligned empty template, synchronous creation.
        // Never show or activate the modeless dialog. WM_INITDIALOG returns FALSE.
        unsafe {
            let module = GetModuleHandleW(null());
            let template = [WS_POPUP, WS_EX_NOACTIVATE, 0, 0, 0, 0];
            let h =
                CreateDialogIndirectParamW(module, template.as_ptr().cast(), 0, Some(hidden), 0);
            assert_ne!(h, 0);
            let owner = Self(h);
            assert_ne!(
                CreateWindowExW(
                    0,
                    w("EDIT").as_ptr(),
                    w("first.exe").as_ptr(),
                    WS_CHILD,
                    0,
                    0,
                    100,
                    20,
                    h,
                    100,
                    module,
                    null()
                ),
                0
            );
            assert_ne!(
                CreateWindowExW(
                    0,
                    w("STATIC").as_ptr(),
                    null(),
                    WS_CHILD,
                    0,
                    0,
                    500,
                    40,
                    h,
                    302,
                    module,
                    null()
                ),
                0
            );
            restore_warning(h);
            assert_eq!(IsWindowVisible(h), 0);
            assert_ne!(GetForegroundWindow(), h);
            owner
        }
    }
    fn notice(&self) -> String {
        let mut buf = [0u16; 256];
        // SAFETY: user mode. Live child and bounded stack buffer.
        let n = unsafe { GetDlgItemTextW(self.0, 302, buf.as_mut_ptr(), buf.len() as i32) };
        String::from_utf16(&buf[..n as usize]).unwrap()
    }
    fn post(&self, msg: u32, wp: usize) {
        // SAFETY: user mode. Only scalar messages to our own live window.
        assert_ne!(unsafe { PostMessageW(self.0, msg, wp, 0) }, 0);
    }
    fn request(
        &self,
        writing: bool,
        work: impl FnOnce() -> std::result::Result<u8, Error> + Send + 'static,
    ) -> Result<u8> {
        EDITED.set(false);
        CLOSING.set(false);
        RUNNING.set(true);
        let reply = exchange(self.0, writing, work);
        RUNNING.set(false);
        reply
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: user mode. Owner thread destroys its own modeless window once.
        unsafe {
            DestroyWindow(self.0);
        }
    }
}

fn pipe() -> (File, File) {
    // SAFETY: user mode. Private anonymous pipe, non-inheritable handles.
    // After successful creation each handle is transferred to exactly one File.
    unsafe {
        let (mut r, mut w) = (0, 0);
        assert_ne!(CreatePipe(&mut r, &mut w, null(), 0), 0);
        (File::from_raw_handle(r as _), File::from_raw_handle(w as _))
    }
}
fn read(mut rx: File) -> std::result::Result<u8, Error> {
    let mut byte = [0];
    rx.read_exact(&mut byte).map_err(|_| Error::Unavailable)?;
    Ok(byte[0])
}

#[test]
fn hidden_ipc() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let window = Window::new();
    let (rx, mut tx) = pipe();
    let start = Instant::now();
    window.post(WM_APP, 0);
    let server = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        tx.write_all(&[1]).unwrap();
    });
    assert_eq!(window.request(false, move || read(rx)), Ok(1));
    let latency = PING.get().unwrap().duration_since(start);
    eprintln!("ping {latency:?}, delayed reply {:?}", start.elapsed());
    assert!(latency < Duration::from_millis(300));
    server.join().unwrap();

    let (rx, mut old) = pipe();
    let (done, finished) = mpsc::channel();
    window.post(WM_APP_EDIT, 0);
    assert!(
        window
            .request(false, move || {
                let v = read(rx);
                let _ = done.send(v);
                v
            })
            .is_err()
    );
    assert!(EDITED.get());
    assert_eq!(fields(window.0).unwrap()[0], "second.exe");
    let (rx, disconnected) = pipe();
    drop(disconnected);
    assert_eq!(
        window.request(false, move || read(rx)),
        Err(explain(Error::Unavailable))
    );
    let (rx, mut new) = pipe();
    new.write_all(&[2]).unwrap();
    let replacement = window.request(false, move || read(rx));
    old.write_all(&[1]).unwrap();
    assert_eq!(
        finished.recv_timeout(Duration::from_secs(2)).unwrap(),
        Ok(1)
    );
    assert_eq!(replacement, Ok(2));
    eprintln!("EXE changed, disconnect, replacement {replacement:?}, late reply 1 discarded");

    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let (rx, mut tx) = pipe();
    let deadline = super::super::pending::MAX_AGE;
    let (release, gate) = mpsc::channel();
    LATE.set(Some(release));
    let server = std::thread::spawn(move || {
        let late = gate
            .recv_timeout(deadline + Duration::from_secs(3))
            .unwrap();
        tx.write_all(&[3]).unwrap();
        late
    });
    window.post(WM_COMMAND, 204);
    let start = Instant::now();
    // SAFETY: user mode. Timer owned by this hidden window, no callback pointer.
    assert_ne!(
        unsafe { SetTimer(window.0, 42, deadline.as_millis() as u32 + 150, None) },
        0
    );
    assert!(!command(window.0, 204, || {
        exchange(window.0, true, move || {
            calls.fetch_add(1, Ordering::SeqCst);
            read(rx)
        })?;
        Ok("unexpected")
    }));
    let elapsed = start.elapsed();
    assert!(window.notice().contains("Результат неизвестен"));
    assert!(window.notice().contains("Статус службы"));
    while DUPLICATES.get() < 2 && start.elapsed() < deadline + Duration::from_secs(2) {
        assert!(super::super::pump(Some(window.0)));
    }
    let late = server.join().unwrap().duration_since(start);
    assert!(late >= deadline);
    assert!(elapsed < late);
    assert!(!UNEXPECTED.get());
    assert_eq!(DUPLICATES.get(), 2);
    assert_eq!(count.load(Ordering::SeqCst), 1);
    eprintln!(
        "write timeout {:?}, duplicate at {late:?}, one invocation",
        elapsed
    );

    let (rx, mut tx) = pipe();
    let (done, finished) = mpsc::channel();
    let start = Instant::now();
    window.post(WM_CLOSE, 0);
    assert!(
        window
            .request(false, move || {
                let v = read(rx);
                let _ = done.send(v);
                v
            })
            .is_err()
    );
    assert!(CLOSING.get());
    let h = window.0;
    drop(window);
    // SAFETY: user mode. Query only, on the creating thread.
    assert_eq!(unsafe { IsWindow(h) }, 0);
    eprintln!("close before reply {:?}", start.elapsed());
    assert!(start.elapsed() < Duration::from_secs(1));
    tx.write_all(&[4]).unwrap();
    assert_eq!(
        finished.recv_timeout(Duration::from_secs(2)).unwrap(),
        Ok(4)
    );
}

#[test]
fn close_reopen_during_write() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let first = Window::new();
    let (rx, mut tx) = pipe();
    first.post(WM_CLOSE, 0);
    let start = Instant::now();
    assert!(command(first.0, 203, || {
        exchange(first.0, true, move || read(rx))?;
        Ok("unexpected")
    }));
    drop(first);
    let next = Window::new();
    eprintln!("write close and reopen {:?}", start.elapsed());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(next.notice().contains("Результат неизвестен"));
    let deny = || {
        for id in 203..=205 {
            assert!(!command(next.0, id, || panic!("duplicate write")));
            assert!(next.notice().contains("Статус службы"));
        }
    };
    deny();
    // A snapshot taken before the outstanding worker returns cannot clear the warning.
    assert!(!command(next.0, 206, || Ok("early")));
    deny();
    tx.write_all(&[1]).unwrap();
    let start = Instant::now();
    while writing_now() && start.elapsed() < Duration::from_secs(2) {
        std::thread::yield_now();
    }
    assert!(!writing_now());
    deny();
    assert!(!command(next.0, 206, || Err("offline")));
    deny();
    let (rx, mut tx) = pipe();
    tx.write_all(&[2]).unwrap();
    assert!(!command(next.0, 206, || {
        assert_eq!(exchange(next.0, false, move || read(rx)), Ok(2));
        Ok("fresh")
    }));
    assert_eq!(next.notice(), "fresh");
    assert!(!command(next.0, 205, || Ok("manual")));
    assert_eq!(next.notice(), "manual");
}

#[test]
fn broken_write_requires_status() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let window = Window::new();
    let (rx, tx) = pipe();
    drop(tx);
    assert!(!command(window.0, 205, || {
        exchange(window.0, true, move || read(rx))?;
        Ok("unexpected")
    }));
    assert!(window.notice().contains("Результат неизвестен"));
    assert!(!command(window.0, 205, || panic!("unexpected retry")));
}

#[test]
fn restart_after_unknown_write() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    const ROLE: &str = "GUARD_UI_RESTART_FIXTURE";
    if let Ok(role) = std::env::var(ROLE) {
        let dir = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        assert_eq!(dir.parent().unwrap(), std::env::current_dir().unwrap());
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("restart-")
        );
        assert!(matches!(role.as_str(), "first" | "restart"));
        let window = Window::new();
        let (values, _) = load().unwrap().unwrap();
        assert_eq!(values[0], "fixture.exe");
        set(window.0, 100, &values[0]);
        startup_notice(window.0);
        assert!(window.notice().contains("автоматически"));
        let expected = Cell::new(2);
        let query = || {
            println!("\nTEST_READ");
            let mut value = [0];
            std::io::stdin()
                .read_exact(&mut value)
                .map_err(|_| Error::Unavailable)?;
            Ok(value[0])
        };
        let status = || {
            let first = exchange(window.0, false, query)?;
            fresh_decision(&first, Ok(exchange(window.0, false, query)?))?;
            assert_eq!(first, expected.get());
            let phase = if first == 0 {
                Phase::Revoked
            } else {
                Phase::Approved
            };
            let text = comparison(phase, first != 0, [2; 32], Ok([1; 32]));
            assert!(text.contains("не подтверждён"));
            Ok("snapshot")
        };
        if role == "first" {
            // No status button. Reject a broken automatic preflight before sending.
            assert!(!command(window.0, 205, || {
                submit_checked(
                    window.0,
                    &2u8,
                    || Err(Error::Unavailable),
                    || -> std::result::Result<(), Error> { panic!("write while offline") },
                )?;
                Ok("unexpected")
            }));
            assert!(!command(window.0, 205, || {
                let reviewed = exchange(window.0, false, query)?;
                submit_checked(window.0, &reviewed, query, || {
                    println!("\nTEST_WRITE");
                    let mut byte = [0];
                    std::io::stdin()
                        .read_exact(&mut byte)
                        .map_err(|_| Error::Unavailable)?;
                    Ok(byte[0])
                })?;
                Ok("unexpected")
            }));
            assert!(window.notice().contains("Результат неизвестен"));
            assert!(writing_now());
        } else {
            assert!(!command(window.0, 206, status));
            assert_eq!(window.notice(), "snapshot");
            expected.set(0);
            println!("\nTEST_COMMIT");
            assert!(!command(window.0, 206, status));
            assert_eq!(window.notice(), "snapshot");
        }
        return;
    }
    // Only the child inherits this private LOCALAPPDATA. No change to global environment.
    let root = std::env::current_dir().unwrap().join(format!(
        "restart-{}-{}",
        std::process::id(),
        crate::timestamp()
    ));
    fs::create_dir(&root).unwrap();
    let dir = root.join("VpnGuard");
    fs::create_dir(&dir).unwrap();
    let file = dir.join("tcp-profile.txt");
    let profile = format!(
        "VPN-GUARD-TCP-1\nfixture.exe\n{}{}",
        "field\n".repeat(12),
        format!("{}\n", "0".repeat(112)).repeat(3)
    );
    fs::write(&file, &profile).unwrap();
    let mut requests = vec![];
    let mut state = 2u8; // approval for another profile
    for role in ["first", "restart"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ui::tcp::hidden_ipc::restart_after_unknown_write",
                "--nocapture",
            ])
            .env(ROLE, role)
            .env("LOCALAPPDATA", &root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut channel = child.stdin.take().unwrap();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            match line.unwrap().as_str() {
                "TEST_READ" => {
                    requests.push("read");
                    channel.write_all(&[state]).unwrap();
                }
                "TEST_WRITE" => requests.push("write"), // keep reply pending until process exit
                "TEST_COMMIT" => {
                    assert_eq!(role, "restart");
                    state = 0; // original revocation completes after the first snapshot
                    requests.push("commit");
                }
                _ => {}
            }
        }
        assert!(child.wait().unwrap().success());
        eprintln!("{role}: {requests:?}");
    }
    assert_eq!(
        requests,
        [
            "read", "read", "write", "read", "read", "commit", "read", "read"
        ]
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), profile);
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
fn automatic_check_requires_same_decision_and_supported_server() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let w = Window::new();
    for reply in [Err(Error::Unsupported), Err(Error::Unavailable), Ok(2)] {
        let result = submit_checked(
            w.0,
            &1,
            move || reply,
            || -> std::result::Result<(), Error> { panic!("write despite failed preflight") },
        );
        assert!(result.is_err());
        assert!(warning().is_none());
    }
    assert_eq!(submit_checked(w.0, &1, || Ok(1), || Ok(3)), Ok(3));
}

#[test]
fn archive_check_does_not_clear_a_pending_profile_write() {
    let _guard = WINDOW_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let window = Window::new();
    let marker = std::sync::Arc::new(());
    UNCERTAIN.set(Some(std::sync::Arc::downgrade(&marker)));
    assert!(!command(window.0, 207, || Ok(ARCHIVED)));
    assert_eq!(window.notice(), ARCHIVED);
    assert!(writing_now());
    drop(marker);
    assert!(!command(window.0, 207, || Err(ARCHIVE_UNKNOWN)));
    assert_eq!(window.notice(), ARCHIVE_UNKNOWN);
    assert!(warning().is_some());
    assert!(!command(window.0, 204, || panic!(
        "archive must not unlock approval"
    )));
    UNCERTAIN.set(None);
}
