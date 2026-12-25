// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in. Thread-local desktop only, no SwitchDesktop or SCM endpoint.
use super::{
    super::{dialog, ipc, pending, review_error, w},
    Evidence,
};
use guard_runtime::{Error, Request, network::Review};
use std::{
    cell::RefCell,
    fs::File,
    io::{Read, Write},
    mem::zeroed,
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::GetCurrentThreadId},
    UI::WindowsAndMessaging::*,
};

// The UI does not otherwise need the StationsAndDesktops feature.
#[link(name = "user32")]
unsafe extern "system" {
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        mode: *const std::ffi::c_void,
        flags: u32,
        access: u32,
        security: *const std::ffi::c_void,
    ) -> isize;
    fn OpenDesktopW(name: *const u16, flags: u32, inherit: i32, access: u32) -> isize;
    fn GetActiveWindow() -> HWND;
    fn SetThreadDesktop(h: isize) -> i32;
    fn GetThreadDesktop(tid: u32) -> isize;
    fn CloseDesktop(h: isize) -> i32;
}

struct Sample {
    text: String,
    width: i32,
    height: i32,
    need_w: i32,
    need_h: i32,
    inside: bool,
}
thread_local! { static SAMPLE: RefCell<Option<Sample>>=const{RefCell::new(None)}; }

unsafe extern "system" fn inspect(_: HWND, _: u32, id: usize, _: u32) {
    // SAFETY: user mode. Timer runs on this modal thread, only on the private
    // desktop. Read its own live controls synchronously; do not panic across FFI.
    unsafe {
        let h = GetActiveWindow();
        if h == 0 || GetWindowThreadProcessId(h, null_mut()) != GetCurrentThreadId() {
            return;
        }
        KillTimer(0, id);
        let mut child = 0;
        loop {
            child = FindWindowExW(h, child, w("Static").as_ptr(), null());
            if child == 0 {
                break;
            }
            let mut buf = [0u16; 4096];
            let n = GetWindowTextW(child, buf.as_mut_ptr(), 4096);
            if n <= 0 {
                continue;
            }
            let text = String::from_utf16_lossy(&buf[..n as usize]);
            let (mut client, mut bounds, mut label, mut button): (RECT, RECT, RECT, RECT) =
                (zeroed(), zeroed(), zeroed(), zeroed());
            GetClientRect(child, &mut client);
            GetWindowRect(h, &mut bounds);
            GetWindowRect(child, &mut label);
            GetWindowRect(
                FindWindowExW(h, 0, w("Button").as_ptr(), null()),
                &mut button,
            );
            let dc = GetDC(child);
            let font = SendMessageW(child, WM_GETFONT, 0, 0);
            let old = SelectObject(dc, font);
            let mut needed = client;
            let height = DrawTextW(
                dc,
                buf.as_ptr(),
                n,
                &mut needed,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EXPANDTABS,
            );
            SelectObject(dc, old);
            ReleaseDC(child, dc);
            let mut info: MONITORINFO = zeroed();
            info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            let inside = GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONULL), &mut info)
                != 0
                && bounds.top >= info.rcWork.top
                && bounds.left >= info.rcWork.left
                && bounds.bottom <= info.rcWork.bottom
                && bounds.right <= info.rcWork.right
                && font != 0
                && old != 0
                && height > 0
                && label.left >= bounds.left
                && label.right <= bounds.right
                && label.top >= bounds.top
                && label.bottom <= button.top
                && button.bottom <= bounds.bottom
                && button.right <= bounds.right
                && button.left >= bounds.left;
            SAMPLE.set(Some(Sample {
                text,
                width: client.right,
                height: client.bottom,
                need_w: needed.right,
                need_h: needed.bottom,
                inside,
            }));
            break;
        }
        PostMessageW(h, WM_CLOSE, 0, 0);
    }
}

fn show(msg: &str) {
    SAMPLE.set(None);
    // SAFETY: user mode. Null owner on this isolated desktop; timer inspects
    // and dismisses the actual MessageBoxW using its nested message pump.
    unsafe {
        let timer = SetTimer(0, 0, 40, Some(inspect));
        assert_ne!(timer, 0);
        dialog(0, msg, false);
        KillTimer(0, timer);
    }
    let s = SAMPLE.take().expect("missing static text");
    assert_eq!(s.text.replace("\r\n", "\n"), msg);
    eprintln!(
        "{}x{} needs {}x{} inside={}",
        s.width, s.height, s.need_w, s.need_h, s.inside
    );
    assert!(
        s.inside && s.need_w <= s.width && s.need_h <= s.height,
        "clipped {msg}"
    );
}

const PATH: &str = r"C:\Program Files\Fixture\app.exe";
fn frame(partial: bool, image: bool) -> Vec<u8> {
    let mut b = b"VGQ2VGN3".to_vec();
    b.extend(7u64.to_le_bytes());
    b.extend(9u64.to_le_bytes());
    b.extend(if partial {
        [6, 0, 0, 0, 0, 8, 0, 0, 0, 0, 1, 0]
    } else {
        [7, 4, 4, 1, 1, 1, 3, 0, 3, 2, 1, 0]
    });
    b.extend([
        u8::from(image),
        0,
        if partial { 0 } else { 2 },
        u8::from(!partial && image),
    ]);
    b
}
fn reply(data: Option<Vec<u8>>, delay: Duration) -> Result<Review, Error> {
    let pid = std::process::id();
    let name = w(&format!(r"\\.\pipe\VpnGuard.Preview.v1.{pid}"));
    // SAFETY: user mode. Local first instance for this PID only. Transfer
    // ownership of the successful non-overlapped handle to File exactly once.
    let mut pipe = unsafe {
        let raw = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            4096,
            0,
            null(),
        );
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        File::from_raw_handle(raw as _)
    };
    let server = thread::spawn(move || {
        // SAFETY: user mode. Blocking accept on our own live test pipe.
        unsafe {
            if ConnectNamedPipe(pipe.as_raw_handle() as _, null_mut()) == 0 {
                assert_eq!(GetLastError(), ERROR_PIPE_CONNECTED)
            }
        }
        let mut b = [0; 512];
        let n = pipe.read(&mut b).unwrap();
        assert_eq!(
            Request::decode(&b[..n]),
            Ok(Request::VpnReview(7, PATH.into()))
        );
        if let Some(data) = data {
            thread::sleep(delay);
            pipe.write_all(&data).unwrap();
            pipe.flush().unwrap();
        }
    });
    let r = ipc(move || guard_runtime::vpn_review(Some(pid), 7, PATH));
    server.join().unwrap();
    r
}

fn pair(result: Result<Review, Error>) {
    let text = match result {
        Ok(report) => Evidence::from(report).details(|| report.describe()),
        Err(e) => review_error(e, false),
    };
    // Preview rejects WFP by design. Model only this SCM-only field
    // after decoding, without issuing any service or WFP operation.
    let block = super::block_reply(result.map(|mut report| {
        if report.process_seen {
            report.wfp_block = Some(true)
        }
        report
    }))
    .unwrap_or_else(str::to_owned);
    for msg in [&text, &block] {
        if result.is_err() {
            assert!(msg.contains("Состояние запрета неизвестно"));
            assert!(!msg.contains("совпали") && !msg.contains("четыре запрета"))
        }
        if result.is_ok_and(|v| v.process_seen) {
            assert!(!msg.contains("Частичная"))
        }
        if result.is_ok_and(|v| !v.process_seen) {
            assert!(msg.contains("Защита не подтверждена") && !msg.contains("имя найдено"))
        }
        show(msg);
    }
}
fn exercise() {
    let full = reply(Some(frame(false, true)), Duration::ZERO).unwrap();
    pair(Ok(full));
    pair(Ok(reply(Some(frame(true, true)), Duration::ZERO).unwrap()));
    pair(Ok(reply(Some(frame(true, false)), Duration::ZERO).unwrap()));
    for answer in [Some(vec![0]), None] {
        let missing = reply(answer, Duration::ZERO);
        assert_eq!(missing, Err(Error::Unavailable));
        pair(missing);
    }
    let start = Instant::now();
    let late = reply(
        Some(frame(false, true)),
        pending::MAX_AGE + Duration::from_millis(100),
    );
    assert!(start.elapsed() >= pending::MAX_AGE);
    assert_eq!(late, Err(Error::Unavailable));
    pair(late);
    pair(Ok(reply(Some(frame(true, true)), Duration::ZERO).unwrap()));
    let restored = reply(Some(frame(false, true)), Duration::ZERO).unwrap();
    assert_eq!(restored, full);
    pair(Ok(restored));
}

#[test]
#[ignore = "uses an isolated Windows desktop and a local test pipe"]
fn hidden_review_dialogs() {
    const ENV: &str = "VG_REVIEW_PRIVATE_DESKTOP";
    if let Ok(value) = std::env::var(ENV) {
        let key = value.parse::<u128>().unwrap();
        let name = w(&format!("vg-review-{key}"));
        // SAFETY: user mode. Dedicated test process only. The parent owns
        // the uniquely named private desktop. No fallback to any other UI.
        let desk = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, 0xc3) };
        assert_ne!(desk, 0, "{:?}", std::io::Error::last_os_error());
        thread::spawn(move || {
            // SAFETY: user mode. Dedicated thread has no hooks or windows.
            // Process exit releases this handle and all GUI helper threads.
            unsafe {
                assert_ne!(GetThreadDesktop(GetCurrentThreadId()), desk);
                assert_ne!(
                    SetThreadDesktop(desk),
                    0,
                    "{:?}",
                    std::io::Error::last_os_error()
                );
                assert_eq!(GetThreadDesktop(GetCurrentThreadId()), desk);
            }
            exercise();
        })
        .join()
        .unwrap();
        return;
    }
    let key = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        << 32
        | u128::from(std::process::id());
    let name = w(&format!("vg-review-{key}"));
    // SAFETY: user mode. Local name lives through creation; no switch right.
    let desk = unsafe { CreateDesktopW(name.as_ptr(), null(), null(), 0, 0xc3, null()) };
    assert_ne!(desk, 0, "{:?}", std::io::Error::last_os_error());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ui::review_display::dialog_tests::hidden_review_dialogs",
            "--ignored",
            "--nocapture",
        ])
        .env(ENV, key.to_string())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(done) = child.try_wait().unwrap() {
            break done;
        }
        if start.elapsed() > Duration::from_secs(120) {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        thread::sleep(Duration::from_millis(30));
    };
    // SAFETY: user mode. Child has exited; parent never attached to this desktop.
    assert_ne!(
        unsafe { CloseDesktop(desk) },
        0,
        "close {:?}",
        std::io::Error::last_os_error()
    );
    assert!(status.success());
}
