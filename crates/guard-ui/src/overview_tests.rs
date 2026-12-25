// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in. Use a fresh profile in a child process on a private desktop.
#[path = "overview_draft_tests.rs"]
mod drafts;
use super::*;
use std::{fs, process::Command};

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
    fn SetThreadDesktop(h: isize) -> i32;
    fn CloseDesktop(h: isize) -> i32;
    fn GetFocus() -> HWND;
    fn PrintWindow(h: HWND, dc: HDC, flags: u32) -> i32;
}

thread_local! {
    static PRIVATE: Cell<bool> = const {Cell::new(false)};
    static OPENED: Cell<bool> = const {Cell::new(false)};
}
pub(super) fn initial_probe() -> Probe {
    if !PRIVATE.get() {
        return Probe::read();
    }
    Probe {
        service: "Нет данных",
        driver: "Нет данных",
        vpn: if drafts::phase().is_some() {
            "Запущен"
        } else {
            "Не обнаружен"
        },
        time: "12:00:00".into(),
        wifi: vec![],
    }
}
extern "system" fn test_proc(h: HWND, m: u32, wp: usize, lp: isize) -> isize {
    // SAFETY: user mode. No live scan or timer on startup. Only inspect the popup
    // owned by our test window, and close it through the actual dialog handler.
    unsafe {
        match m {
            WM_CREATE => 0,
            WM_PRINTCLIENT => {
                APP.with_borrow_mut(|a| a.draw(&Canvas(wp as HDC)));
                1
            }
            WM_TIMER if wp == 77 => {
                let child = GetWindow(h, GW_ENABLEDPOPUP);
                if child != 0 && child != h && GetWindow(child, GW_OWNER) == h {
                    OPENED.set(
                        IsWindowVisible(GetDlgItem(child, 100)) != 0
                            && GetDlgItem(child, 500) != 0
                            && GetDlgItem(child, 503) != 0,
                    );
                    PostMessageW(child, WM_COMMAND, 2, 0);
                    KillTimer(h, 77);
                }
                0
            }
            _ => proc(h, m, wp, lp),
        }
    }
}

fn capture(h: HWND, name: &str) {
    // SAFETY: user mode. Top-down 32-bit DIB owns width*height initialized
    // pixels after PrintWindow. Copy them before detaching and deleting it.
    unsafe {
        let mut info: BITMAPINFO = zeroed();
        let mut rect: RECT = zeroed();
        assert_ne!(GetClientRect(h, &mut rect), 0);
        let (width, height) = (rect.right, rect.bottom);
        assert!((1..=4096).contains(&width) && (1..=4096).contains(&height));
        let size = width * height * 4;
        info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = -height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let dc = CreateCompatibleDC(0);
        let mut bits = std::ptr::null_mut();
        let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, 0, 0);
        assert_ne!(bmp, 0);
        let old = SelectObject(dc, bmp);
        assert_ne!(PrintWindow(h, dc, 1), 0);
        GdiFlush();
        let mut data = b"BM".to_vec();
        for n in [
            54 + size,
            0,
            54,
            40,
            width,
            -height,
            0x200001,
            0,
            0,
            0,
            0,
            0,
            0i32,
        ] {
            data.extend(n.to_le_bytes());
        }
        data.extend_from_slice(std::slice::from_raw_parts(bits.cast::<u8>(), size as usize));
        SelectObject(dc, old);
        DeleteObject(bmp);
        DeleteDC(dc);
        fs::write(name, data).unwrap();
    }
}

fn check(desk: isize) {
    // SAFETY: user mode. New thread attaches before creating any windows.
    // Key messages go directly to the private window, never to the input queue.
    unsafe {
        assert_ne!(SetThreadDesktop(desk), 0);
        PRIVATE.set(true);
        assert!(bridge::target().is_err());
        let class = w("VGOverviewTest");
        let instance = GetModuleHandleW(null());
        let wc = WNDCLASSW {
            lpfnWndProc: Some(test_proc),
            hInstance: instance,
            lpszClassName: class.as_ptr(),
            ..zeroed()
        };
        assert_ne!(RegisterClassW(&wc), 0);
        let style = WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut r = RECT {
            left: 0,
            top: 0,
            right: 1000,
            bottom: 620,
        };
        AdjustWindowRect(&mut r, style, 0);
        let h = CreateWindowExW(
            0,
            class.as_ptr(),
            w("VPN Guard").as_ptr(),
            style | WS_VISIBLE,
            0,
            0,
            r.right - r.left,
            r.bottom - r.top,
            0,
            0,
            instance,
            null(),
        );
        assert_ne!(h, 0);
        UpdateWindow(h);
        capture(h, "overview.bmp");
        let tabs = APP.with_borrow(|a| {
            assert_eq!(a.page, 0);
            assert!(a.store.as_ref().unwrap().data.rules.is_empty());
            assert_eq!(a.buttons.iter().filter(|(_, id)| *id == 49).count(), 1);
            a.buttons.iter().position(|(_, id)| *id == 49).unwrap() + 1
        });
        for _ in 0..tabs {
            SendMessageW(h, WM_KEYDOWN, 9, 0);
        }
        let focused = || APP.with_borrow(|a| a.focus.map(|i| a.buttons[i].1));
        assert_eq!(focused(), Some(49));
        capture(h, "focus.bmp");
        if let Some(phase) = drafts::phase() {
            drafts::visit(h, desk, phase);
            assert_eq!(focused(), Some(49));
            assert_eq!(GetFocus(), h);
            DestroyWindow(h);
            return;
        }
        let dir = root().unwrap();
        for key in [13, 32, 0] {
            OPENED.set(false);
            assert_ne!(SetTimer(h, 77, 80, None), 0);
            if key != 0 {
                SendMessageW(h, WM_KEYDOWN, key, 0);
            } else {
                let point = APP.with_borrow(|a| {
                    let r = a.buttons[tabs - 1].0;
                    let x = (r.left + r.right) / 2;
                    let y = (r.top + r.bottom) / 2;
                    (x | (y << 16)) as isize
                });
                SendMessageW(h, WM_LBUTTONDOWN, 1, point);
                SendMessageW(h, WM_LBUTTONUP, 0, point);
            }
            assert!(OPENED.get());
            UpdateWindow(h);
            assert_eq!(GetFocus(), h);
            assert_eq!(APP.with_borrow(|a| a.page), 0);
            assert_eq!(focused(), Some(49));
            assert!(!IN_ACTION.get());
            assert!(!dir.join("tcp-profile.txt").exists());
            assert!(!dir.join("draft.txt").exists());
            eprintln!(
                "Tab x{tabs}, key {key} (0=click), profile opened, focus returned to Overview"
            );
        }
        DestroyWindow(h);
    }
}

#[test]
#[ignore = "private Win32 desktop and fresh LOCALAPPDATA"]
fn overview_wizard() {
    session(false)
}

#[test]
#[ignore = "private Win32 desktop and fresh LOCALAPPDATA"]
fn overview_local_draft() {
    session(true)
}

fn session(draft: bool) {
    const ENV: &str = "VG_OVERVIEW_SESSION";
    if let Ok(value) = std::env::var(ENV) {
        let key = value.parse::<u128>().unwrap();
        let root = std::env::current_dir().unwrap();
        assert_eq!(
            root.file_name().unwrap().to_str().unwrap(),
            format!("overview-{key}")
        );
        assert_eq!(root.as_os_str(), std::env::var_os("LOCALAPPDATA").unwrap());
        // SAFETY: user mode. Parent holds this private desktop until process exit.
        let desk = unsafe { OpenDesktopW(w(&format!("vg-overview-{key}")).as_ptr(), 0, 0, 0xc3) };
        assert_ne!(desk, 0);
        std::thread::spawn(move || check(desk)).join().unwrap();
        return;
    }
    let key = std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos();
    let dir = std::env::current_dir()
        .unwrap()
        .join(format!("overview-{key}"));
    fs::create_dir(&dir).unwrap();
    eprintln!("captures: {}", dir.display());
    // SAFETY: user mode. Name lives across creation. No switch right.
    let desk = unsafe {
        CreateDesktopW(
            w(&format!("vg-overview-{key}")).as_ptr(),
            null(),
            null(),
            0,
            0xc3,
            null(),
        )
    };
    assert_ne!(desk, 0);
    let run = |phase: &str| {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ui::overview_tests::overview_wizard",
                "--ignored",
                "--nocapture",
            ])
            .env(ENV, key.to_string())
            .env("VG_OVERVIEW_DRAFT", phase)
            .env("LOCALAPPDATA", &dir)
            .current_dir(&dir)
            .spawn()
            .unwrap();
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() > until {
                child.kill().unwrap();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let status = child.wait().unwrap();
        assert!(status.success() && dir.join("focus.bmp").is_file());
    };
    if draft {
        drafts::sequence(&dir, run);
    } else {
        run("");
    }
    // SAFETY: user mode. The private UI thread has exited.
    assert_ne!(unsafe { CloseDesktop(desk) }, 0);
}
