// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in. Use only a fresh child process and a private, never switched desktop.
use super::*;
use std::{process::Command, ptr::null};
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
    fn GetDpiForWindow(h: HWND) -> u32;
    fn IsWindowEnabled(h: HWND) -> i32;
    fn EnableWindow(h: HWND, enable: i32) -> i32;
    fn GetFocus() -> HWND;
    fn PrintWindow(h: HWND, dc: HDC, flags: u32) -> i32;
}
fn capture(h: HWND, page: i32) {
    // SAFETY: user mode. All GDI resources below belong to this thread;
    // detach the bitmap before requesting exactly its initialized rows.
    unsafe {
        let mut r = std::mem::zeroed();
        assert_ne!(GetClientRect(h, &mut r), 0);
        let (width, height) = (r.right, r.bottom);
        let window = GetDC(h);
        let dc = CreateCompatibleDC(window);
        let bitmap = CreateCompatibleBitmap(window, width, height);
        let old = SelectObject(dc, bitmap);
        assert_ne!(PrintWindow(h, dc, 1), 0);
        if layout::FORCE_CONTRAST.get() {
            // Inspect the actual paint path, using this desktop's system palette.
            assert_eq!(GetPixel(dc, 5, 5), GetSysColor(COLOR_WINDOW));
            for id in [500 + page, if page < 3 { 504 } else { 202 }] {
                let mut bounds = std::mem::zeroed();
                assert_ne!(GetWindowRect(GetDlgItem(h, id), &mut bounds), 0);
                let mut pt = POINT {
                    x: bounds.left + 8,
                    y: (bounds.top + bounds.bottom) / 2,
                };
                assert_ne!(ScreenToClient(h, &mut pt), 0);
                assert_eq!(
                    GetPixel(dc, pt.x, pt.y),
                    GetSysColor(COLOR_HIGHLIGHT),
                    "control {id}"
                );
            }
            SelectObject(dc, old);
            DeleteObject(bitmap);
            DeleteDC(dc);
            ReleaseDC(h, window);
            return;
        }
        SelectObject(dc, old);
        let mut info: BITMAPINFO = std::mem::zeroed();
        info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
        info.bmiHeader.biWidth = width;
        info.bmiHeader.biHeight = height;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        let mut buf = vec![0u8; (width * height * 4) as usize];
        assert_eq!(
            GetDIBits(
                dc,
                bitmap,
                0,
                height as u32,
                buf.as_mut_ptr().cast(),
                &mut info,
                DIB_RGB_COLORS
            ),
            height
        );
        DeleteObject(bitmap);
        DeleteDC(dc);
        ReleaseDC(h, window);
        let mut file = fs::File::create_new(format!("page-{page}.bmp")).unwrap();
        file.write_all(b"BM").unwrap();
        for v in [
            54 + buf.len() as i32,
            0,
            54,
            40,
            width,
            height,
            0x200001,
            0,
            0,
            0,
            0,
            0,
            0,
        ] {
            file.write_all(&v.to_le_bytes()).unwrap()
        }
        file.write_all(&buf).unwrap();
    }
}
thread_local! {
    static SCALE: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

// Simulate only the available logical area, not monitor DPI or font rasterization.
pub(super) fn work(mut r: RECT) -> RECT {
    let percent = SCALE.get();
    if percent != 0 {
        r.right = r.left + 136600 / percent;
        r.bottom = r.top + 72800 / percent;
    }
    r
}

fn check_page(h: HWND, page: i32) {
    // SAFETY: user mode. All handles are live children on this thread.
    unsafe {
        let mut client: RECT = std::mem::zeroed();
        let mut origin: POINT = std::mem::zeroed();
        assert_ne!(GetClientRect(h, &mut client), 0);
        assert_ne!(ClientToScreen(h, &mut origin), 0);
        let mut shown: Vec<(i32, RECT)> = Vec::new();
        for id in (100..113)
            .chain(114..116)
            .chain(215..221)
            .chain(150..155)
            .chain(201..208)
            .chain(500..505)
            .chain([302, 2, 208, 209, 210, 211, 212, 214, 221])
        {
            let item = GetDlgItem(h, id);
            assert_ne!(item, 0, "missing {id}");
            let visible = match id {
                100..=102 | 150..=154 => page == 0,
                106..=110 | 209..=212 | 214 => page == 1,
                103..=105 | 111..=112 => page == 2,
                203..=207 | 221 => page == 3,
                504 => page < 3,
                114 | 115 | 215..=220 => page == 4,
                201 | 202 => page != 4,
                208 => page == 2,
                _ => true,
            };
            assert_eq!(IsWindowVisible(item) != 0, visible, "page {page} id {id}");
            assert_eq!(
                IsWindowEnabled(item) == 0,
                (203..208).contains(&id) || id == 221 || (215..220).contains(&id),
                "disabled {id}"
            );
            if !visible {
                continue;
            }
            let mut r: RECT = std::mem::zeroed();
            assert_ne!(GetWindowRect(item, &mut r), 0);
            assert!(
                origin.x <= r.left
                    && r.left < r.right
                    && r.right <= origin.x + client.right
                    && origin.y <= r.top
                    && r.top < r.bottom
                    && r.bottom <= origin.y + client.bottom,
                "bounds {id}"
            );
            for (other, a) in &shown {
                assert!(
                    r.right <= a.left
                        || r.left >= a.right
                        || r.bottom <= a.top
                        || r.top >= a.bottom,
                    "overlap {id} {other}"
                );
            }
            shown.push((id, r));
        }
    }
}

fn window(desk: isize, roles: bool) {
    // SAFETY: fresh thread without windows, user mode, parent keeps desktop alive.
    assert_ne!(unsafe { SetThreadDesktop(desk) }, 0);
    if std::env::var("VG_DNS_CYCLE").as_deref() == Ok("1") {
        check_window(0, false);
        return;
    }
    for (percent, hc) in [
        (0, false),
        (100, false),
        (125, false),
        (150, false),
        (150, true),
    ] {
        layout::FORCE_CONTRAST.set(hc);
        SCALE.set(percent);
        check_window(percent, roles);
    }
}

fn check_dns(h: HWND, percent: i32) {
    // SAFETY: user mode. All handles are children of this private dialog.
    // Send keyboard messages only to the dialog's own focused control.
    unsafe {
        let item = |id| GetDlgItem(h, id);
        let space = |id| {
            SendMessageW(h, WM_NEXTDLGCTL, item(id) as usize, 1);
            assert_eq!(GetFocus(), item(id));
            SendMessageW(item(id), WM_KEYDOWN, 32, 0);
            SendMessageW(item(id), WM_KEYUP, 32, 0);
            UpdateWindow(h);
        };
        space(214);
        if !layout::FORCE_CONTRAST.get() {
            capture(h, 4 + percent);
        }
        eprintln!("DNS focus {}", GetDlgCtrlID(GetFocus()));
        assert_eq!(GetFocus(), item(114));
        check_page(h, 4);
        // Simulate enabled controls for keyboard traversal only. The actual
        // endpoint remains preview and no service action is clicked.
        for enabled in [false, true] {
            for id in 215..220 {
                EnableWindow(item(id), i32::from(enabled));
            }
            let mut ids = Vec::new();
            let mut current = GetNextDlgTabItem(h, 0, 0);
            for _ in 0..30 {
                let id = GetDlgCtrlID(current);
                if ids.contains(&id) {
                    break;
                }
                ids.push(id);
                let next = GetNextDlgTabItem(h, current, 0);
                assert_eq!(GetNextDlgTabItem(h, next, 1), current);
                SendMessageW(h, WM_NEXTDLGCTL, current as usize, 1);
                let mut key: MSG = std::mem::zeroed();
                key.hwnd = current;
                key.message = WM_KEYDOWN;
                key.wParam = 9;
                assert_ne!(IsDialogMessageW(h, &key), 0);
                assert_eq!(GetFocus(), next);
                current = next;
            }
            eprintln!("DNS tab {ids:?}");
            for id in [114, 115, 220, 2] {
                assert!(ids.contains(&id));
            }
            for id in 215..220 {
                assert_eq!(ids.contains(&id), enabled);
            }
        }
        for id in 215..220 {
            EnableWindow(item(id), 0);
        }
        if percent == 0 {
            draft::mode(h, true);
            capture(h, 11);
            draft::mode(h, false);
        }
        assert_eq!(
            super::run(h, 215),
            Err("Предпросмотр. Нужна установленная служба и журнал владельца.")
        );
        dns_page::offline(h);
        if !layout::FORCE_CONTRAST.get() && percent == 150 {
            capture(h, 10);
        }
        space(220);
        assert_eq!(GetFocus(), item(214));
        check_page(h, 1);
    }
}

fn check_window(percent: i32, roles: bool) {
    // SAFETY: user mode. Fresh thread, no prior UI. All simulated key
    // events go to our own child controls, never to the system input queue.
    unsafe {
        assert!(!machine());
        let template = [
            WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32 | DS_MODALFRAME as u32,
            0,
            0,
            0,
            0,
            0,
        ];
        let h = CreateDialogIndirectParamW(
            GetModuleHandleW(null()),
            template.as_ptr().cast(),
            0,
            Some(callback),
            0,
        );
        assert_ne!(h, 0);
        ShowWindow(h, SW_SHOW);
        if std::env::var("VG_DNS_CYCLE").as_deref() == Ok("1") {
            let path = std::env::current_dir()
                .unwrap()
                .join("VpnGuard/tcp-profile.txt");
            let previous = fs::read(&path).unwrap();
            for id in 215..220 {
                EnableWindow(GetDlgItem(h, id), 1);
            }
            dns_page::cycle::cycle(h, |page| capture(h, page));
            assert_eq!(previous, fs::read(path).unwrap());
            assert_ne!(DestroyWindow(h), 0);
            return;
        }
        let mut r = std::mem::zeroed();
        assert_ne!(GetClientRect(h, &mut r), 0);
        eprintln!(
            "model={percent} forced_contrast={} (0=native) client={}x{} window_dpi={}",
            layout::FORCE_CONTRAST.get(),
            r.right,
            r.bottom,
            GetDpiForWindow(h)
        );
        if percent != 0 {
            assert_ne!(GetWindowRect(h, &mut r), 0);
            assert_eq!(r.right - r.left, 976.min(136600 / percent));
            assert_eq!(r.bottom - r.top, 660.min(72800 / percent));
        }
        if roles && percent == 0 && std::env::var("VG_ADAPTER_PHASES").as_deref() == Ok("1") {
            layout::select(h, 1);
            adapters::fixture(h);
            layout::select(h, 0);
        }
        if roles {
            if std::env::var("VG_DRAFT_DETAILS").as_deref() == Ok("1") {
                details_tests::check(h, percent);
            } else {
                check_roles(h, percent);
            }
            assert_ne!(DestroyWindow(h), 0);
            return;
        }
        let data = fields(h).unwrap();
        assert!(data[0].ends_with("Browser.exe"));
        for page in 0..4 {
            let tab = GetDlgItem(h, 500 + page);
            assert_ne!(tab, 0);
            SendMessageW(h, WM_NEXTDLGCTL, tab as usize, 1);
            assert_eq!(GetFocus(), tab);
            SendMessageW(tab, WM_KEYDOWN, 32, 0);
            SendMessageW(tab, WM_KEYUP, 32, 0);
            UpdateWindow(h);
            check_page(h, page);
            assert_eq!(fields(h).unwrap(), data);
            let mut ids = Vec::new();
            let mut item = GetNextDlgTabItem(h, 0, 0);
            for _ in 0..40 {
                let id = GetDlgCtrlID(item);
                if ids.contains(&id) {
                    break;
                }
                ids.push(id);
                let next = GetNextDlgTabItem(h, item, 0);
                assert_eq!(GetNextDlgTabItem(h, next, 1), item);
                SendMessageW(h, WM_NEXTDLGCTL, item as usize, 1);
                let mut key: MSG = std::mem::zeroed();
                key.hwnd = item;
                key.message = WM_KEYDOWN;
                key.wParam = 9;
                assert_ne!(IsDialogMessageW(h, &key), 0);
                assert_eq!(GetFocus(), next, "Tab from {id}");
                if (100..113).contains(&id) {
                    let text = w(&data[(id - 100) as usize]);
                    let dc = GetDC(item);
                    let old = SelectObject(dc, SendMessageW(item, WM_GETFONT, 0, 0));
                    let mut size = std::mem::zeroed();
                    let mut r = std::mem::zeroed();
                    assert_ne!(GetClientRect(item, &mut r), 0);
                    assert_ne!(
                        GetTextExtentPoint32W(dc, text.as_ptr(), text.len() as i32 - 1, &mut size),
                        0
                    );
                    assert!(
                        size.cx + 8 <= r.right && size.cy <= r.bottom,
                        "clipped {id}"
                    );
                    SelectObject(dc, old);
                    ReleaseDC(item, dc);
                }
                item = next;
            }
            eprintln!("page {page} tab order {ids:?}");
            for id in 100..113 {
                assert_eq!(
                    ids.contains(&id),
                    match page {
                        0 => id < 103,
                        1 => (106..111).contains(&id),
                        2 => (103..106).contains(&id) || id >= 111,
                        _ => false,
                    }
                );
            }
            for id in [201, 202, 2] {
                assert!(ids.contains(&id))
            }
            for id in 203..208 {
                assert!(!ids.contains(&id))
            }
            for id in 150..155 {
                assert_eq!(ids.contains(&id), page == 0);
            }
            for id in 500..504 {
                assert!(ids.contains(&id));
            }
            SendMessageW(h, WM_NEXTDLGCTL, tab as usize, 1);
            if percent == 0 || layout::FORCE_CONTRAST.get() {
                if page == 1 {
                    adapters::fixture(h);
                }
                capture(h, page);
            }
            assert_eq!(ids.contains(&208), page == 2);
            assert_eq!(ids.contains(&504), page < 3);
            if page == 1 {
                assert!(ids.contains(&214));
                check_dns(h, percent);
            }
            if page < 3 {
                let next = GetDlgItem(h, 504);
                SendMessageW(h, WM_NEXTDLGCTL, next as usize, 1);
                SendMessageW(next, WM_KEYDOWN, 32, 0);
                SendMessageW(next, WM_KEYUP, 32, 0);
                assert_eq!(GetFocus(), GetDlgItem(h, 501 + page));
                check_page(h, page + 1);
                assert_eq!(fields(h).unwrap(), data);
            }
        }
        let notice = GetDlgItem(h, 302);
        let dc = GetDC(notice);
        let old = SelectObject(dc, SendMessageW(notice, WM_GETFONT, 0, 0));
        for message in [UNKNOWN, WAITING, ARCHIVE_UNKNOWN, LIMIT] {
            let mut r = std::mem::zeroed();
            GetClientRect(notice, &mut r);
            let height = r.bottom;
            let needed = DrawTextW(
                dc,
                w(message).as_ptr(),
                -1,
                &mut r,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            );
            assert!(
                needed > 0 && needed <= height,
                "notice {needed}/{height}: {message}"
            );
        }
        SelectObject(dc, old);
        ReleaseDC(notice, dc);
        if percent == 0 {
            dns_page::exercise(h);
            layout::select(h, 2);
            certificates::exercise(h);
        }
        set(h, 302, "old");
        set(h, 100, "edited.exe");
        let mut t = [0u16; 256];
        let count = GetDlgItemTextW(h, 302, t.as_mut_ptr(), 256);
        assert!(String::from_utf16_lossy(&t[..count as usize]).contains("редактируются"));
        assert_ne!(DestroyWindow(h), 0);
    }
}
#[test]
#[ignore = "isolated Windows desktop, creates four BMP comparison files"]
fn profile_capture() {
    session(false, false)
}
#[test]
#[ignore = "private Win32 desktop and guard-runtime test peer"]
fn profile_dns_cycle() {
    session(true, false)
}
#[test]
#[ignore = "private desktop, disposable profile, local EXE fixture"]
fn profile_roles() {
    session(false, true)
}
fn session(cycle: bool, roles: bool) {
    const ENV: &str = "VG_PROFILE_SHOT";
    if let Ok(value) = std::env::var(ENV) {
        let key = value.parse::<u128>().unwrap();
        let name = w(&format!("vg-profile-{key}"));
        // SAFETY: user mode. Parent holds this uniquely named desktop open
        // until process exit. Never use an existing interactive desktop.
        let desk = unsafe { OpenDesktopW(name.as_ptr(), 0, 0, 0xc3) };
        assert_ne!(desk, 0);
        std::thread::spawn(move || window(desk, roles))
            .join()
            .unwrap();
        return;
    }
    let key = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = w(&format!("vg-profile-{key}"));
    let root = std::env::current_dir()
        .unwrap()
        .join(format!("profile-shot-{key}"));
    fs::create_dir(&root).unwrap();
    let dir = root.join("VpnGuard");
    fs::create_dir(&dir).unwrap();
    if !roles {
        seed_full(&dir);
    }
    // SAFETY: user mode. Name lives across creation; no switch right.
    let desk = unsafe { CreateDesktopW(name.as_ptr(), null(), null(), 0, 0xc3, null()) };
    assert_ne!(desk, 0);
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            if roles {
                "ui::tcp::capture::profile_roles"
            } else {
                "ui::tcp::capture::profile_capture"
            },
            "--ignored",
            "--nocapture",
        ])
        .env("LOCALAPPDATA", &root)
        .env(ENV, key.to_string())
        .env("VG_DNS_CYCLE", if cycle { "1" } else { "0" })
        .current_dir(&root)
        .status()
        .unwrap();
    // SAFETY: user mode. All child handles are gone and parent never attached.
    assert_ne!(unsafe { CloseDesktop(desk) }, 0);
    assert!(
        status.success()
            && root
                .join(if roles {
                    "page-60.bmp"
                } else if cycle {
                    "page-26.bmp"
                } else {
                    "page-3.bmp"
                })
                .is_file()
    );
    eprintln!("captures: {}", root.display());
}

#[test]
fn details_preserve_full_fingerprints() {
    let image = |n: u8| Image {
        path: format!("test-{n}.exe"),
        volume: 3,
        file: n.into(),
        sha256: [n; 32],
        publisher: [n + 3; 32],
    };
    let p = Profile {
        user: [10; 32],
        rule: 1,
        app: image(1),
        creator: image(2),
        carrier: image(3),
        peer: "192.0.2.10:443".parse().unwrap(),
        physical: 8,
        tun: 9,
        driver: [7; 32],
        dns_profile: 5,
        dns: [8; 32],
    };
    let text = summary(&p);
    for n in 1..=8 {
        assert!(text.contains(&hex(&[n; 32])))
    }
    for path in [&p.app.path, &p.carrier.path, &p.creator.path] {
        assert!(text.contains(path))
    }
}

#[path = "profile_reopen.rs"]
mod reopen;

fn seed_full(dir: &std::path::Path) {
    let mut values = vec![
        r"C:\Program Files\Example\Browser.exe".to_owned(),
        r"C:\Program Files\Example\Transport.exe".into(),
        r"C:\Program Files\Example\Tunnel.exe".into(),
    ];
    for n in 1..=3 {
        values.push(store::digest(&[n]))
    }
    for v in [
        "192.0.2.10:443",
        "5",
        "12",
        "a1327654-abcd-4280-a001-3a4da6279261",
        "def12432-0000-4000-8000-0123456789ab",
    ] {
        values.push(v.into())
    }
    values.extend([store::digest(&[4]), store::digest(&[5])]);
    fs::write(
        dir.join("tcp-profile.txt"),
        format!(
            "VPN-GUARD-TCP-1\n{}\n{}",
            values.join("\n"),
            format!("{}\n", "0".repeat(112)).repeat(3)
        ),
    )
    .unwrap();
}

fn check_roles(h: HWND, percent: i32) {
    // SAFETY: user mode, all controls belong to this dialog on a private desktop.
    // The test only sends synchronous messages with live or null arguments.
    unsafe {
        check_page(h, 0);
        let fixture = std::env::current_dir().unwrap().join("Sample.exe");
        let draft = std::path::Path::new("VpnGuard/tcp-incomplete.txt");
        let focus = |id| {
            let item = GetDlgItem(h, id);
            SendMessageW(h, WM_NEXTDLGCTL, item as usize, 1);
            assert_eq!(GetFocus(), item);
            item
        };
        let space = |id| {
            let item = focus(id);
            SendMessageW(item, WM_KEYDOWN, 32, 0);
            SendMessageW(item, WM_KEYUP, 32, 0);
        };
        if percent == 0 {
            assert_eq!(fields(h).unwrap(), Fields::default());
            focus(500);
            capture(h, 60);
            // Minimal local PE header. No invocation, no publisher trust.
            let mut image = [0u8; 80];
            image[..2].copy_from_slice(b"MZ");
            image[60] = 64;
            image[64..66].copy_from_slice(b"PE");
            fs::write(&fixture, image).unwrap();
            set(h, 100, fixture.to_str().unwrap());
            space(201);
            assert!(draft.is_file() && draft::active());
        }
        let saved = fields(h).unwrap();
        assert_eq!(saved[0], fixture.to_str().unwrap());
        assert!(saved[1..].iter().all(String::is_empty));
        let before = fs::read(draft).unwrap();
        set(h, 100, r"C:\Example\Browser.exe");
        set(h, 101, r"C:\Example\Client.exe");
        focus(500);
        if !layout::FORCE_CONTRAST.get() && percent != 100 {
            capture(h, 61 + percent);
        }
        let long = format!(
            r"C:\Example\{}\Client.exe",
            "Проекты\\".repeat(32).trim_end_matches('\\')
        );
        for id in 100..103 {
            set(h, id, &long);
            let item = focus(id);
            const EM_GETSEL: u32 = 0xb0;
            for (vk, pos) in [(36, 0), (35, long.encode_utf16().count() as isize)] {
                SendMessageW(item, WM_KEYDOWN, vk, 0);
                SendMessageW(item, WM_KEYUP, vk, 0);
                assert_eq!(SendMessageW(item, EM_GETSEL, 0, 0), pos | (pos << 16));
            }
            assert_eq!(fields(h).unwrap()[(id - 100) as usize], long);
        }
        let mut ids = Vec::new();
        let mut item = focus(500);
        for _ in 0..40 {
            let id = GetDlgCtrlID(item);
            if ids.contains(&id) {
                break;
            }
            ids.push(id);
            let next = GetNextDlgTabItem(h, item, 0);
            assert_eq!(GetNextDlgTabItem(h, next, 1), item);
            let mut msg: MSG = std::mem::zeroed();
            msg.hwnd = item;
            msg.message = WM_KEYDOWN;
            msg.wParam = 9;
            assert_ne!(IsDialogMessageW(h, &msg), 0);
            assert_eq!(GetFocus(), next);
            item = next;
        }
        for id in [100, 101, 102, 150, 151, 152, 153, 154, 201, 202, 2, 504] {
            assert!(ids.contains(&id));
        }
        if percent == 150 && !layout::FORCE_CONTRAST.get() {
            focus(102);
            capture(h, 62);
        }
        let data = fields(h).unwrap();
        space(504);
        assert_eq!(GetFocus(), GetDlgItem(h, 501));
        space(500);
        check_page(h, 0);
        assert_eq!(fields(h).unwrap(), data);
        assert_eq!(fs::read(draft).unwrap(), before);
        assert!(!std::path::Path::new("VpnGuard/tcp-profile.txt").exists());
    }
}

#[path = "profile_details_tests.rs"]
mod details_tests;
