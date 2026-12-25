// SPDX-License-Identifier: GPL-3.0-only
//! Opt-in on the private profile_capture desktop. No system input.
use super::*;
use std::cell::Cell;
thread_local! {
    static STEP:Cell<(i32,i32,bool)>=const {Cell::new((0,0,false))};
}
fn text(h: HWND, id: i32) -> String {
    let mut buf = [0u16; 8192];
    // SAFETY: user mode. Synchronous copy to local UTF-16 storage.
    let len = unsafe { GetDlgItemTextW(h, id, buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16(&buf[..len as usize]).unwrap()
}
extern "system" fn drive(owner: HWND, _: u32, timer: usize, _: u32) {
    // SAFETY: user mode. Same UI thread, only our private dialog and controls.
    // Cancel before re-entering the message loop and catch test failures.
    unsafe {
        let h = GetWindow(owner, GW_ENABLEDPOPUP);
        if h == 0 || h == owner {
            return;
        }
        KillTimer(owner, timer);
        if GetDlgItem(h, 601) == 0 {
            PostMessageW(h, WM_CLOSE, 0, 0);
            return;
        }
        let (action, shot, _) = STEP.get();
        let ok = std::panic::catch_unwind(|| {
            let report = GetDlgItem(h, 601);
            for id in 610..613 {
                let item = GetDlgItem(h, id);
                let mut rect = std::mem::zeroed();
                GetClientRect(item, &mut rect);
                let height = rect.bottom;
                let dc = GetDC(item);
                let old = SelectObject(dc, SendMessageW(item, WM_GETFONT, 0, 0));
                let needed = DrawTextW(
                    dc,
                    w(&text(h, id)).as_ptr(),
                    -1,
                    &mut rect,
                    DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX,
                );
                SelectObject(dc, old);
                ReleaseDC(item, dc);
                assert!(needed > 0 && needed <= height, "{id}: {needed}/{height}");
            }
            if shot == 60 {
                assert!(text(h, 610).contains("Защищаемая"));
            }
            let mut item = GetNextDlgTabItem(h, 0, 0);
            let mut seen = Vec::new();
            for _ in 0..5 {
                let id = GetDlgCtrlID(item);
                seen.push(id);
                SendMessageW(h, WM_NEXTDLGCTL, item as usize, 1);
                let mut key: MSG = std::mem::zeroed();
                key.hwnd = item;
                key.message = WM_KEYDOWN;
                key.wParam = 9;
                let next = GetNextDlgTabItem(h, item, 0);
                assert_ne!(IsDialogMessageW(h, &key), 0);
                assert_eq!(GetFocus(), next);
                assert_eq!(GetNextDlgTabItem(h, next, 1), item);
                item = next;
            }
            for id in [500, 501, 502, 601, 2] {
                assert!(seen.contains(&id));
            }
            SendMessageW(h, WM_NEXTDLGCTL, GetDlgItem(h, 500) as usize, 1);
            if shot != 0 {
                capture(h, shot);
            }
            if shot == 64 {
                let report_text = text(h, 601);
                assert!(
                    report_text.contains("Xray 26.12.22")
                        && report_text.contains("встроенная подпись отсутствует")
                );
            }
            if shot == 63 {
                assert!(text(h, 601).matches("файл недоступен").count() == 3);
                SendMessageW(report, 0xb1, 0, 0);
                SendMessageW(report, 0xb6, 0, 100);
                assert!(SendMessageW(report, 0xce, 0, 0) > 0);
                capture(h, 65);
            }
            if action == 2 {
                let mut esc: MSG = std::mem::zeroed();
                esc.hwnd = report;
                esc.message = WM_KEYDOWN;
                esc.wParam = 27;
                SendMessageW(h, WM_NEXTDLGCTL, report as usize, 1);
                assert_ne!(IsDialogMessageW(h, &esc), 0);
            } else {
                let b = GetDlgItem(h, action);
                SendMessageW(h, WM_NEXTDLGCTL, b as usize, 1);
                SendMessageW(b, WM_KEYDOWN, 32, 0);
                SendMessageW(b, WM_KEYUP, 32, 0);
            }
        })
        .is_ok();
        STEP.set((action, shot, ok));
        if !ok {
            EndDialog(h, 2);
        }
    }
}
pub(super) fn check(h: HWND, percent: i32) {
    // SAFETY: user mode. All handles and the timer belong to this test thread.
    unsafe {
        let show = |action, shot, expected| {
            let before = fields(h).unwrap();
            let button = GetDlgItem(h, 202);
            SendMessageW(h, WM_NEXTDLGCTL, button as usize, 1);
            STEP.set((action, shot, false));
            assert_ne!(SetTimer(h, 961, 65, Some(drive)), 0);
            SendMessageW(button, BM_CLICK, 0, 0);
            KillTimer(h, 961);
            assert!(STEP.get().2, "{}", text(h, 302));
            assert_eq!(GetDlgCtrlID(GetFocus()), expected);
            assert_eq!(fields(h).unwrap(), before);
        };
        assert_eq!(fields(h).unwrap(), Fields::default());
        let hc = layout::FORCE_CONTRAST.get();
        show(
            2,
            if percent == 0 {
                60
            } else if percent == 150 && !hc {
                61
            } else {
                0
            },
            202,
        );
        show(500, 0, 100);
        set(h, 107, "7");
        set(h, 109, "11223344-5566-7788-99aa-bbccddeeff00");
        show(501, if percent == 0 { 62 } else { 0 }, 106);
        show(502, 0, 103);
        if percent == 150 && !hc {
            for id in 100..103 {
                let path = std::env::current_dir()
                    .unwrap()
                    .join(format!("missing-{id}.exe"));
                set(h, id, path.to_str().unwrap());
            }
            show(2, 63, 202);
        }
        if percent == 0
            && let Ok(path) = std::env::var("VG_XRAY_FIXTURE")
        {
            set(h, 101, &path);
            show(500, 64, 100);
        }
        for f in ["tcp-profile.txt", "tcp-incomplete.txt", "tcp-operation.txt"] {
            assert!(!std::path::Path::new("VpnGuard").join(f).exists());
        }
    }
}
