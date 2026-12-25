// SPDX-License-Identifier: GPL-3.0-only
//! Each phase starts at Overview in a new process on our private desktop.
use super::*;
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub(super) fn phase() -> Option<String> {
    std::env::var("VG_OVERVIEW_DRAFT")
        .ok()
        .filter(|s| !s.is_empty())
}

pub(super) fn sequence(dir: &Path, run: impl Fn(&str)) {
    let data = dir.join("VpnGuard");
    let draft = data.join("tcp-incomplete.txt");
    let full = data.join("tcp-profile.txt");
    assert!(!data.exists());
    run("partial");
    fs::rename(dir.join("focus.bmp"), dir.join("clean.bmp")).unwrap();
    let bytes = fs::read(&draft).unwrap();
    assert!(bytes.starts_with(b"VG-LOCAL-1\n"));
    assert!(!full.exists());
    run("restored");
    assert_eq!(fs::read(&draft).unwrap(), bytes);
    assert!(!full.exists());

    // Same format as tools/test_local_draft.py. Never approve or execute this fixture.
    let mut rows = vec![r"C:\Example\Browser.exe".to_string(); 3];
    rows.extend(vec!["11".repeat(32); 3]);
    rows.extend([
        "93.184.216.34:443".into(),
        "7".into(),
        "2".into(),
        "11223344-5566-7788-99aa-bbccddeeff00".into(),
        "89abcdef-0123-4567-89ab-cdef01234567".into(),
        "33".repeat(32),
        "44".repeat(32),
    ]);
    rows.extend(vec!["0".repeat(112); 3]);
    let original = format!("VPN-GUARD-TCP-1\n{}\n", rows.join("\n")).into_bytes();
    fs::write(&full, &original).unwrap();
    run("full");
    assert_eq!(fs::read(&draft).unwrap(), bytes);
    assert_eq!(fs::read(&full).unwrap(), original);

    let broken = &bytes[..bytes.len() - 6];
    fs::write(&draft, broken).unwrap();
    run("corrupt-full");
    assert_eq!(fs::read(&full).unwrap(), original);
    assert_eq!(fs::read(&draft).unwrap(), broken);
    fs::rename(&full, dir.join("full.fixture")).unwrap();
    run("corrupt");
    assert_eq!(fs::read(&draft).unwrap(), broken);
    assert!(!full.exists());
    assert!(!data.join("tcp-operation.txt").exists());
    assert!(!data.join("draft.txt").exists());
}

fn wait(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout in {:?}",
            phase()
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}
fn popup(owner: HWND, id: i32) -> HWND {
    let mut h = 0;
    // SAFETY: user mode. Only inspect the popup owned by the private test window.
    unsafe {
        wait(|| {
            h = GetWindow(owner, GW_ENABLEDPOPUP);
            h != 0
                && h != owner
                && GetWindow(h, GW_OWNER) == owner
                && IsWindowVisible(h) != 0
                && GetDlgItem(h, id) != 0
        });
    }
    h
}
fn drive(owner: HWND, desk: isize, stage: &str) {
    // SAFETY: user mode, same process. Parent keeps desktop alive. Text buffers
    // outlive synchronous calls. Posted commands contain no pointers.
    unsafe {
        assert_ne!(SetThreadDesktop(desk), 0);
        let h = popup(owner, 100);
        let item = |id| {
            let c = GetDlgItem(h, id);
            assert_ne!(c, 0);
            c
        };
        let text = |id| {
            let mut buf = [0u16; 512];
            let n = SendMessageW(item(id), WM_GETTEXT, buf.len(), buf.as_mut_ptr() as isize);
            String::from_utf16(&buf[..n as usize]).unwrap()
        };
        let edit = |s: &str| {
            assert_ne!(
                SendMessageW(item(107), WM_SETTEXT, 0, w(s).as_ptr() as isize),
                0
            );
            assert_eq!(text(107), s);
        };
        let click = |id| {
            assert_ne!(IsWindowVisible(item(id)), 0, "hidden {id}");
            assert_eq!(
                GetWindowLongW(item(id), GWL_STYLE) as u32 & WS_DISABLED,
                0,
                "disabled {id}"
            );
            SendMessageW(item(id), BM_CLICK, 0, 0);
        };
        let notice = |s: &str| {
            let mut last = String::new();
            wait(|| {
                let msg = text(302);
                if msg != last {
                    eprintln!("{stage}: {msg}");
                    last = msg;
                }
                last.contains(s)
            });
        };
        click(501);
        assert_ne!(IsWindowVisible(item(107)), 0);
        match stage {
            "partial" => {
                assert_eq!(text(107), "");
                edit("17");
                click(201);
                notice("Сохранён локальный черновик");
            }
            "restored" => {
                notice("Локальный черновик");
                assert_eq!(text(107), "17");
                for id in [203, 204] {
                    assert_ne!(GetWindowLongW(item(id), GWL_STYLE) as u32 & WS_DISABLED, 0);
                }
            }
            "full" => {
                notice("Открыт полный профиль");
                assert_eq!(text(107), "7");
                assert_ne!(IsWindowVisible(item(213)), 0);
                assert_ne!(PostMessageW(item(213), BM_CLICK, 0, 0), 0);
                let confirm = popup(h, IDNO);
                assert_ne!(PostMessageW(GetDlgItem(confirm, IDNO), BM_CLICK, 0, 0), 0);
                notice("Открытие отменено");
                assert_eq!(text(107), "7");
            }
            "corrupt" | "corrupt-full" => {
                notice("Не удалось прочитать tcp-incomplete.txt");
                assert_eq!(text(107), if stage == "corrupt" { "" } else { "7" });
                if stage == "corrupt" {
                    edit("42");
                    click(201);
                    notice("Не удалось прочитать tcp-incomplete.txt");
                }
            }
            _ => panic!("unknown phase"),
        }
        capture(h, &format!("{stage}.bmp"));
        if stage == "restored" || stage == "full" {
            edit("19");
        }
        assert_ne!(PostMessageW(item(2), BM_CLICK, 0, 0), 0);
    }
}
pub(super) fn visit(h: HWND, desk: isize, stage: String) {
    let fresh = stage == "partial";
    let actor = std::thread::spawn(move || drive(h, desk, &stage));
    // SAFETY: user mode, synchronous Enter on our focused Overview button.
    unsafe {
        SendMessageW(h, WM_KEYDOWN, 13, 0);
    }
    actor.join().unwrap();
    wait(|| {
        poll_service();
        APP.with_borrow(|a| a.refresh.is_none())
    });
    APP.with_borrow(|a| {
        assert_eq!(a.page, 0);
        assert_eq!(a.p.vpn, "Запущен");
        assert!(a.intent.is_err() && a.block.is_none() && a.network.is_none());
        assert_eq!(
            overview(
                a.intent.is_ok(),
                a.block,
                bridge::target() != Ok(None),
                a.refresh.is_some()
            ),
            "Предпросмотр. Состояние системной службы не проверяется."
        );
    });
    assert!(!IN_ACTION.get());
    capture(h, "returned.bmp");
    // Top-down 1000x620 BMP: compare actual overview status cards before/after.
    let area = 54 + 105 * 4000..54 + 383 * 4000;
    let before = fs::read("focus.bmp").unwrap();
    let after = fs::read("returned.bmp").unwrap();
    assert!(before[area.clone()] == after[area.clone()]);
    if !fresh {
        assert!(fs::read("clean.bmp").unwrap()[area.clone()] == after[area]);
    }
}
