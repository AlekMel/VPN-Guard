// SPDX-License-Identifier: GPL-3.0-only
// Only injected into cfg(test) in the private copy by window.py.
use super::*;
use std::cell::{Cell, RefCell};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

thread_local! {
    static ANSWER:Cell<i32>=const{Cell::new(0)};
    static QUESTION:RefCell<String>=const{RefCell::new(String::new())};
}
fn flag(kind: &str, pid: u32) -> String {
    format!("{kind}-{pid}")
}

pub(super) fn dispatch(h: HWND, id: i32) -> Option<Result<&'static str>> {
    let admin = Path::new("elevated-fixture").exists();
    Some(execute(h, id, Machine, admin, |text, confirm| {
        QUESTION.replace(text.into());
        // SAFETY: user mode. Static timer callback limited to our own popup.
        unsafe {
            assert_ne!(SetTimer(h, 871, 20, Some(answer)), 0);
            let accepted = dialog(h, text, confirm);
            KillTimer(h, 871);
            accepted
        }
    }))
}

pub(in super::super) fn cycle(h: HWND, shot: impl Fn(i32)) {
    assert!(!machine());
    assert_eq!(std::env::var("TEST_PIPE_ID").unwrap(), env!("TEST_PIPE_ID"));
    let _peer = Peer::start();
    let click = |id| {
        // SAFETY: user mode. Send synchronously only to visible controls on this dialog.
        unsafe {
            let item = GetDlgItem(h, id);
            assert_ne!(IsWindowVisible(item), 0);
            assert_eq!(GetWindowLongW(item, GWL_STYLE) as u32 & WS_DISABLED, 0);
            SendMessageW(item, BM_CLICK, 0, 0);
        }
    };
    let act = |id, reply, expected: &str| {
        ANSWER.set(reply);
        QUESTION.replace(String::new());
        click(id);
        assert_eq!(ANSWER.get(), 0, "missing dialog {id}");
        let mut buf = [0u16; 512];
        // SAFETY: user mode. The buffer outlives this synchronous read.
        let len = unsafe { GetDlgItemTextW(h, 302, buf.as_mut_ptr(), 512) };
        let msg = String::from_utf16(&buf[..len as usize]).unwrap();
        eprintln!("{id} {msg}");
        assert!(msg.contains(expected));
        if expected == UNCLEAR {
            assert!(!msg.contains("Служба приняла"));
        }
        let question = QUESTION.take();
        if reply != 0 {
            assert!(question.contains("Изоляция DNS не проверена"));
        }
        question
    };
    let review = |phase: &str, seq: u64| {
        let text = act(215, IDOK, "Показан снимок");
        assert!(text.contains(phase));
        assert!(text.contains(&format!("запись {seq}\n")));
        assert!(text.contains("Профиль № 17"));
    };
    click(501);
    set(h, 108, "17");
    set(h, 110, &display_guid(42));
    click(214);
    set(h, 114, "10.0.0.53");
    set(h, 115, "fd00::53");
    let accepted = "Служба приняла команду";
    act(216, IDYES, accepted);
    review("Политика DNS · черновик", 1);
    act(217, 0, "Утверждает администратор");
    fs::write("elevated-fixture", []).unwrap();
    act(217, IDNO, CANCEL);
    review("Политика DNS · черновик", 1);
    assert!(act(217, IDYES, accepted).contains("Утвердить именно"));
    fs::remove_file("elevated-fixture").unwrap();
    review("подтверждена на момент чтения", 2);
    shot(22);
    set(h, 108, "18");
    let manual = fields(h).unwrap();
    act(219, IDNO, CANCEL);
    assert_eq!(fields(h).unwrap(), manual);
    act(219, IDYES, "Изоляция DNS не проверена");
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
    fs::write("drop-next", []).unwrap();
    act(218, IDYES, UNCLEAR);
    assert!(Path::new("dropped").exists());
    shot(27);
    review("Политика DNS · отозвана", 3);
    set(h, 108, "20");
    let before = fields(h).unwrap();
    act(219, 0, STALE);
    assert_eq!(fields(h).unwrap(), before);
    shot(26);
}
