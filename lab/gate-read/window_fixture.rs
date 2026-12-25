// SPDX-License-Identifier: GPL-3.0-only
// Only on the private overview test desktop.
use super::*;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, thread};

const APP_PATH: &str = r"C:\Program Files\VPN\app.exe";
const ORDINARY: &str = "Маршрут не подтверждает защиту.";
thread_local! {
    static STARTS:Cell<usize>=const{Cell::new(0)};
    static FOOTER:RefCell<(String,i32,i32)>=RefCell::new((String::new(),0,0));
}
pub(super) fn started() {
    STARTS.set(STARTS.get() + 1);
}
pub(super) fn drawn(dc: HDC, width: i32, s: &str) {
    let text = w(s);
    let mut size = SIZE { cx: 0, cy: 0 };
    // SAFETY: user mode. Canvas keeps its font selected and DC alive through
    // this synchronous query, and text has an extra null terminator.
    let ok =
        unsafe { GetTextExtentPoint32W(dc, text.as_ptr(), (text.len() - 1) as i32, &mut size) };
    FOOTER.replace((s.to_owned(), if ok == 0 { -1 } else { size.cx }, width));
}
fn click(h: HWND, id: usize) {
    // SAFETY: user mode. Direct messages to our own private window.
    unsafe {
        InvalidateRect(h, null(), 0);
        UpdateWindow(h);
        let pos = APP.with_borrow(|a| {
            let (r, _) = a.buttons.iter().find(|(_, i)| *i == id).unwrap();
            (((r.left + r.right) / 2) | (((r.top + r.bottom) / 2) << 16)) as isize
        });
        SendMessageW(h, WM_LBUTTONDOWN, 1, pos);
        SendMessageW(h, WM_LBUTTONUP, 0, pos);
    }
}
fn until(h: HWND, ready: impl Fn() -> bool) {
    let at = Instant::now();
    while !ready() {
        assert!(at.elapsed() < Duration::from_secs(5), "timer timeout");
        // SAFETY: user mode. Pump only this private window's messages.
        unsafe {
            let mut msg = zeroed();
            while PeekMessageW(&mut msg, h, 0, 0, PM_REMOVE) != 0 {
                DispatchMessageW(&msg);
            }
        }
        thread::sleep(Duration::from_millis(5));
    }
}
fn select(path: &str) {
    let (id, hash, _) = inspect(APP_PATH, false).unwrap();
    save(
        Draft {
            rules: vec![Rule {
                path: path.to_owned(),
                id,
                hash,
                mode: Mode::Vpn,
                hold: false,
            }],
            ..Draft::default()
        },
        "",
    )
    .unwrap();
}
fn paint(h: HWND, part: &str) {
    // SAFETY: our own window, no pointer escapes the call.
    unsafe {
        InvalidateRect(h, null(), 0);
        UpdateWindow(h);
    }
    FOOTER.with_borrow(|(text, px, limit)| {
        assert!(text.contains(part), "{text:?}, expected {part}");
        assert!(*px > 0 && px <= limit);
        eprintln!("{px}/{limit}: {text}");
    })
}
fn calls() -> u64 {
    fs::metadata("calls").map_or(0, |m| m.len())
}
fn begin(h: HWND, id: usize, kind: &str) {
    fs::write("select", kind).unwrap();
    click(h, id);
    APP.with_borrow(|a| {
        assert_eq!(a.page, 4);
        assert!(a.gate.requested && a.refresh.is_some() && a.gate.text().is_none());
    });
}
fn check(h: HWND, id: usize, kind: &str, part: &str, count: u64) {
    let n = STARTS.get();
    let before = calls();
    begin(h, id, kind);
    until(h, || {
        APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle())
    });
    assert_eq!(STARTS.get(), n + 1, "{kind}");
    assert_eq!(calls() - before, count, "{kind}");
    paint(h, part);
}
pub(super) fn run(h: HWND, capture: impl Fn(HWND, &str)) {
    for (i, name) in ["app.bin", "core.bin"].into_iter().enumerate() {
        let mut b = [0u8; 80];
        b[..2].copy_from_slice(b"MZ");
        b[60] = 64;
        b[64..66].copy_from_slice(b"PE");
        b[79] = i as u8;
        fs::write(name, b).unwrap();
    }
    // SAFETY: user mode. Only the ordinary 100ms UI timer on this HWND.
    unsafe {
        assert_ne!(SetTimer(h, 1, 100, None), 0);
    }

    click(h, 4);
    until(h, || APP.with_borrow(|a| a.refresh.is_none()));
    card(h, &capture, "clean", "Нет ответа службы");
    click(h, 6);
    until(h, || APP.with_borrow(|a| a.refresh.is_none()));
    capture(h, "service.bmp");
    assert!(APP.with_borrow(|a| {
        [40, 48]
            .iter()
            .all(|id| a.buttons.iter().any(|b| b.1 == *id))
    }));
    click(h, 0);
    tcp::seed();
    select(APP_PATH);
    fs::write("elevated-fixture", []).unwrap();
    let peer = Peer::start();

    let before = calls();
    fs::remove_file("elevated-fixture").unwrap();
    fs::write("preview", []).unwrap();
    card(h, &capture, "preview", "Предпросмотр");
    fs::remove_file("preview").unwrap();
    card(h, &capture, "standard", "администратора");
    assert_eq!(calls(), before);
    fs::write("elevated-fixture", []).unwrap();
    for (id, kind, part) in [
        (4, "multiple", "несколько подходящих"),
        (10, "process", "проверить процесс"),
        (10, "proof", "проверки VPN-туннеля"),
    ] {
        check(h, id, kind, part, 2);
        capture(h, &format!("{kind}.bmp"));
    }
    let at = Instant::now();
    until(h, || {
        FOOTER.with_borrow(|f| f.0.starts_with("Ответ устарел"))
    });
    eprintln!("expiry repaint {:?}", at.elapsed());
    paint(h, "Ответ устарел");
    capture(h, "expired.bmp");
    details(h, &capture);
    let other = r"C:\Program Files\VPN\other.exe";
    check(h, 10, "process", "проверить процесс", 2);
    select(other);
    assert!(APP.with_borrow(|a| a.gate.text().is_none()));
    paint(h, ORDINARY);
    select(APP_PATH);
    let n = STARTS.get();
    let before = calls();
    fs::write("foreign", []).unwrap();
    begin(h, 10, "foreign");
    until(h, || APP.with_borrow(|a| a.refresh.is_none()));
    assert!(APP.with_borrow(|a| a.intent == Err(Error::Access)
        && a.gate.idle()
        && a.gate.text().is_none()));
    assert_eq!((STARTS.get(), calls()), (n, before));
    paint(h, "Состояние запрета неизвестно");
    fs::remove_file("foreign").unwrap();
    for marker in ["changed", "session", "legacy", "late"] {
        fs::write(marker, []).unwrap();
        check(h, 10, marker, ORDINARY, 1);
        fs::remove_file(marker).unwrap();
        eprintln!("suppressed {marker}");
    }
    fs::write("wait-for-change", []).unwrap();
    let before = calls();
    begin(h, 10, "process");
    until(h, || Path::new("waiting").exists());
    select(other);
    fs::remove_file("wait-for-change").unwrap();
    until(h, || calls() == before + 2);
    let at = Instant::now();
    until(h, || at.elapsed() > Duration::from_millis(300));
    paint(h, ORDINARY);
    assert!(APP.with_borrow(|a| a.gate.text().is_none() && a.gate.idle()));
    select(APP_PATH);
    check(h, 10, "proof", "проверки VPN-туннеля", 2);

    click(h, 50);
    until(h, || {
        APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle())
    });
    assert!(APP.with_borrow(|a| matches!(a.gate.details, Some(gate_view::Details::Past(..)))));
    key(h, 27);
    tcp::switch_profile();
    card(h, &capture, "profile-change", "Нет свежего ответа");
    tcp::seed();
    click(h, 50);
    until(h, || {
        APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle())
    });
    assert!(APP.with_borrow(|a| matches!(a.gate.details, Some(gate_view::Details::Past(..)))));
    key(h, 27);
    until(h, || APP.with_borrow(|a| a.refresh.is_none()));
    plan_reasons(h, &capture);
    drop(peer);
    card(h, &capture, "offline", "Нет ответа службы");
    click(h, 1);
    assert!(APP.with_borrow(|a| a.page == 1 && a.gate.text().is_none()));
    // SAFETY: user mode. Disarm the timer on this private HWND.
    unsafe {
        KillTimer(h, 1);
    }
    eprintln!("starts={} reads={}", STARTS.get(), calls());
}

fn key(h: HWND, vk: usize) {
    // SAFETY: user mode. Synchronous keyboard input on the private test HWND.
    unsafe {
        SendMessageW(h, WM_KEYDOWN, vk, 0);
        UpdateWindow(h);
    }
}
fn focused() -> Option<usize> {
    APP.with_borrow(|a| a.focus.and_then(|i| a.buttons.get(i)).map(|b| b.1))
}
fn details(h: HWND, capture: &impl Fn(HWND, &str)) {
    use gate_view::Details;
    use guard_runtime::GateReason;
    let idle = || APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle());
    for _ in 0..20 {
        if focused() == Some(50) {
            break;
        }
        key(h, 9);
    }
    assert_eq!(focused(), Some(50));
    fs::write("select", "proof").unwrap();
    let before = calls();
    key(h, 13);
    until(h, idle);
    assert_eq!(calls(), before + 2);
    let past = || {
        APP.with_borrow(|a|matches!(&a.gate.details,Some(Details::Past(GateReason::IndependentEvidenceMissing,t)) if t.len()==8) && a.gate.text().is_none())
    };
    assert!(past());
    let at = Instant::now();
    until(h, || at.elapsed() > Duration::from_millis(2200));
    assert!(past());
    assert_eq!(focused(), Some(51));
    capture(h, "details.bmp");
    assert_past_heading();
    key(h, 27);
    until(h, idle);
    assert_eq!(focused(), Some(50));
    assert!(APP.with_borrow(|a| a.gate.details.is_none()));
    paint(h, ORDINARY);
    capture(h, "back.bmp");
    fs::write("session", []).unwrap();
    key(h, 32);
    until(h, idle);
    assert!(APP.with_borrow(
        |a| matches!(a.gate.details, Some(Details::Missing)) && a.gate.text().is_none()
    ));
    capture(h, "missing.bmp");
    fs::remove_file("session").unwrap();
    key(h, 32);
    until(h, idle);
    assert_eq!(focused(), Some(50));
    for kind in ["multiple", "process"] {
        fs::write("select", kind).unwrap();
        click(h, 50);
        until(h, idle);
        assert!(APP.with_borrow(|a| matches!(a.gate.details, Some(Details::Past(..)))));
        capture(h, &format!("card-{kind}.bmp"));
        assert_past_heading();
        if kind == "multiple" {
            select(r"C:\Program Files\VPN\other.exe");
        } else {
            // SAFETY: synchronous focus loss notification on our private HWND.
            unsafe {
                SendMessageW(h, WM_KILLFOCUS, 0, 0);
            }
        }
        assert!(APP.with_borrow(|a| a.gate.details.is_none() && a.gate.text().is_none()));
        paint(
            h,
            if kind == "multiple" {
                ORDINARY
            } else {
                "Состояние запрета неизвестно"
            },
        );
        select(APP_PATH);
    }

    fs::write("wait-for-change", []).unwrap();
    let before = calls();
    click(h, 50);
    until(h, || Path::new("waiting").exists());
    select(r"C:\Program Files\VPN\other.exe");
    fs::remove_file("wait-for-change").unwrap();
    until(h, || calls() == before + 2);
    let at = Instant::now();
    until(h, || at.elapsed() > Duration::from_millis(300));
    assert!(
        APP.with_borrow(|a| a.gate.details.is_none() && a.gate.idle() && a.gate.text().is_none())
    );
    select(APP_PATH);
    if Path::new("waiting").exists() {
        fs::remove_file("waiting").unwrap();
    }
}

thread_local! { static TITLE:RefCell<String>=const{RefCell::new(String::new())}; }
fn assert_past_heading() {
    TITLE.with_borrow(|text| {
        assert_eq!(text.lines().next(), Some("VPN Guard не разрешил доступ через VPN"));
        assert!(!text.contains("CLIPPED"));
    });
}

pub(super) fn line(dc: HDC, width: i32, s: &str, y: i32) {
    drawn(dc, width, s);
    let valid = FOOTER.with_borrow(|(_, px, limit)| *px > 0 && px <= limit);
    TITLE.with_borrow_mut(|text| {
        if y == 252 {
            FOOTER.with_borrow(|(_, px, limit)| eprintln!("heading width={px}/{limit}"));
            text.clear();
        }
        if !valid {
            text.push_str("CLIPPED");
        }
        text.push_str(s);
        text.push('\n');
    });
}
fn card(h: HWND, capture: &impl Fn(HWND, &str), name: &str, needle: &str) {
    TITLE.replace(String::new());
    if APP.with_borrow(|a| a.page != 4) {
        click(h, 4);
        until(h, || {
            APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle())
        });
    }
    click(h, 50);
    until(h, || {
        APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle())
    });
    capture(h, &format!("{name}.bmp"));
    TITLE.with_borrow(|t| {
        let step = match name {
            "standard" => "Открыть от администратора",
            "preview" => "без предпросмотра",
            "profile-change" | "linked-changed" | "lost-confirmation" => "Только VPN",
            _ => "Проверить установку",
        };
        eprintln!("{name}: {t}");
        assert!(t.lines().next().unwrap().contains(needle) && t.contains(step));
        assert!(!t.contains("CLIPPED") && !t.contains("устарел") && !t.contains("истёк"));
    });
    assert!(APP.with_borrow(|a| a.gate.text().is_none()
        && !matches!(
            a.gate.details,
            Some(gate_view::Details::Past(..) | gate_view::Details::Expired)
        )));
    key(h, 27);
    until(h, || APP.with_borrow(|a| a.refresh.is_none()));
    assert_eq!(focused(), Some(50));
}

// Run after the injected legacy cases. inputs.rs builds the manual or
// bound record, then the server polls its own Gate before replying.
fn plan_reasons(h: HWND, capture: &impl Fn(HWND, &str)) {
    use guard_runtime::GateReason::*;
    let mark = |name: &str| fs::write(name, []).unwrap();
    let idle = || APP.with_borrow(|a| a.refresh.is_none() && a.gate.idle());
    mark("plan");
    mark("manual");
    for (name, reason, part) in [
        ("no-binding", NoManagedDns, "нет подтверждённой привязки"),
        (
            "no-observation",
            MissingTcpObservation,
            "Не хватило данных для проверки TCP",
        ),
        ("resolver", ResolverMismatch, "подтвердить совпадение DNS"),
    ] {
        if reason == MissingTcpObservation {
            fs::remove_file("manual").unwrap();
        }
        if reason == ResolverMismatch {
            mark("reading");
        }
        mark("install");
        mark("poll");
        check(h, 10, name, part, 2);
        if reason == NoManagedDns {
            until(h, || {
                FOOTER.with_borrow(|f| f.0.starts_with("Ответ устарел"))
            });
            paint(h, "Ответ устарел");
            capture(h, "binding-expired.bmp");
        }
        let before = calls();
        mark("install");
        mark("poll");
        click(h, 50);
        until(h, idle);
        capture(h, &format!("{name}.bmp"));
        assert_past_heading();
        assert_eq!(calls(), before + 2);
        assert!(APP.with_borrow(
            |a| matches!(&a.gate.details,Some(gate_view::Details::Past(r,_)) if *r==reason)
                && a.gate.text().is_none()
        ));
        TITLE.with_borrow(|s| {
            eprintln!("{name}: {s}");
            assert!(s.contains(part) && !s.contains("CLIPPED") && !s.contains("интернет"));
        });
        key(h, 27);
        until(h, idle);
    }
    assert!(Path::new("dns").exists());
    tcp::switch_profile();
    mark("install");
    mark("poll");
    card(h, capture, "linked-changed", "Нет свежего ответа");
    tcp::seed();
    // Refresh of a previously captured observation fails in inputs.py.
    // The bound session must disappear, not turn into a manual profile.
    mark("poll");
    card(h, capture, "lost-confirmation", "Нет свежего ответа");
    mark("install");
    mark("poll");
    click(h, 50);
    until(h, idle);
    assert!(APP.with_borrow(|a| matches!(
        a.gate.details,
        Some(gate_view::Details::Past(ResolverMismatch, _))
    )));
    key(h, 27);
    until(h, idle);
}
