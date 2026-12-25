// SPDX-License-Identifier: GPL-3.0-only
//! Read-only UI hints. A session, both lists and their Watch live for one selection.
use super::*;
use guard_runtime::adapter_hints::{Candidate, Kind, Picker, Problem};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

pub(super) const TIMER: usize = 0x4144;
const STALE: &str = "Сеть изменилась или проверка недоступна. Найдите адаптеры заново.";
const EMPTY: &str = "Выберите физический адаптер и TUN из списков.";
type Pair = (u128, u128);
struct DisplayRow {
    label: String,
    guid: u128,
    kind: Kind,
    problem: Option<Problem>,
}
struct Session {
    rows: Vec<DisplayRow>,
    request: Sender<(usize, usize)>,
    reply: Receiver<Pair>,
}
thread_local! {static SESSION:std::cell::Cell<Option<Session>>=const{std::cell::Cell::new(None)};}

fn start() -> std::result::Result<Session, Error> {
    let (ready, rx) = mpsc::channel();
    let (request, commands) = mpsc::channel::<(usize, usize)>();
    let (result, reply) = mpsc::channel();
    // The worker alone owns Watch, including its potentially slow cancellation.
    // Dropping the dialog's sender terminates this particular generation.
    let _worker = super::super::pending::spawn(move || {
        let mut picker = Picker::start().ok()?;
        let rows = picker.refresh().ok()?;
        ready
            .send(
                rows.iter()
                    .map(|c| DisplayRow {
                        label: label(c),
                        guid: c.guid(),
                        kind: c.kind(),
                        problem: c.problem(),
                    })
                    .collect::<Vec<_>>(),
            )
            .ok()?;
        loop {
            match commands.recv_timeout(Duration::from_millis(500)) {
                Ok((a, b)) => {
                    let pair = picker.choose(rows.get(a)?, rows.get(b)?).ok()?;
                    return result.send(pair).ok();
                }
                Err(mpsc::RecvTimeoutError::Timeout) if picker.current() => {}
                _ => return None,
            }
        }
    })
    .ok_or(Error::Unavailable)?;
    let rows = rx
        .recv_timeout(Duration::from_secs(4))
        .map_err(|_| Error::Unavailable)?;
    Ok(Session {
        rows,
        request,
        reply,
    })
}

pub(super) fn reset(h: HWND) {
    SESSION.set(None);
    // SAFETY: user mode. Synchronous messages to the two child controls only.
    unsafe {
        KillTimer(h, TIMER);
        for id in [210, 211] {
            SendDlgItemMessageW(h, id, CB_RESETCONTENT, 0, 0);
        }
    }
}
pub(super) fn poll(h: HWND) {
    if let Some(session) = SESSION.take() {
        if matches!(session.reply.try_recv(), Err(mpsc::TryRecvError::Empty)) {
            SESSION.set(Some(session))
        } else {
            reset(h);
            set(h, 302, STALE);
            restore_warning(h);
        }
    }
}

fn add(h: HWND, id: i32, text: &str, index: usize) -> Result<()> {
    // SAFETY: user mode. Unsorted native dropdown copies UTF-16 on insertion.
    unsafe {
        let pos = SendDlgItemMessageW(h, id, CB_ADDSTRING, 0, w(text).as_ptr() as isize);
        if pos < 0 || SendDlgItemMessageW(h, id, CB_SETITEMDATA, pos as usize, index as isize) < 0 {
            return Err(STALE);
        }
    }
    Ok(())
}
fn selected(h: HWND, id: i32) -> Result<usize> {
    // SAFETY: user mode. Only integer indices are stored, never pointers.
    unsafe {
        let n = SendDlgItemMessageW(h, id, CB_GETCURSEL, 0, 0);
        if n < 0 {
            return Err(EMPTY);
        }
        usize::try_from(SendDlgItemMessageW(h, id, CB_GETITEMDATA, n as usize, 0))
            .map_err(|_| EMPTY)
    }
}
fn reason(p: Problem) -> &'static str {
    match p {
        Problem::DuplicateName => "совпадают имена",
        Problem::DuplicateIdentity => "совпадают идентификаторы",
        Problem::MissingName => "недопустимое имя",
        Problem::NotUp => "нет подключения",
        Problem::NoFamily => "нет адреса",
        _ => "нет данных",
    }
}
fn label(c: &Candidate) -> String {
    let ip = match (c.ipv4(), c.ipv6()) {
        (true, true) => "IPv4/6",
        (true, false) => "IPv4",
        (false, true) => "IPv6",
        _ => "—",
    };
    format!(
        "#{} · {} · тип {} · {}",
        c.index(),
        ip,
        c.interface_type(),
        c.name()
    )
}
fn load(h: HWND) -> Result<&'static str> {
    reset(h);
    let s = exchange(h, false, start).map_err(|_| STALE)?;
    show(h, s)
}
fn show(h: HWND, s: Session) -> Result<&'static str> {
    let mut counts = [0; 2];
    let mut excluded = None;
    for (i, c) in s.rows.iter().enumerate() {
        if let Some(p) = c.problem {
            excluded.get_or_insert(reason(p));
            continue;
        }
        let k = usize::from(c.kind == Kind::Tun);
        add(h, 210 + k as i32, &c.label, i)?;
        counts[k] += 1;
    }
    if counts.contains(&0) {
        reset(h);
        return Err(match excluded {
            Some("совпадают имена") => "Совпадают имена адаптеров. Пара недоступна.",
            Some("совпадают идентификаторы") => {
                "Совпадают идентификаторы. Пара недоступна."
            }
            _ if counts[1] == 0 => "Нет доступного TUN. Проверьте подключение, имя и адрес.",
            _ => "Нет доступного физического адаптера. Проверьте подключение, имя и адрес.",
        });
    }
    // SAFETY: user mode. Dialog-owned integer timer, no callback.
    if unsafe { SetTimer(h, TIMER, 500, None) } == 0 {
        reset(h);
        return Err(STALE);
    }
    SESSION.set(Some(s));
    Ok(if excluded.is_some() {
        "Доступны только уникальные активные адаптеры с адресом. Выберите пару."
    } else {
        EMPTY
    })
}
fn apply(h: HWND, confirm: impl FnOnce(&str) -> bool) -> Result<&'static str> {
    let before = fields(h)?;
    let (a, b) = (selected(h, 210)?, selected(h, 211)?);
    let s = SESSION.take().ok_or(STALE)?;
    let x = s.rows.get(a).ok_or(STALE)?;
    let y = s.rows.get(b).ok_or(STALE)?;
    let expected = (x.guid, y.guid);
    if !confirm(&format!(
        "Физический адаптер\n{}\n{}\n\nКандидат TUN\n{}\n{}\n\nЗаменить оба GUID в форме? Владение TUN и защита не подтверждены.",
        x.label,
        display_guid(expected.0),
        y.label,
        display_guid(expected.1)
    )) {
        return Ok("Выбор отменён. GUID не изменены.");
    }
    let pair = exchange(h, false, move || {
        s.request.send((a, b)).map_err(|_| Error::Unavailable)?;
        s.reply
            .recv_timeout(Duration::from_secs(4))
            .map_err(|_| Error::Unavailable)
    })
    .map_err(|_| STALE)?;
    if pair != expected || fields(h)? != before || selected(h, 210)? != a || selected(h, 211)? != b
    {
        return Err(STALE);
    }
    set(h, 109, &display_guid(pair.0));
    set(h, 110, &display_guid(pair.1));
    Ok("GUID вставлены в форму. Решение службы не изменено.")
}
pub(super) fn run(h: HWND, id: i32) -> Result<&'static str> {
    if id == 209 {
        let r = load(h);
        if r.is_err() {
            reset(h)
        }
        return r;
    }
    let r = apply(h, |m| dialog(h, m, true));
    if let Some(s) = SESSION.take() {
        SESSION.set(Some(s))
    } else {
        reset(h)
    }
    r
}
#[cfg(test)]
pub(super) fn fixture(h: HWND) {
    let old = fields(h).unwrap();
    let pair = (
        0x11112222333344445555666677778888,
        0xaaaabbbbccccddddeeeeffff11112222,
    );
    let load_pair = |tun: bool| {
        reset(h);
        let (request, commands) = mpsc::channel();
        let (result, reply) = mpsc::channel();
        let mut rows = vec![DisplayRow {
            label: "#3 · IPv4/6 · тип 71 · Домашний Wi-Fi".into(),
            guid: pair.0,
            kind: Kind::Physical,
            problem: None,
        }];
        if tun {
            rows.push(DisplayRow {
                label: "#7 · IPv4 · тип 53 · Пример TUN".into(),
                guid: pair.1,
                kind: Kind::Tun,
                problem: None,
            })
        }
        let shown = show(
            h,
            Session {
                rows,
                request,
                reply,
            },
        );
        if !tun {
            assert!(shown.unwrap_err().contains("TUN"));
        } else {
            shown.unwrap();
            for id in [210, 211] {
                assert!(selected(h, id).is_err());
                // SAFETY: user mode. Select only our synthetic native list items.
                unsafe {
                    SendDlgItemMessageW(h, id, CB_SETCURSEL, 0, 0);
                }
            }
        }
        EDITED.set(false);
        (commands, result)
    };
    drop(load_pair(false));
    let (rx, _result) = load_pair(true);
    assert!(apply(h, |_| false).unwrap().contains("отменён"));
    assert!(rx.try_recv().is_err());
    assert_eq!(fields(h).unwrap(), old);
    drop(load_pair(true));
    assert_eq!(apply(h, |_| true), Err(STALE));
    assert_eq!(fields(h).unwrap(), old);
    if std::env::var("VG_ADAPTER_PHASES").as_deref() == Ok("1") {
        // A displayed list loses its worker before the question is opened.
        drop(load_pair(true));
        poll(h);
        assert!(selected(h, 210).is_err() && selected(h, 211).is_err());
        assert_eq!(fields(h).unwrap(), old);
        eprintln!("adapter: expired list removed by poll");

        // One wrong member invalidates both fields.
        let (rx, result) = load_pair(true);
        result.send((pair.0, pair.1 ^ 1)).unwrap();
        assert_eq!(apply(h, |_| true), Err(STALE));
        assert_eq!(rx.try_recv().unwrap(), (0, 1));
        assert_eq!(fields(h).unwrap(), old);
        eprintln!("adapter: mismatched second GUID rejected");

        // Keep both ends live, but withhold the reply through the real receive deadline.
        let (rx, late) = load_pair(true);
        let start = std::time::Instant::now();
        assert_eq!(apply(h, |_| true), Err(STALE));
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_secs(4) && elapsed < super::super::pending::MAX_AGE);
        assert_eq!(rx.try_recv().unwrap(), (0, 1));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
        assert_eq!(fields(h).unwrap(), old);
        let (_next, _held) = load_pair(true);
        assert!(late.send(pair).is_err());
        poll(h);
        assert_eq!(selected(h, 210), Ok(0));
        assert_eq!(selected(h, 211), Ok(1));
        assert_eq!(fields(h).unwrap(), old);
        eprintln!("adapter: no reply {elapsed:?}, one request, late reply isolated");
    }
    let (rx, result) = load_pair(true);
    let worker = std::thread::spawn(move || {
        assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), (0, 1));
        result.send(pair).unwrap();
    });
    apply(h, |m| m.contains("Пример TUN")).unwrap();
    worker.join().unwrap();
    assert_eq!(fields(h).unwrap()[9], display_guid(pair.0));
    assert_eq!(fields(h).unwrap()[10], display_guid(pair.1));
    set(h, 109, &old[9]);
    set(h, 110, &old[10]);
    set(
        h,
        302,
        "Пример выбора. Имена вымышлены. GUID можно ввести вручную.",
    );
}
