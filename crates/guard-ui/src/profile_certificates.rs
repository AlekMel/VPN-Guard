// SPDX-License-Identifier: GPL-3.0-only
//! Local hints only. Never infer service approval from a certificate.
use super::super::pending;
use super::*;
use std::{cell::RefCell, fs::File, time::Instant};

pub(super) const TIMER: usize = 0x4345;
const CHANGED: &str = "EXE изменился или недоступен. Получите отпечатки заново.";
const BUSY: &str = "Проверка сертификатов не завершена. Повторите вручную.";
const CANCEL: &str = "Поля изменились или проверка отменена. Данные не подставлены.";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp(u64, [u8; 16], i64);
fn stamp(file: &File) -> Option<Stamp> {
    // SAFETY: user mode. Synchronous reads of fixed-size output buffers on a borrowed handle.
    unsafe {
        let h = file.as_raw_handle() as HANDLE;
        let mut id: FILE_ID_INFO = std::mem::zeroed();
        let mut info: FILE_BASIC_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                h,
                FileBasicInfo,
                (&raw mut info).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return None;
        }
        Some(Stamp(
            id.VolumeSerialNumber,
            id.FileId.Identifier,
            info.ChangeTime,
        ))
    }
}
#[derive(Clone)]
struct Entry {
    image: Image,
    stamp: Stamp,
}
impl Entry {
    fn current(&self) -> Option<File> {
        let file = probe::local(&self.image.path)?;
        (stamp(&file)? == self.stamp).then_some(file)
    }
}
type Entries = [Option<Entry>; 3];

#[derive(Default)]
struct State {
    automatic: Entries,
    job: Option<pending::Pending<[bool; 3]>>,
}
thread_local! {
    static STATE:RefCell<State>=RefCell::new(State::default());
}
pub(super) fn reset(h: HWND) {
    // SAFETY: user mode. Only remove the timer owned by this dialog.
    unsafe {
        KillTimer(h, TIMER);
    }
    STATE.set(State::default());
}

pub(super) fn edited(h: HWND, id: i32) {
    if !(100..106).contains(&id) {
        return;
    }
    let was_auto = STATE.with_borrow_mut(|s| {
        s.job = None;
        s.automatic[((id - 100) % 3) as usize].take().is_some()
    });
    if id <= 102 && was_auto {
        set(h, id + 3, "");
    }
}

pub(super) fn validate(i: usize, image: &Image) -> Result<()> {
    if image.publisher == image.sha256 {
        return Err("Нужен SHA-256 сертификата подписанта. Хеш EXE не подходит.");
    }
    // Local save and preview re-read the exact image even between timer ticks.
    // Service requests independently require matching saved file pins.
    if STATE.with_borrow(|s| s.automatic[i].as_ref().is_some_and(|e| &e.image != image)) {
        return Err(CHANGED);
    }
    Ok(())
}

pub(super) fn poll(h: HWND) {
    let result = STATE.with_borrow_mut(|s| {
        if s.automatic.iter().all(Option::is_none) {
            return None;
        }
        if s.job.is_none() {
            let entries = s.automatic.clone();
            s.job =
                pending::spawn(move || entries.map(|e| e.is_some_and(|e| e.current().is_none())));
            if s.job.is_none() {
                return Some(Err(()));
            }
        }
        pending::poll(&mut s.job, Instant::now())
    });
    if let Some(result) = result {
        let mut changed = false;
        for (i, bad) in result.unwrap_or([true; 3]).into_iter().enumerate() {
            if bad && STATE.with_borrow(|s| s.automatic[i].is_some()) {
                set(h, 103 + i as i32, "");
                changed = true;
            }
        }
        if changed {
            set(h, 302, CHANGED);
            restore_warning(h);
        }
    }
}

fn background<T: Send + 'static>(
    h: HWND,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let mut job = Some(pending::spawn(work).ok_or(BUSY)?);
    loop {
        if EDITED.get() || CLOSING.get() {
            return Err(CANCEL);
        }
        if let Some(reply) = pending::poll(&mut job, Instant::now()) {
            return reply.map_err(|_| BUSY)?;
        }
        if !super::super::pump(Some(h)) {
            return Err(CANCEL);
        }
    }
}

fn signed(file: &File, path: &str, i: usize) -> Result<[u8; 32]> {
    const ERRORS: [&str; 3] = [
        "Приложение. Подпись отсутствует или не подтверждена локально. Хеш EXE не подходит.",
        "Транспорт VPN. Подпись отсутствует или не подтверждена локально. Хеш EXE не подходит.",
        "Создатель TUN. Подпись отсутствует или не подтверждена локально. Хеш EXE не подходит.",
    ];
    probe::certificate(file, path).ok_or(ERRORS[i])
}

fn read(v: &Fields) -> Result<[Entry; 3]> {
    let one = |i: usize| -> Result<Entry> {
        let path = &v[i];
        if !guard_runtime::block_path(path) {
            return Err("На странице «Приложения» выберите три EXE из System32 или Program Files.");
        }
        // Keep the read-only, deny-write/delete handle open across WinTrust and image identification.
        let file = probe::local(path).ok_or(CHANGED)?;
        let stamp = stamp(&file).ok_or(CHANGED)?;
        let pin = signed(&file, path, i)?;
        let image = image(path, pin).ok_or(CHANGED)?;
        if image.volume != stamp.0
            || image.file != u128::from_le_bytes(stamp.1)
            || image.sha256 == pin
            || pin == [0; 32]
        {
            return Err(CHANGED);
        }
        Ok(Entry { stamp, image })
    };
    Ok([one(0)?, one(1)?, one(2)?])
}

pub(super) fn collect(h: HWND) -> Result<&'static str> {
    let v = fields(h)?;
    let inputs = v.clone();
    let entries = background(h, move || read(&inputs))?;
    apply(h, &v, entries, |msg| dialog(h, msg, true))
}

fn apply(
    h: HWND,
    v: &Fields,
    entries: [Entry; 3],
    confirm: impl FnOnce(&str) -> bool,
) -> Result<&'static str> {
    let mut msg = String::from(
        "SHA-256 сертификатов по локальной проверке Windows без проверки отзыва.\nСверьте с независимым источником.\n",
    );
    for (i, e) in entries.iter().enumerate() {
        let pin = e.image.publisher;
        if !v[i + 3].is_empty() && hash(&v[i + 3]) != Some(pin) {
            return Err([
                "Приложение. Отпечаток отличается. Сверьте сертификат вручную. Поля не заменены.",
                "Транспорт VPN. Отпечаток отличается. Сверьте сертификат вручную. Поля не заменены.",
                "Создатель TUN. Отпечаток отличается. Сверьте сертификат вручную. Поля не заменены.",
            ][i]);
        }
        msg.push_str(&format!(
            "\n{} • {}\n{}\n",
            LABELS[i],
            e.image.path,
            hex(&pin)
        ));
    }
    let complete = v[3..6].iter().all(|s| !s.is_empty());
    if !complete {
        msg.push_str(
            "\nЗаполнить только пустые поля сертификатов? Профиль не будет сохранён или утверждён.",
        );
        if !confirm(&msg) || EDITED.get() || CLOSING.get() {
            return Err(CANCEL);
        }
    }
    let verify = entries.clone();
    let (_held, saved) = background(h, move || {
        let held = verify
            .iter()
            .map(|e| e.current().ok_or(CHANGED))
            .collect::<Result<Vec<_>>>()?;
        Ok((held, if complete { load()? } else { None }))
    })?;
    if &fields(h)? != v {
        return Err(CANCEL);
    }
    if complete {
        // The local format records identity, not how a field was entered.
        // Match only the three EXE roles. Network fields are independent of this check.
        if let Some((stored, ids)) = saved {
            for (i, ((entry, path), id)) in entries.iter().zip(&stored).zip(ids.lines()).enumerate()
            {
                let image = &entry.image;
                if image.path.eq_ignore_ascii_case(path)
                    && !id.eq_ignore_ascii_case(&format!(
                        "{:016x}{:032x}{}",
                        image.volume,
                        image.file,
                        hex(&image.sha256)
                    ))
                {
                    const DIFFERENT: [&str; 3] = [
                        "Приложение. EXE изменился по сохранённому пути. Сертификат совпал. Сверьте файл вручную. Поля не изменены.",
                        "Транспорт VPN. EXE изменился по сохранённому пути. Сертификат совпал. Сверьте файл вручную. Поля не изменены.",
                        "Создатель TUN. EXE изменился по сохранённому пути. Сертификат совпал. Сверьте файл вручную. Поля не изменены.",
                    ];
                    return Err(DIFFERENT[i]);
                }
            }
            if stored[..6] == v[..6] {
                return Ok(
                    "Сейчас три EXE и отпечатки совпали с сохранёнными. Локальная сверка без проверки отзыва. Защита не проверялась.",
                );
            }
        }
        return Ok(
            "Сейчас отпечатки совпали с сертификатами выбранных EXE. Сохранённые данные отличаются или отсутствуют. Защита не проверялась.",
        );
    }
    // SAFETY: user mode. Window-owned timer, no callbacks or borrowed pointers.
    if unsafe { SetTimer(h, TIMER, 500, None) } == 0 {
        return Err(BUSY);
    }
    for (i, e) in entries.into_iter().enumerate() {
        if v[i + 3].is_empty() {
            set(h, 103 + i as i32, &hex(&e.image.publisher));
            STATE.with_borrow_mut(|s| s.automatic[i] = Some(e));
        }
    }
    Ok(
        "Заполнены пустые поля сертификатов. Проверьте значения перед сохранением. Решение не изменено.",
    )
}

#[test]
fn rejects_executable_hash_and_unsigned_fixture() {
    let path = std::env::current_exe().unwrap();
    let file = File::open(&path).unwrap();
    for i in 0..3 {
        assert!(
            signed(&file, path.to_str().unwrap(), i)
                .unwrap_err()
                .contains("Подпись отсутствует")
        );
    }
    let image = Image {
        path: String::new(),
        file: 1,
        volume: 2,
        sha256: [5; 32],
        publisher: [5; 32],
    };
    assert!(validate(0, &image).is_err());
}

#[test]
#[ignore = "local signed fixture and independent DER digest"]
fn embedded_certificate_control() {
    let path = std::env::var("VG_CERT_FIXTURE").unwrap();
    let expected = hash(&std::env::var("VG_CERT_DER_SHA256").unwrap()).unwrap();
    assert_ne!(
        guard_driver_api::sha256(&fs::read(&path).unwrap()),
        expected
    );
    assert_eq!(
        probe::certificate(&File::open(&path).unwrap(), &path),
        Some(expected)
    );
}

#[cfg(test)]
pub(super) fn exercise(h: HWND) {
    let temp = std::env::current_dir().unwrap();
    let entries: [Entry; 3] = std::array::from_fn(|i| {
        let p = temp.join(format!("role{i}.exe"));
        fs::write(&p, [i as u8; 32]).unwrap();
        let file = File::open(&p).unwrap();
        let stamp = stamp(&file).unwrap();
        let image = Image {
            path: p.to_str().unwrap().to_string(),
            volume: stamp.0,
            file: u128::from_le_bytes(stamp.1),
            sha256: [8; 32],
            publisher: [i as u8 + 1; 32],
        };
        set(h, 100 + i as i32, &image.path);
        set(h, 103 + i as i32, "");
        Entry { image, stamp }
    });
    let inputs = fields(h).unwrap();
    // SAFETY: user mode. Exercise the real preview button on excluded local fixture paths.
    unsafe {
        SendMessageW(GetDlgItem(h, 208), BM_CLICK, 0, 0);
        let mut buf = [0u16; 256];
        let n = GetDlgItemTextW(h, 302, buf.as_mut_ptr(), 256);
        assert!(String::from_utf16_lossy(&buf[..n as usize]).contains("три EXE"));
    }
    assert_eq!(fields(h).unwrap(), inputs);
    EDITED.set(false);
    assert_eq!(
        apply(h, &inputs, entries.clone(), |msg| {
            assert!(
                entries
                    .iter()
                    .all(|e| msg.contains(&hex(&e.image.publisher)))
            );
            false
        }),
        Err(CANCEL)
    );
    assert_eq!(fields(h).unwrap(), inputs);

    set(h, 104, &hex(&[9; 32]));
    let conflict = fields(h).unwrap();
    assert!(apply(h, &conflict, entries.clone(), |_| panic!("conflict")).is_err());
    assert_eq!(fields(h).unwrap(), conflict);
    set(h, 104, &hex(&[2; 32]));
    EDITED.set(false);
    let inputs = fields(h).unwrap();
    apply(h, &inputs, entries.clone(), |_| true).unwrap();
    let values = fields(h).unwrap();
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(values[i + 3], hex(&e.image.publisher));
    }
    assert_eq!(values[11..], inputs[11..]);
    set(h, 100, "other.exe");
    set(h, 101, "manual.exe");
    assert_eq!(fields(h).unwrap()[3], "");
    assert_eq!(fields(h).unwrap()[4], inputs[4]);
    fs::rename(&entries[2].image.path, temp.join("previous.exe")).unwrap();
    fs::write(&entries[2].image.path, [2; 32]).unwrap();
    let until = Instant::now() + std::time::Duration::from_secs(4);
    while !fields(h).unwrap()[5].is_empty() {
        assert!(Instant::now() < until, "file replacement");
        assert!(super::super::pump(Some(h)));
    }
    assert_eq!(fields(h).unwrap()[4], inputs[4]);
    for (i, e) in entries.iter().enumerate() {
        set(h, 100 + i as i32, &e.image.path);
    }
    EDITED.set(false);
    assert_eq!(
        apply(h, &fields(h).unwrap(), entries, |_| true),
        Err(CHANGED)
    );
    assert_eq!(fields(h).unwrap()[3], "");
    // A queued edit must interrupt the wait and retire even a late successful answer.
    EDITED.set(false);
    // SAFETY: user mode. Post only integer notification values to this private dialog.
    unsafe {
        assert_ne!(
            PostMessageW(h, WM_COMMAND, 100 | ((EN_CHANGE as usize) << 16), 0),
            0
        );
    }
    let (tx, rx) = std::sync::mpsc::channel();
    assert_eq!(
        background(h, move || {
            rx.recv_timeout(std::time::Duration::from_secs(2))
                .map_err(|_| BUSY)?;
            Ok(())
        }),
        Err(CANCEL)
    );
    tx.send(()).unwrap();
}
