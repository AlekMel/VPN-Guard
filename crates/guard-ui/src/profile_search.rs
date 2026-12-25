// SPDX-License-Identifier: GPL-3.0-only
//! Read-only discovery. Only insert reviewed hints into blank, unsaved fields.
use super::*;
use guard_runtime::discovery::{self, Kind, Report};

fn choose_dir(h: HWND) -> Result<Option<String>> {
    use std::ffi::c_void;
    use windows_sys::Win32::UI::Shell::{BIF_NONEWFOLDERBUTTON, BIF_RETURNONLYFSDIRS};
    // windows-sys 0.52 gates BROWSEINFOW on an unavailable Shell_Common feature.
    #[repr(C)]
    struct Browse {
        owner: HWND,
        root: *const c_void,
        name: *mut u16,
        title: *const u16,
        flags: u32,
        callback: usize,
        param: isize,
        image: i32,
    }
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHBrowseForFolderW(info: *const Browse) -> *mut c_void;
        fn SHGetPathFromIDListW(item: *const c_void, path: *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(item: *mut c_void);
    }
    let mut name = [0u16; 260];
    let mut path = [0u16; 260];
    let title = w("Выберите локальную папку v2rayN. Личные профили не проверяются.");
    // SAFETY: user mode. Classic synchronous picker, no stored callback.
    // The title and MAX_PATH buffers outlive both calls. Free the PIDL once.
    unsafe {
        let info = Browse {
            owner: h,
            name: name.as_mut_ptr(),
            title: title.as_ptr(),
            flags: windows_sys::Win32::UI::Shell::BIF_EDITBOX
                | BIF_RETURNONLYFSDIRS
                | BIF_NONEWFOLDERBUTTON,
            ..std::mem::zeroed()
        };
        let item = SHBrowseForFolderW(&info);
        if item.is_null() {
            return Ok(None);
        }
        let ok = SHGetPathFromIDListW(item, path.as_mut_ptr());
        CoTaskMemFree(item.cast());
        if ok == 0 {
            return Err("Выберите обычную локальную папку.");
        }
    }
    let n = path.iter().position(|v| *v == 0).ok_or(INVALID)?;
    Ok(Some(String::from_utf16(&path[..n]).map_err(|_| INVALID)?))
}

fn proposal(r: &Report, v: &Fields) -> Option<(String, String)> {
    let c = r.transport()?;
    let peer = c.peer?.to_string();
    if (!v[1].is_empty() && !v[1].eq_ignore_ascii_case(&c.path))
        || (!v[6].is_empty() && v[6] != peer)
        || (!v[1].is_empty() && !v[6].is_empty())
        || v[0].eq_ignore_ascii_case(&c.path)
    {
        return None;
    }
    Some((c.path.clone(), peer))
}

fn describe(report: &Report) -> String {
    use std::fmt::Write;
    let mut text = String::from("Поиск компонентов VPN\n");
    for (k, name) in [
        (Kind::Controller, "v2rayN"),
        (Kind::Xray, "Xray"),
        (Kind::SingBox, "sing-box"),
    ] {
        let n = report.observed.iter().filter(|x| **x == k).count();
        if n > 0 {
            let _ = writeln!(text, "{name} · найдено процессов по имени — {n}");
        }
    }
    if report.components.is_empty() && !report.observed.is_empty() {
        text.push_str(
            "\nФайлы процессов не проверены. Закройте это сообщение и нажмите «Папка…» рядом с «Найти VPN». Выберите локальную папку установки с v2rayN.exe. Личные каталоги, ссылки и сетевые пути исключены.\n",
        );
    } else if report.components.is_empty() {
        text.push_str("\nВ доступных папках компонентов нет. Выберите папку установки v2rayN.\n")
    }
    if report.incomplete {
        text.push_str("\nЧасть источников недоступна или исключена. Автозаполнение отключено.\n")
    }
    if report.ambiguous() {
        text.push_str("\nНайдено несколько вариантов. Сверьте пути и выберите EXE вручную.\n")
    }
    for c in report.components.iter().take(6) {
        let role = match c.kind {
            Kind::Controller => "Оболочка",
            Kind::Xray => "Xray",
            Kind::SingBox => "sing-box",
        };
        let signed = if c.signature {
            "Подпись проверена по кэшу"
        } else {
            "Подпись не подтверждена"
        };
        let _ = writeln!(
            text,
            "\n{role} · процессов {} · {signed}\n{}",
            c.instances, c.path
        );
        if !guard_runtime::block_path(&c.path) {
            text.push_str("Путь не поддерживается профилем.\n")
        }
    }
    if report.components.len() > 6 {
        text.push_str("Показаны первые шесть путей.\n")
    }
    text.push_str("\nНайденный EXE не подтверждает создание TUN. Издатель, назначение TCP и защита требуют отдельной проверки.");
    text
}

fn automatic(h: HWND) -> Result<&'static str> {
    let dir = None;
    let before = fields(h)?;
    let scan =
        |dir: Option<String>| exchange(h, false, move || Ok(discovery::discover(dir.as_deref())));
    let report = scan(dir.clone())?;
    let text = describe(&report);
    let Some((path, peer)) = proposal(&report, &before) else {
        dialog(h, &text, false);
        return Ok(
            "Поля не изменены. Нажмите «Папка…» для поиска в каталоге установки или выберите EXE вручную.",
        );
    };
    if !dialog(
        h,
        &format!(
            "{text}\n\nНаблюдаемое соединение Xray\n{path}\n{peer}\n\nВставить данные в пустые поля без сохранения и утверждения?"
        ),
        true,
    ) {
        return Ok("Поля не изменены.");
    }
    let now = scan(dir)?;
    if fields(h)? != before
        || now.transport() != report.transport()
        || proposal(&now, &before) != Some((path.clone(), peer.clone()))
    {
        return Err("Данные изменились. Запустите поиск ещё раз.");
    }
    if before[1].is_empty() {
        set(h, 101, &path)
    }
    if before[6].is_empty() {
        set(h, 106, &peer)
    }
    Ok(
        "Проверьте транспорт и узел в разделе «Сеть и DNS». Данные не сохранены. Защита не подтверждена.",
    )
}

#[test]
fn discovery_never_overwrites_or_calls_a_controller_a_tunnel() {
    let mut r = Report::default();
    let mut fields = Fields::default();
    let path = r"C:\Program Files\v2rayN\bin\Xray\xray.exe".to_owned();
    r.components.push(discovery::Component {
        path: path.clone(),
        kind: Kind::Controller,
        sources: vec![],
        instances: 1,
        signature: true,
        snapshot: Some([1; 32]),
        peer: Some("192.0.2.1:443".parse().unwrap()),
    });
    assert!(proposal(&r, &fields).is_none());
    r.components[0].kind = Kind::Xray;
    assert_eq!(proposal(&r, &fields), Some((path, "192.0.2.1:443".into())));
    fields[6] = "192.0.2.2:443".into();
    assert!(proposal(&r, &fields).is_none());
    fields[6].clear();
    fields[1] = "previous.exe".into();
    assert!(proposal(&r, &fields).is_none());
    r.incomplete = true;
    assert!(describe(&r).contains("отключено"));
    assert!(!describe(&r).contains("Защита активна"));
}

#[test]
fn excluded_installation_shows_how_to_select_without_inventing_a_path() {
    let r = Report {
        observed: vec![Kind::Controller, Kind::Xray, Kind::SingBox],
        incomplete: true,
        ..Report::default()
    };
    let msg = describe(&r);
    for token in [
        "v2rayN",
        "Xray",
        "sing-box",
        "«Папка…»",
        "по имени",
        "не проверены",
        "отключено",
    ] {
        assert!(msg.contains(token));
    }
    assert!(!msg.contains("Подпись проверена"));
    assert!(proposal(&r, &Fields::default()).is_none());
}

#[test]
fn separate_build_and_signature() {
    let bad = summary(Ok(vg_core_build::Finding::Unknown), false, None);
    assert!(!bad.1 && bad.0.contains("Ошибка"));
    let unsigned = summary(Ok(vg_core_build::Finding::Unknown), false, Some(false));
    assert!(unsigned.1 && unsigned.0.contains("неизвестна") && unsigned.0.contains("отсутствует"));
    let failed = summary(Err(vg_core_build::Error::Changed), false, Some(true));
    assert!(!failed.1 && !failed.0.contains("неизвестна") && failed.0.contains("не подтверждена"));
}

thread_local! {
    static SEARCH: std::cell::Cell<Option<i32>> = const {std::cell::Cell::new(None)};
}
pub(super) fn active() -> bool {
    SEARCH.get().is_some()
}
pub(super) fn defer(id: i32) {
    SEARCH.set(Some(id));
}

pub(super) fn search(h: HWND, action: i32) -> Result<&'static str> {
    SEARCH.set(Some(0));
    let result = if action == 208 {
        certificates::collect(h)
    } else if action == 154 {
        folder_search(h)
    } else {
        automatic(h)
    };
    if let Some(id @ (150..=154 | 208)) = SEARCH.take().filter(|_| !CLOSING.get()) {
        // SAFETY: user mode. Queue a plain control ID for this still-live modal
        // dialog. No worker holds HWND or posts a completion to another window.
        unsafe {
            PostMessageW(h, WM_COMMAND, id as usize, 0);
        }
    }
    result
}

// Check the PE certificate directory independently of the WinTrust verdict.
// A non-empty directory alone does not establish a valid signature.
pub(super) fn certificate(file: &fs::File) -> Option<bool> {
    use std::os::windows::fs::FileExt;
    let read =
        |offset, buf: &mut [u8]| (file.seek_read(buf, offset).ok()? == buf.len()).then_some(());
    let mut dos = [0; 64];
    read(0, &mut dos)?;
    if &dos[..2] != b"MZ" {
        return None;
    }
    let mut pe = [0; 176];
    let start = u32::from_le_bytes(dos[60..].try_into().ok()?) as u64;
    read(start, &mut pe)?;
    if &pe[..4] != b"PE\0\0" {
        return None;
    }
    let offset = match u16::from_le_bytes([pe[24], pe[25]]) {
        0x20b => 112,
        0x10b => 96,
        _ => return None,
    };
    if (u16::from_le_bytes([pe[20], pe[21]]) as usize) < offset + 40 {
        return None;
    }
    let word = |i: usize| u32::from_le_bytes(pe[i..i + 4].try_into().unwrap()) as u64;
    if word(24 + offset - 4) < 5 {
        return None;
    }
    match (word(24 + offset + 32), word(24 + offset + 36)) {
        (0, 0) => Some(false),
        (a, n) if a > 0 && n >= 8 && a + n <= file.metadata().ok()?.len() => Some(true),
        _ => None,
    }
}

fn summary(
    finding: std::result::Result<vg_core_build::Finding, vg_core_build::Error>,
    signed: bool,
    embedded: Option<bool>,
) -> (String, bool) {
    use vg_core_build::{Finding, Version};
    let signature = match embedded {
        None => "Ошибка чтения заголовка PE. Подпись неизвестна.",
        Some(false) => "Встроенная подпись отсутствует.",
        Some(true) if signed => "Подпись проверена по локальному кэшу.",
        Some(true) => "Подпись не подтверждена.",
    };
    let valid = finding.is_ok() && embedded.is_some();
    let msg = match finding {
        Ok(Finding::Known(b)) => {
            let ver = match b.version {
                Some(Version::ReleaseTag(v)) => format!("{v} (тег выпуска)"),
                Some(Version::GoModule(v)) => format!("{v} (модуль Go)"),
                None => "версия неизвестна".into(),
            };
            format!(
                "Совпадение по размеру и SHA-256 · {} {ver}\n{}",
                b.name,
                b.sources.join("\n")
            )
        }
        Ok(Finding::Unknown) if valid => "Версия неизвестна. Совпадений в каталоге нет.".into(),
        _ => "Ошибка сверки файла. Версия не определена.".into(),
    };
    (format!("{msg}\n{signature}"), valid)
}

// Obtain actual casing (bin\xray vs bin\Xray) only from the locked file.
// Reject aliases and different spellings. inspect still checks exact equality.
fn spelling(file: &fs::File, requested: &str) -> Option<String> {
    let mut buf = [0u16; 1024];
    // SAFETY: user mode. Synchronous query on a borrowed file and local UTF-16 buffer.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle() as HANDLE,
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_DOS,
        )
    } as usize;
    let full = String::from_utf16(buf.get(..n)?).ok()?;
    let actual = full.strip_prefix(r"\\?\")?;
    actual
        .eq_ignore_ascii_case(requested)
        .then(|| actual.to_owned())
}

#[test]
#[ignore = "explicit audited, non-executed Xray fixture"]
fn audited_unsigned() {
    let path = std::env::var("VG_XRAY_FIXTURE").unwrap();
    let f = discovery::select_exe(&path).unwrap();
    let actual = spelling(&f.file, &path.to_ascii_uppercase()).unwrap();
    assert!(
        matches!(vg_core_build::inspect(actual.as_ref(),&f.file), Ok(vg_core_build::Finding::Known(b)) if b.name=="Xray")
    );
    assert_eq!(certificate(&f.file), Some(false));
    assert!(!f.signed);
    assert!(probe::certificate(&f.file, &actual).is_none());
}

fn folder_search(h: HWND) -> Result<&'static str> {
    let Some(dir) = choose_dir(h)? else {
        return Ok("Выбор папки отменён.");
    };
    let before = fields(h)?;
    let mut found = false;
    for (path, kind) in discovery::selected_names(&dir) {
        if kind == Kind::Controller {
            continue;
        }
        let p = path.clone();
        let checked = exchange(h, false, move || match discovery::select_exe(&p) {
            Ok(held) => {
                let Some(actual)=spelling(&held.file,&p) else {
                    return Ok(Some((p,"Ошибка сверки пути. Версия и подпись неизвестны.".into(),None)));
                };
                let result = vg_core_build::inspect(std::path::Path::new(&actual), &held.file);
                let mismatch=matches!(&result,Ok(vg_core_build::Finding::Known(b)) if (b.name=="Xray")!=(kind==Kind::Xray));
                let (msg, ok) = summary(result, held.signed, certificate(&held.file));
                if mismatch {return Ok(Some((actual,format!("{msg}\nИмя файла не соответствует образу. Вставка отменена."),None)))}
                Ok(Some((actual,msg, ok.then_some(held))))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Ok(Some((p,
                "Ошибка открытия файла. Версия и подпись неизвестны.".to_owned(),
                None,
            ))),
        })
        .map_err(|_| "Проверка прервана или превышено время ожидания. Повторите выбор папки.")?;
        let Some((path, msg, selection)) = checked else {
            continue;
        };
        found = true;
        let head = format!("{path}\n\n{msg}");
        let Some(_held) = selection else {
            dialog(h, &head, false);
            continue;
        };
        let (id, role) = if kind == Kind::Xray {
            (101, "Транспорт EXE")
        } else {
            (102, "Создатель TUN EXE")
        };
        let limit = if guard_runtime::block_path(&path) {
            ""
        } else {
            "Путь вне разрешённых каталогов профиля. "
        };
        let prompt = format!(
            "{head}\n\n{limit}Файл без подтверждённой подписи нельзя утвердить. Совпадение не доказывает доверие, роль или защиту VPN.\n\nВставить только путь в поле «{role}» черновика? Текущее значение поля будет заменено."
        );
        if dialog(h, &prompt, true) {
            if EDITED.get() || CLOSING.get() || fields(h)? != before {
                return Err("Выбор устарел. Повторите поиск.");
            }
            set(h, id, &path);
            return Ok(
                "Вставлен только путь. Черновик не сохранён. Роль и защита не подтверждены.",
            );
        }
    }
    Ok(if found {
        "Поля не изменены."
    } else {
        "Xray и sing-box не найдены. Выберите локальную папку установки вне личных каталогов."
    })
}
