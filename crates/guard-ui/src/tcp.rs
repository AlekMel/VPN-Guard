// SPDX-License-Identifier: GPL-3.0-only
//! One local form. Only the authenticated SCM channel can issue a decision.
use super::{bridge, dialog, w};
#[path = "profile_adapters.rs"]
mod adapters;
#[path = "profile_certificates.rs"]
mod certificates;
#[path = "profile_dns.rs"]
mod dns_page;
#[path = "profile_draft.rs"]
mod draft;
#[path = "receipt.rs"]
mod receipt;
#[path = "profile_search.rs"]
mod search;
use crate::{probe, setup, store};
use guard_runtime::{
    Error,
    approval::{Action, Decision, Image, Phase, Profile},
    change_profile, profile_status,
};
use std::{
    fs,
    io::{Read, Write},
    net::SocketAddr,
    os::windows::io::AsRawHandle,
};
use windows_sys::Win32::{
    Foundation::*, Graphics::Gdi::*, Storage::FileSystem::*,
    System::LibraryLoader::GetModuleHandleW, UI::WindowsAndMessaging::*,
};

type Result<T> = std::result::Result<T, &'static str>;
const LABELS: [&str; 13] = [
    "Приложение EXE",
    "Транспорт EXE",
    "Создатель TUN EXE",
    "Сертификат приложения",
    "Сертификат транспорта",
    "Сертификат создателя",
    "TCP • IP:порт",
    "Номер правила",
    "Профиль DNS",
    "GUID физического адаптера",
    "GUID адаптера TUN",
    "SHA-256 драйвера TUN",
    "SHA-256 профиля DNS",
];
type Fields = [String; 13];
const STORAGE: &str =
    "Не удалось прочитать или сохранить tcp-profile.txt. Проверьте папку профиля.";
const INVALID: &str = "Неверный формат профиля. Проверьте поля и различие приложения и транспорта.";
const LIMIT: &str = "Решение не открывает VPN, не подтверждает защиту и не снимает запрет WFP.";
fn hex(b: &[u8]) -> String {
    b.iter().map(|n| format!("{n:02x}")).collect()
}
fn hash(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut v = [0; 32];
    for (i, n) in v.iter_mut().enumerate() {
        *n = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?
    }
    (v != [0; 32]).then_some(v)
}
// Reversible conversion between canonical UUID text bytes and the layout
// used by InterfaceGuid, profile encoding and VG01 on Windows x64.
fn swap_guid_fields(mut bytes: [u8; 16]) -> [u8; 16] {
    bytes[..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    bytes
}
fn guid(s: &str) -> Option<u128> {
    if s.len() != 36
        || !s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    u128::from_str_radix(&s.replace('-', ""), 16)
        .ok()
        .filter(|n| *n != 0)
        .map(|n| u128::from_le_bytes(swap_guid_fields(n.to_be_bytes())))
}
fn image(path: &str, publisher: [u8; 32]) -> Option<Image> {
    if !guard_runtime::block_path(path) {
        return None;
    }
    let f = probe::local(path)?;
    let mut id = FILE_ID_INFO {
        VolumeSerialNumber: 0,
        FileId: FILE_ID_128 {
            Identifier: [0; 16],
        },
    };
    // SAFETY: user mode. f stays open for this synchronous query into a full FILE_ID_INFO.
    if unsafe {
        GetFileInformationByHandleEx(
            f.as_raw_handle() as isize,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.len() > 128 * 1024 * 1024 {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(meta.len() + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != meta.len() || !bytes.starts_with(b"MZ") {
        return None;
    }
    let offset = u32::from_le_bytes(bytes.get(60..64)?.try_into().ok()?) as usize;
    if bytes.get(offset..offset + 4)? != b"PE\0\0" {
        return None;
    }
    Some(Image {
        path: path.to_owned(),
        volume: id.VolumeSerialNumber,
        file: u128::from_le_bytes(id.FileId.Identifier),
        sha256: guard_driver_api::sha256(&bytes),
        publisher,
    })
}
fn parse(v: &Fields, user: [u8; 32]) -> Result<Profile> {
    let peer = v[6]
        .parse::<SocketAddr>()
        .ok()
        .filter(|a| {
            a.port() != 0 && !v[6].contains('%') && guard_config::endpoint_candidate(a.ip())
        })
        .ok_or("Укажите допустимый публичный IP:порт или [IPv6]:порт без URL, имени и ключей.")?;
    let number = |i: usize| {
        v[i].parse::<u64>()
            .ok()
            .filter(|n| *n > 0)
            .ok_or("Номера правила и профиля DNS — целые числа больше нуля.")
    };
    let physical = guid(&v[9]).ok_or("Проверьте GUID физического адаптера без скобок.")?;
    let tun = guid(&v[10])
        .filter(|n| *n != physical)
        .ok_or("GUID TUN должен отличаться от физического и быть без скобок.")?;
    let digest = |i: usize| {
        hash(&v[i]).ok_or("Каждый SHA-256 — 64 шестнадцатеричные цифры без пробелов, не все нули.")
    };
    let read = |i: usize| -> Result<Image> {
        let selected = image(&v[i], digest(i + 3)?).ok_or(
            [
                "Проверьте EXE приложения.",
                "Проверьте EXE транспорта.",
                "Проверьте EXE создателя TUN.",
            ][i],
        )?;
        certificates::validate(i, &selected)?;
        Ok(selected)
    };
    let p = Profile {
        user,
        peer,
        physical,
        tun,
        rule: number(7)?,
        dns_profile: number(8)?,
        driver: digest(11)?,
        dns: digest(12)?,
        app: read(0)?,
        carrier: read(1)?,
        creator: read(2)?,
    };
    p.fingerprint().map_err(|_| INVALID)?;
    Ok(p)
}
// Bind local edits to the exact reviewed files. This is not a service identity or a ticket.
fn pins(p: &Profile) -> String {
    [&p.app, &p.carrier, &p.creator]
        .map(|i| format!("{:016x}{:032x}{}", i.volume, i.file, hex(&i.sha256)))
        .join("\n")
}
fn directory() -> Result<std::path::PathBuf> {
    use std::os::windows::fs::MetadataExt;
    let dir = store::root().map_err(|_| STORAGE)?;
    if !dir.to_str().is_some_and(store::local_path)
        || dir
            .symlink_metadata()
            .map_err(|_| STORAGE)?
            .file_attributes()
            & FILE_ATTRIBUTE_REPARSE_POINT
            != 0
    {
        return Err(STORAGE);
    }
    Ok(dir)
}
fn load() -> Result<Option<(Fields, String)>> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = directory()?.join("tcp-profile.txt");
    let f = match fs::File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(file)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => return Err(STORAGE),
    };
    if f.metadata().map_err(|_| STORAGE)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(STORAGE);
    }
    let mut s = String::new();
    f.take(4097).read_to_string(&mut s).map_err(|_| STORAGE)?;
    if s.len() > 4096 || !s.is_ascii() || s.contains('\0') {
        return Err(STORAGE);
    }
    let mut rows = s.lines();
    if rows.next() != Some("VPN-GUARD-TCP-1") {
        return Err(STORAGE);
    }
    let v: Fields = rows
        .by_ref()
        .take(13)
        .map(str::to_owned)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| STORAGE)?;
    let ids = rows.collect::<Vec<_>>();
    if ids.len() != 3
        || ids
            .iter()
            .any(|id| id.len() != 112 || !id.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(STORAGE);
    }
    Ok(Some((v, ids.join("\n"))))
}
fn save(v: &Fields) -> Result<()> {
    // The placeholder is only for local structural checks. Never sent to SCM.
    let p = parse(v, [1; 32])?;
    load()?; // Do not silently overwrite damaged input.
    let dir = directory()?;
    let path = dir.join("tcp-profile.txt");
    let tmp = dir.join(format!("tcp-{}.tmp", std::process::id()));
    let mut f = fs::File::create_new(&tmp).map_err(|_| STORAGE)?;
    let result =
        writeln!(f, "VPN-GUARD-TCP-1\n{}\n{}", v.join("\n"), pins(&p)).and_then(|_| f.sync_all());
    drop(f);
    if result.and_then(|_| fs::rename(&tmp, path)).is_err() {
        let _ = fs::remove_file(tmp);
        return Err(STORAGE);
    }
    Ok(())
}

fn phase(value: Phase, confirmed: bool) -> &'static str {
    match (value, confirmed) {
        (Phase::Empty, _) => "Решения нет",
        (Phase::Draft, _) => "Черновик у службы. Требуется утверждение администратора",
        (Phase::Approved, true) => "Запись службы • утверждение для указанного ниже отпечатка",
        (Phase::Approved, false) => {
            "Запись службы • нет подтверждения сеанса. Для совпадающего профиля утвердите повторно"
        }
        (Phase::Revoked, _) => "Решение отозвано. Для утверждения передайте новый черновик",
    }
}
fn explain(e: Error) -> &'static str {
    match e {
        Error::Unsupported => {
            "Операция недоступна. Сверьте версии клиента и службы. Не повторяйте запись другим способом."
        }

        Error::Access => {
            "Нет доступа. Нужен журнал с одним правилом «Только VPN». Черновик передаёт владелец, утверждает администратор."
        }
        Error::Conflict => {
            "Решение или запуск службы изменились. Запросите статус и сверьте профиль заново."
        }
        Error::Unverified => {
            "Проверка EXE или подписи не пройдена. Сверьте файлы и SHA-256 сертификатов."
        }
        Error::Unavailable => {
            "Нет свежего ответа. Проверьте установку и версию службы. Статус решения неизвестен."
        }
        Error::Storage | Error::Rollback => {
            "Запись не подтверждена. Проверьте состояние службы. Не полагайтесь на прежнее решение."
        }
        _ => e.text(),
    }
}
fn display_guid(value: u128) -> String {
    let value = u128::from_be_bytes(swap_guid_fields(value.to_le_bytes()));
    let h = format!("{value:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
fn summary(p: &Profile) -> String {
    let mut s = format!(
        "TCP {}   •   правило {}   •   профиль DNS {}\nФизический адаптер {}\nTUN {}\nДрайвер {}\nDNS {}",
        p.peer,
        p.rule,
        p.dns_profile,
        display_guid(p.physical),
        display_guid(p.tun),
        hex(&p.driver),
        hex(&p.dns)
    );
    for (role, i) in [
        ("Приложение", &p.app),
        ("Транспорт", &p.carrier),
        ("Создатель TUN", &p.creator),
    ] {
        s.push_str(&format!(
            "\n\n{role}   •   {}\nТом {:016x}   •   ID {:032x}\nEXE {}\nСертификат {}",
            i.path,
            i.volume,
            i.file,
            hex(&i.sha256),
            hex(&i.publisher)
        ));
    }
    s
}
fn status(d: &Decision) -> String {
    format!(
        "{}\nРедакция {}   •   решение №{}\nВладелец {}\nОтпечаток профиля в службе {}",
        phase(d.phase, d.confirmed),
        d.revision,
        d.sequence,
        hex(&d.owner),
        hex(&d.fingerprint)
    )
}

fn machine() -> bool {
    bridge::target() == Ok(None)
}
fn may_approve(value: Phase, actual: [u8; 32], expected: [u8; 32]) -> bool {
    matches!(value, Phase::Draft | Phase::Approved) && actual == expected && actual != [0; 32]
}
fn saved_profile(h: HWND, owner: [u8; 32]) -> Result<Profile> {
    let v = fields(h)?;
    let result = super::pending::wait(
        move || {
            let p = parse(&v, owner)?;
            check_local(&v, &p)?;
            Ok(p)
        },
        || super::pump(Some(h)) && !EDITED.get() && !CLOSING.get(),
    );
    if EDITED.get() || CLOSING.get() {
        return Err("Поля изменились. Повторите проверку.");
    }
    result.ok_or("Не удалось проверить профиль. Повторите проверку.")?
}

// Only on an explicit diagnostic refresh. Compare both the selected draft
// identity and the saved TCP pins, including across both read-only replies.
pub(super) fn gate_note(revision: u64, rule: &store::Rule) -> Option<guard_runtime::GateNote> {
    let saved = load().ok()??;
    if !saved.0[0].eq_ignore_ascii_case(&rule.path) {
        return None;
    }
    let (id, hash, _) = probe::inspect(&rule.path, false)?;
    if id != rule.id || hash != rule.hash {
        return None;
    }
    let note = guard_runtime::gate_note(revision, &rule.path, |owner| {
        let p = parse(&saved.0, owner).ok()?;
        check_local(&saved.0, &p).ok()?;
        if hex(&p.app.sha256) != rule.hash {
            return None;
        }
        p.fingerprint().ok()
    })?;
    (load().ok()?? == saved).then_some(note)
}

fn check_local(v: &Fields, p: &Profile) -> Result<()> {
    let Some((saved, ids)) = load()? else {
        return Err("Сначала сохраните профиль локально.");
    };
    if &saved != v {
        return Err("Сначала сохраните эти поля локально.");
    }
    if pins(p) != ids {
        return Err(
            "EXE изменился. Сверьте файлы и издателей. Для новой версии сохраните профиль и передайте новый черновик.",
        );
    }
    Ok(())
}

fn fresh_decision<T: Eq>(before: &T, after: std::result::Result<T, Error>) -> Result<()> {
    if after.map_err(explain)? != *before {
        return Err(explain(Error::Conflict));
    }
    Ok(())
}

fn comparison(
    value: Phase,
    confirmed: bool,
    expected: [u8; 32],
    local: Result<[u8; 32]>,
) -> String {
    match local {
        Err(reason) => format!("Открытый профиль не подтверждён. {reason}"),
        Ok(actual) if expected != actual || actual == [0; 32] => format!(
            "Открытый профиль не подтверждён. Отпечаток клиента отличается от записи службы.\n{}",
            hex(&actual)
        ),
        Ok(_) if value == Phase::Approved && confirmed => {
            "Служба подтвердила этот профиль по решению администратора. TCP-соединение не проверено этим окном.".into()
        }
        Ok(_) => "Отпечатки совпали. Действующего подтверждения нет.".into(),
    }
}

// Modal Win32 dispatch can re-enter this callback. Only the UI thread
// touches HWNDs. Even a change back to the original text cancels a read.
thread_local! {
    static RUNNING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static EDITED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CLOSING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    // This UI thread also owns subsequent dialogs. Never retain HWNDs or profile data.
    // A previous process may have exited after sending a request. No durable
    // request ID exists. A status snapshot cannot attribute or cancel that write.
    static REVIEWED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static UNCERTAIN: std::cell::RefCell<Option<std::sync::Weak<()>>> = const { std::cell::RefCell::new(None) };
}
const UNKNOWN: &str =
    "Результат неизвестен. Не повторяйте команду. Нажмите «Статус службы» для проверки решения.";
const WAITING: &str =
    "Результат неизвестен. Запись могла продолжиться. Не повторяйте её. Проверьте «Статус службы».";

fn writing_now() -> bool {
    UNCERTAIN.with_borrow(|slot| slot.as_ref().is_some_and(|job| job.strong_count() != 0))
}
fn warning() -> Option<&'static str> {
    UNCERTAIN.with_borrow(|slot| {
        slot.as_ref().map(|job| {
            if job.strong_count() != 0 {
                WAITING
            } else {
                UNKNOWN
            }
        })
    })
}
fn restore_warning(h: HWND) {
    if warning().is_some() {
        set(h, 302, UNKNOWN);
    }
}

const CHECK_DRAFT: u32 = WM_APP + 74;
const READ_ON_OPEN: u32 = WM_APP + 73;
fn startup_read(h: HWND, read: impl FnOnce() -> Result<&'static str>) -> bool {
    if RUNNING.get() || REVIEWED.get() || warning().is_some() {
        return false;
    }
    command(h, 206, read)
}

fn startup_notice(h: HWND) {
    if !REVIEWED.get() {
        set(
            h,
            302,
            "Перед изменением статус проверяется автоматически. Если ответ потерялся, сначала сверьте «Статус службы».",
        );
    }
}

// Validate the exact decision again after the user has confirmed the change.
fn submit_checked<T: Send + Eq + 'static, R: Send + 'static>(
    h: HWND,
    reviewed: &T,
    read: impl FnOnce() -> std::result::Result<T, Error> + Send + 'static,
    write: impl FnOnce() -> std::result::Result<R, Error> + Send + 'static,
) -> Result<R> {
    fresh_decision(reviewed, Ok(exchange(h, false, read)?))?;
    exchange(h, true, write)
}

// Return true only when the modal owner should close after unwinding the command.
fn command(h: HWND, id: i32, run: impl FnOnce() -> Result<&'static str>) -> bool {
    let mutation = matches!(id, 203..=205 | 221);
    if let Some(message) = warning().filter(|_| mutation) {
        set(h, 302, message);
        return false;
    }
    let can_verify = id == 206 && !writing_now();
    RUNNING.set(true);
    CLOSING.set(false);
    EDITED.set(false);
    set(h, 302, "Проверка…");
    let result = run();
    RUNNING.set(false);
    if CLOSING.replace(false) {
        return true;
    }
    if result.is_ok() && can_verify {
        REVIEWED.set(true);
    }
    if result.is_ok() && (can_verify || mutation) {
        UNCERTAIN.set(None);
    }
    let text = result.unwrap_or_else(|e| e);
    if let Some(message) = warning().filter(|_| id != 207) {
        if id == 206 && result.is_err() {
            set(
                h,
                302,
                "Не удалось проверить решение. Результат неизвестен. Повторите «Статус службы».",
            );
        } else if matches!(id, 201 | 202) {
            set(
                h,
                302,
                &format!("{text} Результат команды неизвестен. Проверьте «Статус службы»."),
            );
        } else {
            set(h, 302, message);
        }
    } else {
        set(h, 302, text);
    }
    false
}

fn exchange<T: Send + 'static>(
    h: HWND,
    writing: bool,
    work: impl FnOnce() -> std::result::Result<T, Error> + Send + 'static,
) -> Result<T> {
    let start = std::time::Instant::now();
    let changed = || EDITED.get() || CLOSING.get();
    // A worker can outlive the window. Retain only its lifetime marker until
    // a verified status query starts after completion. No automatic replay.
    let marker = writing.then(|| std::sync::Arc::new(()));
    if let Some(ref job) = marker {
        UNCERTAIN.set(Some(std::sync::Arc::downgrade(job)));
    }
    let response = super::pending::wait(
        move || {
            let _lifetime = marker;
            work()
        },
        || {
            let alive = super::pump(Some(h));
            alive
                && !CLOSING.get()
                && (writing || !EDITED.get())
                && start.elapsed() < super::pending::MAX_AGE
        },
    );
    if writing
        && start.elapsed() < super::pending::MAX_AGE
        && matches!(
            response,
            Some(Err(Error::Invalid
                | Error::Access
                | Error::Conflict
                | Error::Unsupported
                | Error::Unverified))
        )
    {
        UNCERTAIN.set(None);
    }
    if changed() {
        return Err(if writing {
            "Поля изменились. Команда могла выполниться. Запросите статус заново."
        } else {
            "Поля изменились. Повторите проверку."
        });
    }
    if start.elapsed() >= super::pending::MAX_AGE {
        return Err("Ответ задержался. Результат неизвестен. Запросите статус заново.");
    }
    response
        .ok_or(explain(Error::Unavailable))?
        .map_err(explain)
}

const ARCHIVE_UNKNOWN: &str = "Исход архивации неизвестен. Нажмите «Архив журнала» для проверки. Не повторяйте команды профиля.";
const ARCHIVED: &str =
    "В архиве 1025 записей. Их исход неизвестен. Текущее решение проверьте через «Статус службы».";
const ARCHIVE_PROMPT: &str = "Журнал заполнен. Для 1025 команд неизвестно, выполнены ли они. Перенести все записи в защищённый архив и освободить место для новых команд?\n\nЭто можно сделать один раз. История по ID сохранится. Старые команды не будут отправлены повторно. Решение профиля не изменится. Для чтения архива нужна совместимая версия службы.";

fn archive(h: HWND) -> Result<&'static str> {
    use guard_runtime::profile_operations::{ArchiveState, archive_unknown, review_archive};
    if !setup::admin() {
        return Err("Откройте «Служба» → «Открыть от администратора».");
    }
    if writing_now() {
        return Err(WAITING);
    }
    // No implicit retry, even after a timeout. Every click starts with inspection.
    let d = exchange(h, false, profile_status)?;
    let reviewed = exchange(h, false, move || Ok(review_archive(&d)))?;
    let review = match reviewed {
        Ok(v) => v,
        Err(Error::Unsupported) => {
            return Err(
                "Архивация не поддерживается. Обновите службу и клиент вместе. Журнал не менялся.",
            );
        }
        Err(Error::Access) => return Err("Нет прав на архивирование журнала этого владельца."),
        Err(_) => {
            return Err("Журнал недоступен. Не удаляйте его. Проверьте службу и версию клиента.");
        }
    };
    match review.state() {
        ArchiveState::Available => {
            return Ok(
                "Для отзыва есть место. Архивация не требуется. Решение проверьте через «Статус службы».",
            );
        }
        ArchiveState::Archived => return Ok(ARCHIVED),
        ArchiveState::Exhausted => {
            return Err(
                "Лимит исчерпан. Архивировать нельзя. Сохраните журнал и обратитесь к администратору.",
            );
        }
        ArchiveState::Full => {}
    }
    if !dialog(h, ARCHIVE_PROMPT, true) || CLOSING.get() || EDITED.get() {
        return Ok("Архивация отменена. Запрос не отправлен.");
    }
    // This is independent of the pending profile operation. Do not clear its
    // warning or local handle, and never retry on losing the archive response.
    exchange(h, false, move || archive_unknown(review)).map_err(|e| {
        if e == explain(Error::Unsupported) {
            e
        } else {
            ARCHIVE_UNKNOWN
        }
    })?;
    Ok(ARCHIVED)
}

fn run(h: HWND, id: i32) -> Result<&'static str> {
    if matches!(id, 216..=218) && machine() && (warning().is_some() || receipt::load()?.is_some()) {
        return Err(
            "Проверьте результат прежней команды TCP через «Статус службы» перед изменением DNS.",
        );
    }
    if matches!(id, 215..=219) {
        return dns_page::run(h, id);
    }
    if matches!(id, 209 | 212) {
        return adapters::run(h, id);
    }
    if matches!(id, 153 | 154 | 208) {
        return search::search(h, id);
    }
    if id == 213 {
        return draft::switch(h);
    }
    if matches!(id, 203 | 204 | 221) && (draft::active() || draft::needed(&fields(h)?)) {
        return Err(
            "Неполный локальный черновик. Передача и утверждение недоступны. Откройте «Подробности».",
        );
    }
    if matches!(id, 201 | 202) {
        let v = fields(h)?;
        if draft::needed(&v) || (id == 202 && draft::active()) {
            return draft::review(h, &v, id == 201);
        }
    }
    if id == 201 {
        if draft::active() {
            if load()?.is_some() {
                return Err(
                    "Полный профиль сохранён отдельно. Чтобы изменить его, нажмите «Открыть профиль».",
                );
            }
            if !dialog(
                h,
                "Сохранить заполненную форму как полный локальный профиль? Черновик останется отдельно. Данные не будут отправлены службе.",
                true,
            ) || EDITED.get()
                || CLOSING.get()
            {
                return Ok("Сохранение отменено.");
            }
            draft::promote(h, &fields(h)?)?;
        } else {
            save(&fields(h)?)?;
        }
        draft::mode(h, false);
        return Ok(if machine() {
            "Сохранено на этом компьютере. Следующий шаг владельца — «Решение»."
        } else {
            "Сохранено только в предпросмотре. Решение службы не менялось."
        });
    }
    if id == 202 {
        let v = fields(h)?;
        let p = parse(&v, [1; 32])?;
        let local = check_local(&v, &p)
            .err()
            .unwrap_or("Поля и EXE совпадают с локальным файлом.");
        dialog(
            h,
            &format!(
                "{local}\nПодписи проверяет служба при утверждении.\n\n{}\n\n{LIMIT}",
                summary(&p)
            ),
            false,
        );
        return Ok("Просмотр завершён. Решение не изменено.");
    }
    if !machine() {
        return Err("Предпросмотр. Доступны только локальное сохранение и просмотр.");
    }
    if id == 207 {
        return archive(h);
    }
    if id == 204 && !setup::admin() {
        return Err("Откройте «Служба» → «Открыть от администратора».");
    }
    let pending = receipt::load();
    if id != 206 && pending?.is_some() {
        return Err(
            "Сначала проверьте прежнюю команду через «Статус службы». Новая команда не отправлена.",
        );
    }
    let d = exchange(h, false, profile_status)?;
    if id == 206 {
        let history = if let Ok(Some(op)) = pending {
            let outcome = exchange(h, false, move || {
                guard_runtime::profile_operations::operation_status(&d, op)
            });
            if EDITED.get() || CLOSING.get() {
                return Err("Проверка прервана. Запросите статус заново.");
            }
            Some((op, receipt::describe(op, outcome.ok())))
        } else {
            None
        };
        let local = saved_profile(h, d.owner).and_then(|p| p.fingerprint().map_err(|_| INVALID));
        // Hashing can take time. A new ticket, session, decision or failed read invalidates the first response.
        let after = exchange(h, false, profile_status)?;
        fresh_decision(&d, Ok(after))?;
        // A file can change without an EN_CHANGE notification.
        let current = saved_profile(h, d.owner).and_then(|p| p.fingerprint().map_err(|_| INVALID));
        let local = super::pending::consistent(Some(local), Some(current))
            .ok_or("Профиль или EXE изменился. Повторите проверку.")?;
        let comparison = comparison(d.phase, d.confirmed, d.fingerprint, local);
        let current = format!("{}\n\n{comparison}\n\n{LIMIT}", status(&d));
        if let Err(reason) = pending {
            dialog(
                h,
                &format!("{reason}\n\nТекущее решение службы\n{current}"),
                false,
            );
            return Err(reason);
        }
        if let Some((op, report)) = history {
            let prompt = format!(
                "{report}\n\nТекущее решение службы\n{current}\n\nУбрать локальную отметку и разрешить новые команды? Если исход неизвестен, команда ещё может выполниться. «Нет» сохранит возможность проверки по ID."
            );
            if writing_now() {
                dialog(h, &format!("{report}\n\n{current}"), false);
                return Err(WAITING);
            }
            if !dialog(h, &prompt, true) {
                return Err("Отметка сохранена. Проверьте «Статус службы» позже.");
            }
            receipt::clear(op)?;
        } else {
            dialog(h, &current, false);
        }
        return Ok(
            "Это состояние на момент запроса. Прошлая команда может завершиться позже. Сверьте «Статус службы» ещё раз.",
        );
    }
    if id == 221 {
        return dns_page::bind(h, d);
    }
    let mut bound = None;
    let (action, prompt) = if id == 205 {
        if !matches!(d.phase, Phase::Draft | Phase::Approved) {
            return Err("Нет черновика или решения для отзыва.");
        }
        (
            Action::Revoke,
            format!(
                "Отозвать решение по отпечатку службы ниже? Оно может отличаться от открытой формы. Локальный файл сохранится.\n{}\n\n{LIMIT}",
                status(&d)
            ),
        )
    } else {
        let p = saved_profile(h, d.owner)?;
        let fingerprint = p.fingerprint().map_err(|_| INVALID)?;
        let title = if id == 203 {
            "Передать черновик владельца? Прежнее подтверждение будет отменено."
        } else {
            if !may_approve(d.phase, fingerprint, d.fingerprint) {
                return Err(
                    "Нет совпадающего черновика. Сверьте локальные поля, EXE и отпечаток службы.",
                );
            }
            bound = dns_page::binding(h, d, &p, false)?;
            "Утвердить профиль для этого запуска службы? Сверьте все поля с доверенным источником."
        };
        let prompt = format!(
            "{title}\n{}\n{}\nОтпечаток клиента {}\n\n{}\n\n{LIMIT}",
            bound.as_ref().map_or("", |(_, s)| s.as_str()),
            status(&d),
            hex(&fingerprint),
            summary(&p)
        );
        (
            if id == 203 {
                Action::Draft(p)
            } else {
                Action::Approve(p)
            },
            prompt,
        )
    };
    if !dialog(h, &prompt, true) {
        return Ok("Отменено. Команда не отправлена.");
    }
    // A modal confirmation can outlive the reviewed fields, disk profile or EXE.
    if let Action::Draft(p) | Action::Approve(p) = &action {
        if saved_profile(h, d.owner)? != *p {
            return Err("Данные изменились во время подтверждения. Команда не отправлена.");
        }
    }
    if EDITED.get() || CLOSING.get() {
        return Err("Форма изменилась. Команда не отправлена.");
    }
    if let (Some((review, _)), Action::Approve(p)) = (bound, &action) {
        let selected = p.clone();
        exchange(h, false, move || {
            guard_runtime::dns_policy::check_tcp(&review, &d, &selected)
        })
        .map_err(|_| "Привязка DNS устарела. Утверждение не отправлено.")?;
    }
    let revoke = matches!(action, Action::Revoke);
    let (next, tracked) = if matches!(action, Action::Draft(_)) {
        let next = submit_checked(h, &d, profile_status, move || change_profile(&d, action))?;
        let latest = exchange(h, false, profile_status)?;
        fresh_decision(&next, Ok(latest))?;
        (next, None)
    } else {
        let path = receipt::path()?;
        let tracking = exchange(
            h,
            false,
            guard_runtime::profile_operations::tracking_available,
        )
        .map_err(|why| {
            if why == explain(Error::Storage) {
                "Команда не отправлена. Администратор может проверить журнал кнопкой «Архив журнала»."
            } else {
                why
            }
        })?;
        let (next, op) = submit_checked(h, &d, profile_status, move || {
            guard_runtime::profile_operations::change_tracked(tracking, &d, action, &path)
        })?;
        fresh_decision(&next, Ok(exchange(h, false, profile_status)?))?;
        (next, Some(op))
    };
    if !revoke
        && saved_profile(h, next.owner).and_then(|p| p.fingerprint().map_err(|_| INVALID))
            != Ok(next.fingerprint)
    {
        return Err("Поля или EXE изменились после отправки. Проверьте решение службы заново.");
    }
    if let Some(op) = tracked {
        receipt::clear(op)?;
    }
    dialog(h, &format!("{}\n\n{LIMIT}", status(&next)), false);
    Ok("Решение записано. Актуальное подтверждение смотрите в «Статус службы».")
}

fn fields(h: HWND) -> Result<Fields> {
    let mut inputs = Fields::default();
    for (i, s) in inputs.iter_mut().enumerate() {
        let mut buf = [0u16; 515];
        // SAFETY: user mode. Own dialog, bounded synchronous UTF-16 copy to a live buffer.
        let n = unsafe { GetDlgItemTextW(h, 100 + i as i32, buf.as_mut_ptr(), buf.len() as i32) }
            as usize;
        if n > 512 {
            return Err(INVALID);
        }
        *s = String::from_utf16(&buf[..n]).map_err(|_| INVALID)?;
    }
    Ok(inputs)
}

fn set(h: HWND, id: i32, text: &str) {
    // SAFETY: user mode. Dialog copies the terminated string during this call.
    unsafe {
        SetDlgItemTextW(h, id, w(text).as_ptr());
    }
}

// Use the work area of the dialog's monitor, including negative origins.
fn fit(center: i32, start: i32, end: i32, size: i32) -> (i32, i32) {
    let size = size.min(end - start);
    ((center - size / 2).clamp(start, end - size), size)
}

fn init(h: HWND) -> bool {
    // SAFETY: user mode. Window belongs to the calling thread. All geometry
    // buffers are local and strings live through the synchronous calls.
    unsafe {
        let mut r = std::mem::zeroed();
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = size_of::<MONITORINFO>() as u32;
        if GetWindowRect(h, &mut r) == 0
            || GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mut info) == 0
        {
            return false;
        }
        let work = info.rcWork;
        #[cfg(test)]
        let work = capture::work(work);
        let (x, width) = fit((r.left + r.right) / 2, work.left, work.right, 976);
        let (y, height) = fit((r.top + r.bottom) / 2, work.top, work.bottom, 660);
        if SetWindowPos(h, 0, x, y, width, height, SWP_NOZORDER | SWP_NOACTIVATE) == 0
            || GetClientRect(h, &mut r) == 0
        {
            return false;
        }
        SetWindowTextW(h, w("VPN Guard • Профиль TCP").as_ptr());
        let preview = !machine();
        let valid = layout::build(h, preview);
        let loaded = load();
        let show_start = !preview && loaded.is_ok();
        let empty = matches!(loaded, Ok(None));
        match loaded {
            Ok(Some((v, _))) => {
                for (i, s) in v.iter().enumerate() {
                    set(h, 100 + i as i32, s);
                }
                set(
                    h,
                    302,
                    if preview {
                        "Профиль загружен. В предпросмотре решения службы недоступны."
                    } else {
                        "Открыт локальный профиль. Для проверки выберите «Решение» → «Статус службы»."
                    },
                );
            }
            Err(e) => set(h, 302, e),
            _ => {}
        }
        let local = draft::init(h, empty);
        let mut queued = false;
        if show_start {
            match receipt::load() {
                Ok(None) => startup_notice(h),
                Ok(Some(_)) => set(h, 302, UNKNOWN),
                Err(e) => set(h, 302, e),
            }
            if local.is_ok() && !REVIEWED.get() && warning().is_none() {
                // SAFETY: user mode. Queue no pointers and target only this
                // dialog. Never pump messages inside WM_INITDIALOG.
                if PostMessageW(h, READ_ON_OPEN, 0, 0) != 0 {
                    queued = true;
                    set(h, 302, "Запрашиваем текущее состояние службы…");
                }
            }
        }
        match local {
            Ok(true) if !queued => {
                PostMessageW(h, CHECK_DRAFT, 0, 0);
            }
            Err(e) => set(h, 302, e),
            _ => {}
        }
        restore_warning(h);
        valid
    }
}
#[cfg(test)]
#[path = "profile_capture.rs"]
mod capture;
#[path = "profile_layout.rs"]
mod layout;
extern "system" fn callback(h: HWND, m: u32, wp: usize, lp: isize) -> isize {
    if let Some(result) = layout::dispatch(h, m, wp, lp) {
        return result;
    }
    match m {
        WM_INITDIALOG => {
            if !init(h) {
                // SAFETY: user mode. End our own modal dialog if a control failed.
                unsafe {
                    EndDialog(h, -1);
                }
            }
            1
        }
        CHECK_DRAFT if draft::active() && !RUNNING.get() && !EDITED.get() => {
            if command(h, 213, || draft::check(h)) {
                // SAFETY: user mode. The pending read has returned, detached workers own no HWND.
                unsafe {
                    EndDialog(h, 0);
                }
            }
            1
        }
        READ_ON_OPEN if machine() => {
            if startup_read(h, || {
                let first = exchange(h, false, profile_status)?;
                fresh_decision(&first, Ok(exchange(h, false, profile_status)?))?;
                Ok(
                    "Служба ответила. Это не подтверждает выполнение прошлых команд. Для сверки профиля нажмите «Статус службы».",
                )
            }) {
                // SAFETY: user mode. The pending read has unwound on the
                // dialog thread, so a deferred close can now finish.
                unsafe {
                    EndDialog(h, 0);
                }
            } else if draft::active() {
                // SAFETY: user mode. Defer until the startup IPC pump has unwound.
                unsafe {
                    PostMessageW(h, CHECK_DRAFT, 0, 0);
                }
            }
            1
        }
        WM_TIMER if wp == adapters::TIMER => {
            if !RUNNING.get() {
                adapters::poll(h);
            }
            1
        }
        WM_TIMER if wp == certificates::TIMER => {
            if !RUNNING.get() {
                certificates::poll(h);
            }
            1
        }
        WM_NCDESTROY => {
            adapters::reset(h);
            certificates::reset(h);
            0
        }
        WM_CLOSE if RUNNING.get() => {
            CLOSING.set(true);
            1
        }
        WM_COMMAND => {
            let id = (wp & 0xffff) as i32;
            if matches!(id, 114 | 115) && wp >> 16 == EN_CHANGE as usize {
                if RUNNING.get() {
                    EDITED.set(true);
                }
                return 1;
            }
            if (100..113).contains(&id) && wp >> 16 == EN_CHANGE as usize {
                certificates::edited(h, id);
                EDITED.set(true);
                set(
                    h,
                    302,
                    "Поля редактируются. Перед передачей проверьте данные и сохраните их локально.",
                );
                restore_warning(h);
                return 1;
            }
            if (210..=211).contains(&id) && wp >> 16 == CBN_SELCHANGE as usize {
                if RUNNING.get() {
                    EDITED.set(true);
                }
                return 1;
            }
            if wp >> 16 != 0 {
                return 0;
            }
            if RUNNING.get() {
                if id == 2 {
                    CLOSING.set(true);
                } else if matches!(id, 150..=154 | 208) && search::active() {
                    EDITED.set(true);
                    search::defer(id);
                }
                return 1;
            }
            match id {
                2 => {
                    // SAFETY: user mode. The system owns and destroys the modal window.
                    unsafe {
                        EndDialog(h, 0);
                    }
                }
                214 => {
                    layout::select(h, 4);
                    set(
                        h,
                        302,
                        if machine() {
                            "Нужны совместимая служба и журнал владельца. Адреса DNS локально не сохраняются."
                        } else {
                            "Предпросмотр. Команды службы недоступны. Адреса DNS локально не сохраняются."
                        },
                    );
                    restore_warning(h);
                }
                220 => {
                    layout::select(h, 1);
                    // SAFETY: user mode. The visible button belongs to this live dialog.
                    unsafe {
                        SendMessageW(h, WM_NEXTDLGCTL, GetDlgItem(h, 214) as usize, 1);
                    }
                    set(
                        h,
                        302,
                        "Сверьте номер DNS и GUID TUN. Защита не подтверждена.",
                    );
                    restore_warning(h);
                }
                500..=503 => layout::select(h, id - 500),
                150..=152 => match probe::choose(h, true) {
                    Ok(Some(path)) => set(h, id - 50, &path),
                    Err(e) => set(h, 302, e),
                    _ => {}
                },
                203..=205 | 221 if !machine() => {
                    set(h, 302, "Предпросмотр. Решения службы недоступны.");
                }
                153 | 154 | 201..=209 | 212 | 213 | 215..=219 | 221 => {
                    if command(h, id, || run(h, id)) {
                        // SAFETY: user mode. No nested callback holds the dialog any more.
                        unsafe {
                            EndDialog(h, 0);
                        }
                    }
                }
                _ => return 0,
            }
            1
        }
        _ => 0,
    }
}
pub(super) fn open(h: HWND) {
    // Standard DLGTEMPLATE, no controls/menu/class/title. DWORD aligned;
    // size is set in WM_INITDIALOG. No mutable pointers cross callbacks.
    let template = [
        WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_CENTER as u32 | DS_MODALFRAME as u32,
        0,
        0,
        0,
        0,
        0,
    ];
    // SAFETY: user mode. The template and owner outlive this synchronous modal call.
    if unsafe {
        DialogBoxIndirectParamW(
            GetModuleHandleW(std::ptr::null()),
            template.as_ptr().cast(),
            h,
            Some(callback),
            0,
        )
    } == -1
    {
        dialog(h, "Не удалось открыть форму профиля TCP.", false);
    }
}

#[test]
fn approval_requires_exact_profile_even_after_restart() {
    let digest = [7; 32];
    for state in [Phase::Approved, Phase::Draft] {
        assert!(may_approve(state, digest, digest));
        assert!(!may_approve(state, [6; 32], digest));
    }
    for state in [Phase::Empty, Phase::Revoked] {
        assert!(!may_approve(state, digest, digest))
    }
    assert!(phase(Phase::Approved, false).contains("повторно"));
    assert_ne!(phase(Phase::Approved, true), phase(Phase::Approved, false));
    assert!(!phase(Phase::Revoked, false).contains("снят"));
}
#[test]
fn identifiers_are_strict() {
    let text = "01234567-89ab-cdef-0123-456789abcdef";
    assert_eq!(display_guid(guid(text).unwrap()), text);
    // IP Helper returns a Windows GUID in memory, not a big-endian UUID integer.
    let g = windows_sys::core::GUID::from_u128(0x112233445566778899aabbccddeeff00);
    let mut native = [0; 16];
    native[..4].copy_from_slice(&g.data1.to_le_bytes());
    native[4..6].copy_from_slice(&g.data2.to_le_bytes());
    native[6..8].copy_from_slice(&g.data3.to_le_bytes());
    native[8..].copy_from_slice(&g.data4);
    assert_eq!(
        guid("11223344-5566-7788-99aa-bbccddeeff00")
            .unwrap()
            .to_le_bytes(),
        native
    );
    assert!(guid("00000000-0000-0000-0000-000000000000").is_none());
    for v in [
        "00".repeat(32),
        "ab".repeat(31),
        "a/".repeat(32),
        "я".repeat(32),
    ] {
        assert!(hash(&v).is_none())
    }
    assert_eq!(hash(&"aB".repeat(32)), Some([0xab; 32]));
}

#[test]
fn service_phase_alone_cannot_confirm_the_open_form() {
    assert!(!phase(Phase::Approved, true).contains("подтвердила профиль"));
}

#[test]
fn active_decision_requires_matching_saved_inputs() {
    let fp = [7; 32];
    let yes = "подтвердила этот профиль";
    assert!(
        comparison(Phase::Approved, true, fp, Ok(fp))
            .contains("соединение не проверено этим окном")
    );
    assert!(comparison(Phase::Approved, true, fp, Ok(fp)).contains(yes));
    for local in [Err(STORAGE), Err("Изменился EXE"), Ok([8; 32])] {
        assert!(!comparison(Phase::Approved, true, fp, local).contains(yes));
    }
    assert!(!comparison(Phase::Approved, false, fp, Ok(fp)).contains(yes));
    for phase in [Phase::Empty, Phase::Draft, Phase::Revoked] {
        assert!(!comparison(phase, true, fp, Ok(fp)).contains(yes));
    }
}

#[test]
fn profile_fits_a_small_or_secondary_work_area() {
    assert_eq!(fit(400, 0, 800, 830), (0, 800));
    assert_eq!(fit(350, 0, 550, 610), (0, 550));
    assert_eq!(fit(-600, -1280, 0, 830), (-1015, 830));
    assert_eq!(fit(1900, 0, 1920, 830), (1090, 830));
}

#[test]
fn second_read_must_succeed_for_the_same_session_and_decision() {
    // Stand-in for the opaque Decision including its session ticket.
    let first = (7, 1);
    assert_eq!(fresh_decision(&first, Ok(first)), Ok(()));
    assert_eq!(
        fresh_decision(&first, Err(Error::Unavailable)),
        Err(explain(Error::Unavailable))
    );
    for changed in [(7, 2), (8, 1)] {
        assert_eq!(
            fresh_decision(&first, Ok(changed)),
            Err(explain(Error::Conflict))
        );
    }
}

#[cfg(test)]
#[path = "hidden_ipc.rs"]
mod hidden_ipc;
