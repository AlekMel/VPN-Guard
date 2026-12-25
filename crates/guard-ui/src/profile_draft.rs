// SPDX-License-Identifier: GPL-3.0-only
//! Local-only work in progress. Never a source of service approval or file pins.
use super::*;

#[path = "profile_draft_build.rs"]
mod build;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sparse_round_trip_and_damage() {
        let mut v = Fields::default();
        v[0] = r"C:\Проверка\Программа.exe".into();
        v[10] = "11223344-5566-7788-99aa-bbccddeeff00".into();
        let data = encode(&v, &Default::default()).unwrap();
        assert_eq!(decode(&data).unwrap().0, v);
        assert!(decode(&data.replace("Программа", "Браузер")).is_err());
        assert!(decode(&data[..data.len() - 1]).is_err());
        assert!(decode(&format!("{data}\n")).is_err());
        assert!(parse(&v, [1; 32]).is_err());
    }
    #[test]
    fn no_free_text_or_credentials() {
        for (i, s) in [
            (0, r"C:\a.exe --token=secret"),
            (1, r"C:\a.exe --file=b.exe"),
            (6, "https://secret.test/"),
            (7, "-1"),
            (8, "profile.json"),
            (9, "bad"),
            (11, "password"),
            (12, "a\nb"),
        ] {
            let mut v = Fields::default();
            v[i] = s.into();
            assert!(encode(&v, &Default::default()).is_err());
        }
        assert!(encode(&Fields::default(), &Default::default()).is_err());
    }
}

type Marks = [String; 3];
const FILE: &str = "tcp-incomplete.txt";
const BAD: &str = "Не удалось прочитать tcp-incomplete.txt. Сохраните копию повреждённого файла и уберите его из папки профиля.";
const WRITE: &str = "Не удалось записать локальный черновик. Прежние данные сохранены.";
const LOCAL: &str =
    "Локальный черновик. Передача и утверждение недоступны. Откройте «Подробности».";
const CHANGED: &str = "EXE изменился или недоступен. Сверьте путь и подпись в «Подробности». Решение службы не изменено.";
thread_local! {
    static ACTIVE:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};
}
pub(super) fn active() -> bool {
    ACTIVE.get()
}
pub(super) fn needed(v: &Fields) -> bool {
    v.iter().any(String::is_empty) || v[..3].iter().any(|p| !guard_runtime::block_path(p))
}
fn validate(v: &Fields) -> Result<()> {
    if v.iter().all(String::is_empty) {
        return Err("Сначала выберите EXE или заполните данные сети.");
    }
    for (i, s) in v.iter().enumerate().filter(|(_, s)| !s.is_empty()) {
        if s.encode_utf16().count() > 512 || s.chars().any(char::is_control) {
            return Err(INVALID);
        }
        match i {
            0..=2
                if !store::local_path(s)
                    || !s.to_ascii_lowercase().ends_with(".exe")
                    || s.contains(['"', '<', '>', '|', '*', '?'])
                    || s.to_ascii_lowercase().contains(".exe ") =>
            {
                return Err("Выберите локальный EXE без аргументов запуска.");
            }
            6 if s.contains('%')
                || !s
                    .parse::<SocketAddr>()
                    .is_ok_and(|a| a.port() != 0 && guard_config::endpoint_candidate(a.ip())) =>
            {
                return Err("Укажите IP:порт без URL, имени и ключей или оставьте поле пустым.");
            }
            7 | 8
                if !s.bytes().all(|c| c.is_ascii_digit()) || s.parse::<u64>().unwrap_or(0) == 0 =>
            {
                return Err("Введите положительный номер или оставьте поле пустым.");
            }
            9 | 10 if guid(s).is_none() => return Err("Проверьте GUID или оставьте поле пустым."),
            3..=5 | 11 | 12 if hash(s).is_none() => {
                return Err("Проверьте SHA-256 или оставьте неизвестный отпечаток пустым.");
            }
            _ => {}
        }
    }
    Ok(())
}
fn encode(v: &Fields, marks: &Marks) -> Result<String> {
    validate(v)?;
    let body = format!("VG-LOCAL-1\n{}\n{}\n", v.join("\n"), marks.join("\n"));
    Ok(format!("{body}{}\n", store::digest(body.as_bytes())))
}
fn decode(s: &str) -> Result<(Fields, Marks)> {
    let mut lines = s.lines().skip(1);
    let v = std::array::from_fn(|_| lines.next().unwrap_or_default().into());
    let marks: Marks = std::array::from_fn(|_| lines.next().unwrap_or_default().into());
    if marks
        .iter()
        .any(|m| !m.is_empty() && (m.len() != 96 || !m.bytes().all(|b| b.is_ascii_hexdigit())))
        || encode(&v, &marks).map_err(|_| BAD)? != s
    {
        return Err(BAD);
    }
    Ok((v, marks))
}
fn read() -> Result<Option<(Fields, Marks)>> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let path = directory()?.join(FILE);
    let file = match fs::File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BAD),
        Ok(f) => f,
    };
    let m = file.metadata().map_err(|_| BAD)?;
    if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || m.len() > 16384 {
        return Err(BAD);
    }
    let mut data = String::new();
    file.take(16385)
        .read_to_string(&mut data)
        .map_err(|_| BAD)?;
    decode(&data).map(Some)
}
fn write(v: &Fields, marks: &Marks, previous: &Option<(Fields, Marks)>) -> Result<()> {
    let data = encode(v, marks)?;
    let dir = directory()?;
    let tmp = dir.join(format!("tcp-incomplete-{}.tmp", std::process::id()));
    let mut f = fs::File::create_new(&tmp).map_err(|_| WRITE)?;
    let written = f.write_all(data.as_bytes()).and_then(|_| f.sync_all());
    drop(f);
    if written.is_err()
        || !read().is_ok_and(|current| &current == previous)
        || fs::rename(&tmp, dir.join(FILE)).is_err()
    {
        let _ = fs::remove_file(tmp);
        return Err(WRITE);
    }
    Ok(())
}
struct Review {
    marks: Marks,
    changed: bool,
    details: String,
    _held: Vec<fs::File>,
}
fn inspect(h: HWND, v: &Fields, old: &Option<(Fields, Marks)>) -> Result<Review> {
    validate(v)?;
    let input = v.clone();
    let previous = old.clone();
    let worker = move || {
        let mut held = Vec::new();
        let mut marks = Marks::default();
        let mut changed = false;
        let mut notes = Vec::new();
        for (i, path) in input[..3].iter().enumerate() {
            if path.is_empty() {
                continue;
            }
            let role = LABELS[i];
            if !guard_runtime::block_path(path) {
                notes.push(format!("{role} — вне System32 и Program Files."))
            }
            if let Some((file, id, digest)) = probe::local(path)
                .and_then(|f| probe::inspect(path, false).map(|(id, d, _)| (f, id, d)))
            {
                marks[i] = format!("{id:032x}{digest}");
                if previous
                    .as_ref()
                    .is_some_and(|(paths, ids)| paths[i] == *path && ids[i] != marks[i])
                {
                    changed = true;
                    notes.push(format!("{role} — файл изменился. Проверьте заново."));
                } else if i != 0 {
                    match build::hint(path, &file, &digest) {
                        Ok(summary) => notes.push(format!("{role} — {summary}")),
                        Err(reason) => {
                            changed = true;
                            notes.push(format!("{role} — {reason}"));
                        }
                    }
                }
                if input[3 + i].eq_ignore_ascii_case(&digest) {
                    notes.push(format!("{role} — хеш EXE не заменяет SHA-256 сертификата."));
                }
                match probe::certificate(&file, path) {
                    None if search::certificate(&file) == Some(false) => notes.push(format!(
                        "{role} — встроенная подпись отсутствует. Утверждение недоступно."
                    )),
                    None => notes.push(format!(
                        "{role} — подпись отсутствует или не подтверждена. Утверждение недоступно."
                    )),
                    Some(pin) if !input[3 + i].is_empty() && hash(&input[3 + i]) != Some(pin) => {
                        notes.push(format!("{role} — сертификат не совпал."))
                    }
                    _ => {}
                }
                held.push(file);
            } else {
                changed = true;
                notes.push(format!("{role} — файл недоступен или не является EXE."));
            }
        }
        notes.push("\nДля подписанных EXE используйте «Получить из EXE». Номер и SHA-256 профиля DNS нужны из проверенного источника. Не придумывайте значения.".into());
        Ok(Review {
            marks,
            changed,
            details: notes.join("\n"),
            _held: held,
        })
    };
    let r = exchange(h, false, worker).map_err(|_| "Проверка EXE прервана. Повторите действие.")?;
    if fields(h)? != *v {
        return Err("Поля изменились. Повторите действие.");
    }
    Ok(r)
}
pub(super) fn mode(h: HWND, partial: bool) {
    ACTIVE.set(partial);
    let switchable = if partial {
        matches!(load(), Ok(Some(_)))
    } else {
        matches!(read(), Ok(Some(_)))
    };
    // SAFETY: user mode. Both controls are children owned by the live form.
    unsafe {
        ShowWindow(
            GetDlgItem(h, 213),
            if switchable { SW_SHOWNA } else { SW_HIDE },
        );
        InvalidateRect(h, std::ptr::null(), 1);
    }
    set(
        h,
        213,
        if partial {
            "Открыть профиль"
        } else {
            "Открыть черновик"
        },
    );
    // SAFETY: user mode. Synchronous caption update of this live modal window.
    unsafe {
        SetWindowTextW(
            h,
            w(if partial {
                "VPN Guard • Локальный черновик TCP"
            } else {
                "VPN Guard • Профиль TCP"
            })
            .as_ptr(),
        );
    }
}
fn fill(h: HWND, v: &Fields, partial: bool) {
    adapters::reset(h);
    certificates::reset(h);
    for (i, s) in v.iter().enumerate() {
        set(h, 100 + i as i32, s);
    }
    mode(h, partial);
    EDITED.set(false);
}
pub(super) fn init(h: HWND, empty: bool) -> Result<bool> {
    mode(h, false);
    if let Some((v, _)) = read()? {
        if empty {
            fill(h, &v, true);
            set(h, 302, LOCAL);
            return Ok(true);
        }
        set(
            h,
            302,
            "Открыт полный профиль. Для незавершённых данных нажмите «Открыть черновик».",
        );
    }
    Ok(false)
}
pub(super) fn switch(h: HWND) -> Result<&'static str> {
    let partial = !active();
    let v = if partial {
        read()?
            .map(|x| x.0)
            .ok_or("Локального черновика пока нет. Заполните часть формы и сохраните её.")?
    } else {
        load()?
            .map(|x| x.0)
            .ok_or("Полного профиля пока нет. Заполните черновик и сохраните его.")?
    };
    if !dialog(
        h,
        "Заменить поля окна данными из файла? Несохранённые изменения будут потеряны.",
        true,
    ) || CLOSING.get()
        || EDITED.get()
    {
        return Ok("Открытие отменено.");
    }
    fill(h, &v, partial);
    if partial {
        check(h)
    } else {
        Ok("Открыт локальный профиль. Решение службы проверяется отдельно.")
    }
}
pub(super) fn promote(h: HWND, v: &Fields) -> Result<()> {
    let old = read()?;
    let review = inspect(h, v, &old)?;
    if review.changed {
        return Err(CHANGED);
    }
    if load()?.is_some() {
        return Err("Полный профиль уже существует. Откройте его отдельно.");
    }
    save(v)
}
pub(super) fn check(h: HWND) -> Result<&'static str> {
    let old = read()?;
    let v = fields(h)?;
    if !old.as_ref().is_some_and(|(saved, _)| saved == &v) {
        return Err("Данные изменились. Сверьте черновик.");
    }
    if inspect(h, &v, &old)?.changed {
        Ok(CHANGED)
    } else {
        Ok(LOCAL)
    }
}
pub(super) fn review(h: HWND, v: &Fields, saving: bool) -> Result<&'static str> {
    let old = read()?;
    if !saving && v.iter().all(String::is_empty) {
        return layout::details::show(
            h,
            v,
            "Пути к программам пока не указаны. Начните с шага «Приложения».",
        );
    }
    let r = inspect(h, v, &old)?;
    if !saving {
        return layout::details::show(h, v, &r.details);
    }
    if v[..3]
        .iter()
        .zip(&r.marks)
        .any(|(s, m)| !s.is_empty() && m.is_empty())
    {
        return Err(CHANGED);
    }
    if (r.changed || (!active() && old.is_some()))
        && (!dialog(
            h,
            "EXE изменился или уже есть другой черновик. Заменить локальный черновик? Прежние отпечатки проверьте отдельно.",
            true,
        ) || EDITED.get()
            || CLOSING.get())
    {
        return Ok("Сохранение отменено.");
    }
    write(v, &r.marks, &old)?;
    mode(h, true);
    Ok(
        "Сохранён локальный черновик. Передача недоступна. Что осталось заполнить — в «Подробностях».",
    )
}
