// SPDX-License-Identifier: GPL-3.0-only
//! SCM operations are available only from the actual desktop endpoint.
//! The installed image is a copy of this process, never an adjacent executable.
use guard_runtime::{Request, request, require_clean_wfp};
use std::{
    fs,
    mem::{size_of, zeroed},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*, Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT, System::Services::*,
    UI::Shell::*,
};

const NAME: &str = "VpnGuardService";
const FOREIGN: &str = "Чужая конфигурация или другая версия службы. Изменения запрещены.";
const DIRTY: &str =
    "Очистка WFP не подтверждена. Если запрет активен, нажмите «Снять запрет», затем «Проверить».";
type Result<T> = std::result::Result<T, &'static str>;
fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn admin() -> bool {
    // SAFETY: user mode. Tests membership of the effective token, no pointers.
    unsafe { IsUserAnAdmin() != 0 }
}
pub fn elevate(h: HWND) -> Result<()> {
    let exe = std::env::current_exe().map_err(|_| FOREIGN)?;
    // SAFETY: user mode. The local window and terminated arguments live through ShellExecute.
    let rc = unsafe {
        ShellExecuteW(
            h,
            w("runas").as_ptr(),
            w(exe.to_str().ok_or(FOREIGN)?).as_ptr(),
            w("--admin").as_ptr(),
            null(),
            1,
        )
    };
    elevation_result(rc)
}
fn elevation_result(rc: isize) -> Result<()> {
    if rc <= 32 {
        return Err("Повышение прав отменено или недоступно.");
    }
    Ok(())
}
fn target() -> Result<PathBuf> {
    let mut buf = [0u16; 260];
    // SAFETY: user mode. SHGetFolderPathW requires MAX_PATH writable characters.
    if unsafe { SHGetFolderPathW(0, CSIDL_PROGRAM_FILES as i32, 0, 0, buf.as_mut_ptr()) } != 0 {
        return Err(FOREIGN);
    }
    let dir = PathBuf::from(
        String::from_utf16(&buf[..buf.iter().position(|v| *v == 0).ok_or(FOREIGN)?])
            .map_err(|_| FOREIGN)?,
    );
    if dir != Path::new(r"C:\Program Files") || !plain(&dir, true) {
        return Err(FOREIGN);
    }
    Ok(dir.join("VPN Guard Block").join("guard-service.exe"))
}
fn plain(p: &Path, dir: bool) -> bool {
    fs::symlink_metadata(p)
        .is_ok_and(|m| m.is_dir() == dir && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}
struct Sc(isize);
impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: user mode. Owns one successfully opened SCM handle.
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}
fn state(s: &Sc) -> Result<u32> {
    // SAFETY: user mode. Live handle, output written synchronously.
    unsafe {
        let mut status = zeroed();
        if QueryServiceStatus(s.0, &mut status) == 0 {
            return Err(FOREIGN);
        }
        Ok(status.dwCurrentState)
    }
}
fn wait(s: &Sc, expected: u32) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(8);
    while state(s)? != expected {
        if Instant::now() >= until {
            return Err("SCM не подтвердил переход. Проверьте состояние службы.");
        }
        std::thread::sleep(Duration::from_millis(100))
    }
    Ok(())
}
fn start(s: &Sc) -> Result<()> {
    if state(s)? == SERVICE_STOPPED {
        // SAFETY: user mode. Service handle owned, no additional parameters.
        if unsafe { StartServiceW(s.0, 0, null()) } == 0 {
            return Err("Служба установлена, но не запущена. Повторите запуск.");
        }
    }
    wait(s, SERVICE_RUNNING)?;
    let status = request(None, &Request::Status).map_err(|e| e.text())?;
    if !status.writable {
        return Err("Служба не подтвердила права администратора.");
    }
    Ok(())
}
fn stop(s: &Sc) -> Result<()> {
    // SAFETY: user mode. Synchronous stop request with a writable result.
    unsafe {
        let mut st = zeroed();
        if ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) == 0 {
            return Err("SCM отклонил остановку службы.");
        }
    }
    wait(s, SERVICE_STOPPED)
}
fn sid_configured(s: &Sc) -> bool {
    let mut info = SERVICE_SID_INFO {
        dwServiceSidType: 0,
    };
    let mut size = 0;
    // SAFETY: user mode. One owned SCM handle and a fixed-size service SID result.
    unsafe {
        QueryServiceConfig2W(
            s.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            (&mut info as *mut SERVICE_SID_INFO).cast(),
            size_of::<SERVICE_SID_INFO>() as u32,
            &mut size,
        ) != 0
            && info.dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED
    }
}
fn config_field(data: &[usize], p: *const u16, expected: &[u16]) -> bool {
    let base = data.as_ptr() as usize;
    let start = p as usize;
    if start < base + size_of::<QUERY_SERVICE_CONFIGW>()
        || start % 2 != 0
        || start.saturating_add(size_of_val(expected)) > base + size_of_val(data)
    {
        return false;
    }
    // SAFETY: user mode. Offset is aligned and inside initialized storage.
    // Reconstruct from the buffer, never dereference an external SCM pointer.
    unsafe {
        std::slice::from_raw_parts(
            data.as_ptr().cast::<u16>().add((start - base) / 2),
            expected.len(),
        ) == expected
    }
}
#[test]
fn wrong_or_truncated_account_in_service_config() {
    let mut buf = [0usize; 32];
    let account = w("LocalSystem");
    let offset = 24;
    let ptr = buf.as_mut_ptr().wrapping_add(offset).cast::<u16>();
    // SAFETY: user mode. The last eight words fit the terminated test string.
    unsafe { std::ptr::copy_nonoverlapping(account.as_ptr(), ptr, account.len()) }
    assert!(config_field(&buf, ptr, &account));
    assert!(!config_field(&buf, ptr, &w("LocalService")));
    assert!(!config_field(&buf, ptr, &w("Local")));
    assert!(!config_field(&buf, ptr.wrapping_add(29), &account));
    assert!(!config_field(&buf, null(), &account));
}
fn config(s: &Sc, cmd: &[u16]) -> Result<()> {
    let mut data = [0usize; 1024];
    let mut size = 0;
    let ptr = data.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: user mode. Aligned 8192 byte buffer, SCM returns pointers into
    // this buffer. Check range before reading the expected terminated command.
    unsafe {
        if QueryServiceConfigW(s.0, ptr, size_of::<[usize; 1024]>() as u32, &mut size) == 0 {
            return Err(FOREIGN);
        }
        let cfg = &*ptr;
        let p = cfg.lpBinaryPathName;
        if !sid_configured(s)
            || cfg.dwServiceType != SERVICE_WIN32_OWN_PROCESS
            || cfg.dwStartType != SERVICE_AUTO_START
            || !config_field(&data, p, cmd)
            || !config_field(&data, cfg.lpServiceStartName, &w("LocalSystem"))
        {
            return Err(FOREIGN);
        }
    }
    Ok(())
}

#[derive(PartialEq, Clone, Copy)]
pub enum Action {
    Install,
    Restart,
    Remove,
}
pub fn verify_running() -> Result<()> {
    check_install(true).map(|_| ())
}
fn check_install(require_running: bool) -> Result<&'static str> {
    if crate::bridge::target() != Ok(None) {
        return Err("Предпросмотр не устанавливает системные службы.");
    }
    let file = target()
        .map_err(|_| "Не подтверждён локальный каталог C:\\Program Files без перенаправлений.")?;
    let dir = file.parent().ok_or(FOREIGN)?;
    let exe = std::env::current_exe().map_err(|_| "Недоступен путь запущенной программы.")?;
    if !plain(&exe, false) {
        return Err("EXE недоступен или является ссылкой.");
    }
    // SAFETY: user mode. Only query handles. The optional create permission is
    // tested by opening SCM. No service is created, started, changed or stopped.
    unsafe {
        let mgr = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if mgr == 0 {
            return Err("Нет доступа к диспетчеру служб Windows (SCM).");
        }
        let mgr = Sc(mgr);
        let bfe = OpenServiceW(mgr.0, w("BFE").as_ptr(), SERVICE_QUERY_STATUS);
        if bfe == 0 {
            return Err("Не удалось открыть службу BFE для проверки состояния.");
        }
        if state(&Sc(bfe)).map_err(|_| "Не удалось прочитать состояние BFE.")? != SERVICE_RUNNING
        {
            return Err("Служба фильтрации BFE не запущена.");
        }
        let name = w(NAME);
        let svc = OpenServiceW(
            mgr.0,
            name.as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        );
        if svc != 0 {
            let svc = Sc(svc);
            if !sid_configured(&svc) {
                return Err(
                    "SCM не подтвердил отдельный SID VpnGuardService. Проверьте версию службы.",
                );
            }
            config(&svc, &w(&format!("\"{}\" --block-only", file.display())))?;
            if !plain(dir, true) || !plain(&file, false) {
                return Err("Каталог или файл установленной службы недоступен либо перенаправлен.");
            }
            if !identical(&exe, &file) {
                return Err("Файл службы отличается от этой сборки. Обновление поверх запрещено.");
            }
            return match state(&svc)? {
                SERVICE_RUNNING => Ok(
                    "Служба этой версии запущена. SCM подтвердил конфигурацию и SID. Ответ службы проверяется отдельно в окне.",
                ),
                SERVICE_STOPPED if require_running => Err(
                    "Служба остановлена. Запустите её из совместимого комплекта, затем нажмите «Проверить».",
                ),
                SERVICE_STOPPED => Ok(
                    "Эта версия установлена, но остановлена. Для запуска выберите «Установить / запустить» от администратора.",
                ),
                _ => Err("SCM сообщает о переходном состоянии службы. Повторите проверку позже."),
            };
        }
        if GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err("SCM не разрешил проверить регистрацию VpnGuardService.");
        }
        if require_running {
            return Err("Служба не найдена. Проверьте установку. Состояние запрета неизвестно.");
        }
        match fs::symlink_metadata(dir) {
            Ok(_) => {
                return Err(
                    "Каталог VPN Guard Block уже существует. Проверьте оставшиеся файлы, они сохранены.",
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err("Нет доступа к каталогу установки в Program Files."),
        }
        if !admin() {
            return Err(
                "Служба не установлена. Нужны права администратора для проверки WFP и регистрации в SCM.",
            );
        }
        let access = OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if access == 0 {
            return Err("SCM запрещает создание новой службы.");
        }
        drop(Sc(access));
    }
    require_clean_wfp().map_err(|_|"Не подтверждено отсутствие объектов VPN Guard в WFP. Возможны конфликт, неполный набор или ошибка доступа.")?;
    Ok(
        "BFE работает. Служба отсутствует, каталог свободен, SCM разрешает создание, объекты WFP отсутствуют.",
    )
}
pub fn readiness() -> String {
    readiness_message(check_install(false))
}
fn readiness_message(check: Result<&str>) -> String {
    let (label, result) = match check {
        Ok(s) => ("Проверка пройдена", s),
        Err(s) => ("Проверка не пройдена", s),
    };
    format!(
        "Проверка установки • без изменений\n\n{label}\n{result}\n\nУстанавливайте только в изолированной ВМ с проверенным откатом. Проверка не подтверждает защиту VPN. Запись правил в журнал не меняет трафик."
    )
}

fn wait_removed(mgr: &Sc) -> Result<()> {
    // SAFETY: user mode. The manager outlives each synchronous query. Close each returned handle.
    unsafe {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let name = w(NAME);
            let h = OpenServiceW(mgr.0, name.as_ptr(), SERVICE_QUERY_STATUS);
            if h == 0 && GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST {
                break;
            }
            if h != 0 {
                drop(Sc(h))
            }
            if Instant::now() >= until {
                return Err(
                    "SCM не подтвердил отсутствие службы. Каталог сохранён. Повторите проверку установки.",
                );
            }
            std::thread::sleep(Duration::from_millis(100))
        }
    }
    Ok(())
}

const LEFTOVER: &str = r"Откат не завершён. Проверьте регистрацию службы и файлы в C:\Program Files\VPN Guard Block. До проверки не повторяйте установку.";

fn copy_verified(exe: &Path, file: &Path) -> Result<()> {
    let dir = file.parent().ok_or(FOREIGN)?;
    if !plain(dir, true) || !plain(exe, false) {
        return Err(LEFTOVER);
    }
    if write_image(exe, file).is_err() || !plain(file, false) || !identical(exe, file) {
        // create_new may have lost a race. Never unlink an unverified destination.
        fs::remove_dir(dir).map_err(|_| LEFTOVER)?;
        return Err("Не удалось скопировать службу. Пустой каталог удалён.");
    }
    Ok(())
}

fn cleanup_image(exe: &Path, file: &Path) -> Result<()> {
    let dir = file.parent().ok_or(FOREIGN)?;
    if !plain(dir, true) || !plain(file, false) || !identical(exe, file) {
        return Err(LEFTOVER);
    }
    fs::remove_file(file)
        .and_then(|_| fs::remove_dir(dir))
        .map_err(|_| LEFTOVER)
}

pub fn manage(action: Action) -> Result<&'static str> {
    if !admin() || crate::bridge::target() != Ok(None) {
        return Err("Откройте основное окно с правами администратора.");
    }
    if action == Action::Install {
        check_install(false)?;
    }
    let file = target()?;
    let dir = file.parent().ok_or(FOREIGN)?;
    let cmd = w(&format!("\"{}\" --block-only", file.display()));
    let exe = std::env::current_exe().map_err(|_| FOREIGN)?;
    let name = w(NAME);
    let rights =
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START | SERVICE_STOP | 0x10000;
    // SAFETY: user mode. All handles are checked before wrapping. SCM copies
    // UTF-16 inputs synchronously. Null account selects LocalSystem.
    unsafe {
        let m = OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if m == 0 {
            return Err("Нет доступа к диспетчеру служб Windows.");
        }
        let mgr = Sc(m);
        let existing = OpenServiceW(mgr.0, name.as_ptr(), rights);
        if existing == 0 {
            if GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST || action != Action::Install {
                return Err("Служба не найдена или нет доступа к SCM.");
            }
            require_clean_wfp().map_err(|_| DIRTY)?;
            fs::create_dir(dir).map_err(|_|"Не удалось создать новый каталог в Program Files. Существующие файлы сохранены.")?;
            copy_verified(&exe, &file)?;
            let h = CreateServiceW(
                mgr.0,
                name.as_ptr(),
                w("VPN Guard Block").as_ptr(),
                rights | SERVICE_CHANGE_CONFIG,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                cmd.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            );
            if h == 0 {
                // A concurrent registration may already reference this image.
                wait_removed(&mgr)?;
                cleanup_image(&exe, &file)?;
                return Err("SCM отклонил установку. Регистрация отсутствует, копия удалена.");
            }
            let svc = Sc(h);
            let sid = SERVICE_SID_INFO {
                dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
            };
            if ChangeServiceConfig2W(
                svc.0,
                SERVICE_CONFIG_SERVICE_SID_INFO,
                (&sid as *const SERVICE_SID_INFO).cast(),
            ) == 0
                || config(&svc, &cmd).is_err()
            {
                if DeleteService(svc.0) == 0 {
                    return Err(
                        "Откат не завершён. SCM не подтвердил конфигурацию и отклонил удаление. Возможен автозапуск. Восстановите снимок ВМ.",
                    );
                }
                drop(svc);
                wait_removed(&mgr)?;
                cleanup_image(&exe, &file)?;
                return Err("SCM не подтвердил конфигурацию. Регистрация и копия удалены.");
            }
            start(&svc).map_err(|_|"Служба зарегистрирована с автозапуском. Запуск или ответ не подтверждён. Нажмите «Проверить установку», затем «Установить / запустить».")?;
            return Ok("Служба ответила. Установка не включает защиту VPN.");
        }
        let svc = Sc(existing);
        config(&svc, &cmd)?;
        if !plain(dir, true) || !plain(&file, false) || !identical(&exe, &file) {
            return Err(FOREIGN);
        }
        start(&svc)?;
        if action == Action::Install {
            return Ok("Служба этой версии уже запущена.");
        }
        if action == Action::Remove {
            require_clean_wfp().map_err(|_| DIRTY)?;
        }
        stop(&svc)?;
        if action == Action::Restart {
            start(&svc)?;
            return Ok("Служба перезапущена. Обновлены сведения WFP.");
        }
        if require_clean_wfp().is_err() {
            start(&svc).map_err(|_|"Очистка WFP и повторный запуск не подтверждены. Служба не удалена. Проверьте установку и фильтры.")?;
            return Err(DIRTY);
        }
        if DeleteService(svc.0) == 0 {
            start(&svc).map_err(|_|"SCM отклонил удаление. Повторный запуск не подтверждён. Нажмите «Проверить установку».")?;
            return Err("Удаление отклонено. Служба запущена повторно.");
        }
        drop(svc);
        wait_removed(&mgr)?;
        let until = Instant::now() + Duration::from_secs(5);
        let leftover =
            "SCM удалил службу. Проверьте оставшиеся файлы в Program Files\\VPN Guard Block.";
        loop {
            if !plain(dir, true) || !plain(&file, false) || !identical(&exe, &file) {
                return Err(leftover);
            }
            if fs::remove_file(&file).is_ok() {
                break;
            }
            if Instant::now() >= until {
                return Err(leftover);
            }
            std::thread::sleep(Duration::from_millis(100))
        }
        fs::remove_dir(dir).map_err(|_| leftover)?;
        require_clean_wfp().map_err(|_| DIRTY)?;
        Ok("Служба удалена. Файлы службы и объекты WFP отсутствуют. Черновики сохранены.")
    }
}
fn identical(a: &Path, b: &Path) -> bool {
    matches!((fs::read(a),fs::read(b)),(Ok(x),Ok(y)) if x==y&&!x.is_empty())
}

// Create a fresh file with inherited Program Files permissions. Do not copy
// the source security descriptor from a user-writable extraction folder.
fn write_image(exe: &Path, dest: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let bytes = fs::read(exe)?;
    let mut dst = fs::File::create_new(dest)?;
    dst.write_all(&bytes)?;
    dst.sync_all()
}
#[cfg(test)]
#[test]
fn existing_files_are_never_replaced() {
    let exe = std::env::current_exe().unwrap();
    let dir = std::env::temp_dir().join(format!("vg-setup-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("fixture.bin");
    fs::write(&file, b"foreign").unwrap();
    assert!(write_image(&exe, &file).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"foreign");
    fs::remove_file(&file).unwrap();
    write_image(&exe, &file).unwrap();
    assert!(identical(&exe, &file));
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
}
#[test]
fn rollback_preserves_changed_image_and_unrelated_files() {
    let exe = std::env::current_exe().unwrap();
    let dir = std::env::temp_dir().join(format!("vg-rollback-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join("fixture.bin");
    fs::write(&file, b"foreign").unwrap();
    assert!(copy_verified(&exe, &file).is_err());
    assert!(cleanup_image(&exe, &file).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"foreign");
    fs::remove_file(&file).unwrap();
    copy_verified(&exe, &file).unwrap();
    let other = dir.join("other");
    fs::write(&other, b"keep").unwrap();
    assert!(cleanup_image(&exe, &file).is_err());
    assert_eq!(fs::read(&other).unwrap(), b"keep");
    assert!(!file.exists());
    fs::remove_file(other).unwrap();
    copy_verified(&exe, &file).unwrap();
    cleanup_image(&exe, &file).unwrap();
    assert!(!dir.exists());
}

#[test]
fn readiness_distinguishes_failure_from_protection() {
    for (result, label) in [
        (Err("Нет доступа"), "Проверка не пройдена"),
        (Ok("SCM"), "Проверка пройдена"),
    ] {
        let message = readiness_message(result);
        assert!(message.contains(label));
        assert!(message.contains(result.unwrap_or_else(|e| e)));
        assert!(message.contains("не подтверждает защиту VPN"));
    }
}

#[test]
fn cancelled_or_denied_elevation_does_not_authorize_close() {
    for rc in [0, 5, 32] {
        assert!(elevation_result(rc).is_err());
    }
    assert!(elevation_result(33).is_ok());
}
