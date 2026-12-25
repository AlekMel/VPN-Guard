// SPDX-License-Identifier: GPL-3.0-only
use std::mem::{size_of, zeroed};
use std::ptr::null;
use windows_sys::Win32::{
    Foundation::*,
    NetworkManagement::IpHelper::*,
    System::{Diagnostics::ToolHelp::*, Services::*, SystemInformation::*},
};
pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn time() -> String {
    // SAFETY: user mode, synchronous write to a live SYSTEMTIME.
    unsafe {
        let mut t = zeroed();
        GetLocalTime(&mut t);
        format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
    }
}
fn service(name: &str) -> &'static str {
    // SAFETY: user mode. Query-only handles owned until closed, status and name live through calls.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm == 0 {
            return "Нет доступа";
        }
        let h = OpenServiceW(scm, w(name).as_ptr(), SERVICE_QUERY_STATUS);
        let err = GetLastError();
        CloseServiceHandle(scm);
        if h == 0 {
            return if err == ERROR_SERVICE_DOES_NOT_EXIST {
                "Нет регистрации"
            } else {
                "Нет данных"
            };
        }
        let mut s = zeroed();
        let ok = QueryServiceStatus(h, &mut s);
        CloseServiceHandle(h);
        if ok == 0 {
            "Нет данных"
        } else {
            match s.dwCurrentState {
                SERVICE_RUNNING => "Работает",
                SERVICE_STOPPED => "Остановлена",
                _ => "Переход",
            }
        }
    }
}
fn running() -> &'static str {
    // SAFETY: user mode. Snapshot remains open throughout enumeration, entry advertises actual size.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return "Нет данных";
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        let mut result = "Нет данных";
        while ok != 0 {
            let name = String::from_utf16_lossy(&e.szExeFile);
            if name
                .trim_end_matches('\0')
                .eq_ignore_ascii_case("v2rayN.exe")
            {
                result = "Запущен";
                break;
            }
            ok = Process32NextW(h, &mut e);
            if ok == 0 && GetLastError() == ERROR_NO_MORE_FILES {
                result = "Не обнаружен"
            }
        }
        CloseHandle(h);
        result
    }
}
pub struct Probe {
    pub driver: &'static str,
    pub service: &'static str,
    pub vpn: &'static str,
    pub wifi: Vec<(String, bool, String)>,
    pub time: String,
}
impl Probe {
    pub fn read() -> Self {
        let mut wifi = vec![];
        // SAFETY: user mode. GetIfTable2 allocates NumEntries rows. Copy fixed aliases before freeing once.
        unsafe {
            let mut p = std::ptr::null_mut();
            if GetIfTable2(&mut p) == 0 && !p.is_null() {
                for row in std::slice::from_raw_parts((*p).Table.as_ptr(), (*p).NumEntries as usize)
                {
                    if row.Type == 71 {
                        let g = row.InterfaceGuid;
                        let b = g.data4;
                        wifi.push((
                            String::from_utf16_lossy(&row.Alias)
                                .trim_end_matches('\0')
                                .into(),
                            row.OperStatus == 1,
                            format!(
                                "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                                g.data1, g.data2, g.data3, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
                            ),
                        ))
                    }
                }
                FreeMibTable(p.cast());
            }
        }
        Self {
            wifi,
            driver: service("VpnGuard"),
            service: service("VpnGuardService"),
            vpn: running(),
            time: time(),
        }
    }
}

use std::{
    fs::File,
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    ptr::null_mut,
};
use windows_sys::Win32::{
    Security::{Authorization::*, Cryptography::*, WinTrust::*, *},
    Storage::FileSystem::*,
    System::Threading::*,
    UI::Controls::Dialogs::*,
};
pub fn sid() -> Option<String> {
    // SAFETY: user mode. Aligned TOKEN_USER buffer includes space for SID and stays alive during conversion.
    // The returned UTF-16 allocation is copied before LocalFree. Each acquired handle is closed once.
    unsafe {
        let mut token = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut data = [0u64; 128];
        let mut len = 0;
        let ok = GetTokenInformation(token, TokenUser, data.as_mut_ptr().cast(), 1024, &mut len);
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let mut text = null_mut();
        if ConvertSidToStringSidW((*data.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text) == 0 {
            return None;
        }
        let mut n = 0;
        while *text.add(n) != 0 {
            n += 1
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Some(result)
    }
}
pub fn choose(h: HWND, exe: bool) -> Result<Option<String>, &'static str> {
    let mut buf = [0u16; 32768];
    let filter = w(if exe {
        "Приложения Windows\0*.exe\0"
    } else {
        "Политика TOML\0*.toml\0"
    });
    // SAFETY: user mode. Dialog owns no memory. Filter has a double NUL, output length is in UTF-16 units.
    unsafe {
        let mut dlg = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: h,
            lpstrFilter: filter.as_ptr(),
            lpstrFile: buf.as_mut_ptr(),
            nMaxFile: buf.len() as u32,
            Flags: OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_DONTADDTORECENT,
            ..zeroed()
        };
        if GetOpenFileNameW(&mut dlg) == 0 {
            return if CommDlgExtendedError() == 0 {
                Ok(None)
            } else {
                Err("Ошибка диалога выбора файла.")
            };
        }
    }
    let n = buf
        .iter()
        .position(|v| *v == 0)
        .ok_or("Слишком длинный путь.")?;
    Ok(Some(
        String::from_utf16(&buf[..n]).map_err(|_| "Неверный путь.")?,
    ))
}
pub(crate) fn local(path: &str) -> Option<File> {
    if !super::store::local_path(path) {
        return None;
    }
    // SAFETY: user mode. The local drive root is a valid NUL-terminated string for this synchronous query.
    if unsafe { GetDriveTypeW(w(&path[..3]).as_ptr()) } != 3 {
        return None;
    }
    let mut p = std::path::PathBuf::new();
    for part in std::path::Path::new(path).components().skip(2) {
        if p.as_os_str().is_empty() {
            p.push(&path[..3])
        }
        p.push(part);
        if p.symlink_metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
    }
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()
}
pub fn policy(path: &str) -> (String, u8) {
    let mut buf = vec![];
    if !path.to_ascii_lowercase().ends_with(".toml")
        || local(path)
            .and_then(|f| f.take(262145).read_to_end(&mut buf).ok())
            .is_none()
        || buf.len() > 262144
    {
        return ("Нужен локальный TOML до 256 КиБ.".into(), 2);
    }
    match guard_config::parse(&buf).and_then(|d| d.validate(0).map(|_| ())) {
        Ok(()) => ("Проверено без применения.".into(), 0),
        Err(e) => (
            format!("{}  •  {:?}\n{}", e.path, e.kind, e.advice()),
            match e.kind {
                guard_config::ErrorKind::EvidenceMissing => 6,
                guard_config::ErrorKind::Unsupported => 5,
                _ => 2,
            },
        ),
    }
}
pub fn inspect(path: &str, signer: bool) -> Option<(u128, String, String)> {
    if !path.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let file = local(path)?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 134217728 {
        return None;
    }
    let mut data = Vec::new();
    (&file).take(134217729).read_to_end(&mut data).ok()?;
    let pe = u32::from_le_bytes(data.get(60..64)?.try_into().ok()?) as usize;
    if data.len() as u64 != meta.len()
        || !data.starts_with(b"MZ")
        || data.get(pe..pe + 4)? != b"PE\0\0"
    {
        return None;
    }
    // SAFETY: user mode. File stays open and immutable through the synchronous query.
    let identity = unsafe {
        let mut info = zeroed();
        if GetFileInformationByHandle(file.as_raw_handle() as isize, &mut info) == 0 {
            return None;
        }
        (u128::from(info.dwVolumeSerialNumber) << 64)
            | (u128::from(info.nFileIndexHigh) << 32)
            | u128::from(info.nFileIndexLow)
    };
    let publisher = if signer {
        publisher(&file, path).unwrap_or_else(|| "не подтверждён локально".into())
    } else {
        String::new()
    };
    Some((identity, super::store::digest(&data), publisher))
}
fn publisher(file: &File, path: &str) -> Option<String> {
    verified_leaf(file, path, |cert| {
        let mut buf = [0u16; 512];
        // SAFETY: user mode. The verified leaf is borrowed until CLOSE and the buffer is local.
        let n = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                null(),
                buf.as_mut_ptr(),
                512,
            )
        };
        (2..=512)
            .contains(&n)
            .then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
    })
}

pub(crate) fn certificate(file: &File, path: &str) -> Option<[u8; 32]> {
    verified_leaf(file, path, |cert| {
        if cert.pbCertEncoded.is_null() || !(1..=1_048_576).contains(&cert.cbCertEncoded) {
            return None;
        }
        // SAFETY: user mode. WinTrust owns these DER bytes through the synchronous callback.
        let der =
            unsafe { std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize) };
        Some(guard_driver_api::sha256(der))
    })
}

fn verified_leaf<T>(
    file: &File,
    path: &str,
    read: impl FnOnce(&CERT_CONTEXT) -> Option<T>,
) -> Option<T> {
    let path = w(path);
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: user mode. Both file and path outlive the provider operation. Provider pointers
    // are read only before CLOSE and only for a valid non-empty chain. No network retrieval.
    unsafe {
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: file.as_raw_handle() as isize,
            ..zeroed()
        };
        let mut trust = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
            ..zeroed()
        };
        let ok = WinVerifyTrustEx(-1, &mut action, &mut trust);
        let result = (|| {
            if ok != 0 || trust.hWVTStateData == 0 {
                return None;
            }
            let p = WTHelperProvDataFromStateData(trust.hWVTStateData);
            if p.is_null() {
                return None;
            }
            let s = WTHelperGetProvSignerFromChain(p, 0, 0, 0).as_ref()?;
            if s.csCertChain == 0 {
                return None;
            }
            let cert = s.pasCertChain.as_ref()?.pCert;
            read(cert.as_ref()?)
        })();
        trust.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(-1, &mut action, &mut trust);
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspect_own_image_and_token() {
        let exe = std::env::current_exe().unwrap();
        let (id, hash, _) = inspect(exe.to_str().unwrap(), true).unwrap();
        assert_ne!(id, 0);
        assert_eq!(hash.len(), 64);
        assert!(sid().unwrap().starts_with("S-1-"));
        assert!(inspect(r"\\server\share\file.exe", false).is_none());
    }
}
