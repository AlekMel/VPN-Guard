// SPDX-License-Identifier: GPL-3.0-only
//! Independent negative checks before using the lab writer. None proves the
//! loaded image or authorizes a packet.
use super::*;
use std::fs::File;
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use windows_sys::Win32::Security::WinTrust::*;

const IMAGE: &str = r"C:\Windows\System32\drivers\VpnGuard.sys";
fn registered_path(value: &str) -> bool {
    [
        IMAGE,
        r"\SystemRoot\System32\drivers\VpnGuard.sys",
        r"\??\C:\Windows\System32\drivers\VpnGuard.sys",
    ]
    .iter()
    .any(|p| value.eq_ignore_ascii_case(p))
}

pub(super) fn registered() -> bool {
    // SAFETY: user mode. Both SCM handles are closed after synchronous queries.
    // The aligned buffer owns the path; bounds and termination are checked.
    unsafe {
        let mgr = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if mgr == 0 {
            return false;
        }
        let svc = OpenServiceW(
            mgr,
            wide("VpnGuard").as_ptr(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        );
        CloseServiceHandle(mgr);
        if svc == 0 {
            return false;
        }
        let mut status = zeroed::<SERVICE_STATUS>();
        let mut buf = [0usize; 1024];
        let ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        let ok = QueryServiceStatus(svc, &mut status) != 0
            && QueryServiceConfigW(svc, ptr, size_of_val(&buf) as u32, &mut needed) != 0;
        CloseServiceHandle(svc);
        if !ok
            || status.dwServiceType != SERVICE_KERNEL_DRIVER
            || status.dwCurrentState != SERVICE_RUNNING
            || (*ptr).dwServiceType != SERVICE_KERNEL_DRIVER
        {
            return false;
        }
        let start = (*ptr).lpBinaryPathName as usize;
        let base = buf.as_ptr() as usize;
        let end = base + size_of_val(&buf);
        if start < base + size_of::<QUERY_SERVICE_CONFIGW>() || start >= end || start % 2 != 0 {
            return false;
        }
        let units = std::slice::from_raw_parts((*ptr).lpBinaryPathName, (end - start) / 2);
        let Some(n) = units.iter().position(|v| *v == 0) else {
            return false;
        };
        String::from_utf16(&units[..n]).is_ok_and(|s| registered_path(&s))
    }
}
pub(super) fn discovery_signature(file: &File, path: &str) -> bool {
    same_path(file, path) && embedded_signature(file, path) && same_path(file, path)
}
fn embedded_signature(file: &File, path: &str) -> bool {
    verify(file, path, None)
}

pub(super) fn publisher_matches(file: &File, path: &str, expected: [u8; 32]) -> bool {
    if expected == [0; 32] || !same_path(file, path) {
        return false;
    }
    verify(file, path, Some(expected)) && same_path(file, path)
}
fn same_path(file: &File, path: &str) -> bool {
    let mut buffer = [0u16; 1024];
    // SAFETY: user mode. Synchronous output to the live UTF-16 buffer, the
    // approved image handle and its parent directories remain open.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle() as HANDLE,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            VOLUME_NAME_DOS,
        )
    } as usize;
    len > 0
        && len < buffer.len()
        && String::from_utf16(&buffer[..len]).is_ok_and(|s| {
            s.strip_prefix(r"\\?\")
                .is_some_and(|s| s.eq_ignore_ascii_case(path))
        })
}

// SAFETY: caller owns a successful WinTrust VERIFY state until this returns.
unsafe fn signer_pin(state: HANDLE) -> Option<[u8; 32]> {
    use windows_sys::Win32::{
        Security::Cryptography::CRYPT_INTEGER_BLOB,
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    };
    type Provider = unsafe extern "system" fn(HANDLE) -> *mut CRYPT_PROVIDER_DATA;
    // SAFETY: user mode. WinVerifyTrustEx imports wintrust.dll for the lifetime
    // of this module. The helper uses the SDK ABI. All provider-owned data is
    // borrowed synchronously before CLOSE. No certificate pointer escapes.
    unsafe {
        let dll = GetModuleHandleW(wide("wintrust.dll").as_ptr());
        if dll == 0 {
            return None;
        }
        let address = GetProcAddress(dll, c"WTHelperProvDataFromStateData".as_ptr().cast())?;
        let provider =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Provider>(address);
        let data = provider(state).as_ref()?;
        if (data.cbStruct as usize) < size_of::<CRYPT_PROVIDER_DATA>()
            || data.dwError != 0
            || data.csSigners != 1
        {
            return None;
        }
        let signer = data.pasSigners.as_ref()?;
        if (signer.cbStruct as usize) < size_of::<CRYPT_PROVIDER_SGNR>()
            || signer.dwError != 0
            || signer.dwSignerType & SGNR_TYPE_TIMESTAMP != 0
            || signer.csCertChain == 0
        {
            return None;
        }
        let leaf = signer.pasCertChain.as_ref()?;
        if (leaf.cbStruct as usize) < size_of::<CRYPT_PROVIDER_CERT>()
            || leaf.dwError != 0
            || leaf.fTestCert != 0
            || leaf.fSelfSigned != 0
            || leaf.fTrustedRoot != 0
        {
            return None;
        }
        let context = leaf.pCert.as_ref()?;
        let cert = context.pCertInfo.as_ref()?;
        let signed = signer.psSigner.as_ref()?;
        let same = |a: CRYPT_INTEGER_BLOB, b: CRYPT_INTEGER_BLOB| {
            (1..=65536).contains(&a.cbData)
                && a.cbData == b.cbData
                && !a.pbData.is_null()
                && !b.pbData.is_null()
                && std::slice::from_raw_parts(a.pbData, a.cbData as usize)
                    == std::slice::from_raw_parts(b.pbData, b.cbData as usize)
        };
        if !same(cert.Issuer, signed.Issuer)
            || !same(cert.SerialNumber, signed.SerialNumber)
            || context.pbCertEncoded.is_null()
            || !(1..=1_048_576).contains(&context.cbCertEncoded)
        {
            return None;
        }
        Some(sha256(std::slice::from_raw_parts(
            context.pbCertEncoded,
            context.cbCertEncoded as usize,
        )))
    }
}
fn verify(file: &File, path: &str, expected: Option<[u8; 32]>) -> bool {
    let path = wide(path);
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: user mode. Provider has a live path and a borrowed file handle
    // through VERIFY and CLOSE. No UI, online fetch or revocation fallback.
    unsafe {
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: file.as_raw_handle() as isize,
            ..zeroed()
        };
        let mut state = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
            dwStateAction: WTD_STATEACTION_VERIFY,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
            ..zeroed()
        };
        let ok = WinVerifyTrustEx(-1, &mut action, &mut state) == 0 && state.hWVTStateData != 0;
        let matches = ok && expected.is_none_or(|pin| signer_pin(state.hWVTStateData) == Some(pin));
        state.dwStateAction = WTD_STATEACTION_CLOSE;
        let closed = WinVerifyTrustEx(-1, &mut action, &mut state) == 0;
        matches && closed
    }
}
pub(super) fn hold_image() -> Result<Vec<File>> {
    if !scm::service_token() || !registered() {
        return Err(Error::Access);
    }
    let mut held = Vec::new();
    for dir in [
        r"C:\Windows",
        r"C:\Windows\System32",
        r"C:\Windows\System32\drivers",
    ] {
        let h = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .map_err(|_| Error::Unverified)?;
        let m = h.metadata().map_err(|_| Error::Unverified)?;
        if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::Unverified);
        }
        held.push(h)
    }
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(IMAGE)
        .map_err(|_| Error::Unverified)?;
    let m = file.metadata().map_err(|_| Error::Unverified)?;
    if !m.is_file()
        || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !embedded_signature(&file, IMAGE)
    {
        return Err(Error::Unverified);
    }
    held.push(file);
    Ok(held)
}

// Only one non-inherited ACCESS_ALLOWED_ACE for LocalSystem with full control.
// Never derive trust from a name or from a permissive inherited descriptor.
fn system_ace(ace: &[u8]) -> bool {
    if ace.len() != 20 || ace[..4] != [0, 0, 20, 0] || ace[8..] != scm::SYSTEM_SID {
        return false;
    }
    matches!(
        u32::from_le_bytes(ace[4..8].try_into().unwrap()),
        FILE_ALL_ACCESS | GENERIC_ALL
    )
}
pub(super) fn acl(device: &Handle) -> bool {
    // SAFETY: user mode. Query an owned handle. Windows owns the validated
    // ACL inside the returned descriptor through the bounded ACE copy.
    unsafe {
        let mut descriptor = null_mut();
        let mut dacl = null_mut();
        if GetSecurityInfo(
            device.0,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        ) != 0
            || descriptor.is_null()
        {
            return false;
        }
        let mut ace = null_mut();
        let ok = !dacl.is_null()
            && IsValidAcl(dacl) != 0
            && (*dacl).AceCount == 1
            && GetAce(dacl, 0, &mut ace) != 0
            && !ace.is_null()
            && (*ace.cast::<ACE_HEADER>()).AceSize == 20
            && system_ace(std::slice::from_raw_parts(ace.cast::<u8>(), 20));
        LocalFree(descriptor);
        ok
    }
}

#[test]
fn wrong_image_and_broader_access_denied() {
    assert!(registered_path(IMAGE));
    for v in [
        r"D:\Windows\System32\drivers\VpnGuard.sys",
        r"C:\Windows\System32\drivers\VpnGuard.sys.bak",
        r"\SystemRoot\System32\drivers\..\VpnGuard.sys",
        "",
    ] {
        assert!(!registered_path(v))
    }
    let mut ace = vec![0, 0, 20, 0];
    ace.extend(FILE_ALL_ACCESS.to_le_bytes());
    ace.extend(scm::SYSTEM_SID);
    assert!(system_ace(&ace));
    for index in 0..ace.len() {
        let mut b = ace.clone();
        b[index] ^= 1;
        assert!(!system_ace(&b))
    }
    assert!(!system_ace(&ace[..19]));
    assert!(hold_image().is_err());
}
#[test]
fn unsigned_local_test_image_is_not_device_proof() {
    let path = std::env::current_exe().unwrap();
    let file = File::open(&path).unwrap();
    assert!(!embedded_signature(&file, path.to_str().unwrap()));
    assert!(!publisher_matches(&file, path.to_str().unwrap(), [1; 32]));
}

#[test]
fn loaded_driver_requires_one_complete_match() {
    let name = "VpnGuard.sys";
    let good = (1, name, IMAGE);
    assert_eq!(unique_module([good]), Some(1));
    for bad in [
        (0, name, IMAGE),
        (2, name, r"D:\VpnGuard.sys"),
        (3, "other.sys", IMAGE),
        (4, name, IMAGE),
        (5, "", ""),
    ] {
        assert_eq!(unique_module([good, bad]), None);
    }
    assert_eq!(
        unique_module([(7, "other.sys", r"\SystemRoot\other.sys")]),
        None
    );
}

fn unique_module<'a>(
    entries: impl IntoIterator<Item = (usize, &'a str, &'a str)>,
) -> Option<usize> {
    let mut found = None;
    for (base, name, path) in entries {
        if base == 0 || name.is_empty() || path.is_empty() {
            return None;
        }
        let target = name.eq_ignore_ascii_case("VpnGuard.sys");
        if target != registered_path(path) || (target && found.replace(base).is_some()) {
            return None;
        }
    }
    found
}

// Correlate two kernel inventories. Never export addresses, enable privileges,
// or interpret agreement as proof of the contents of a mapped image.
pub(super) fn loaded_base() -> Result<usize> {
    use windows_sys::Win32::System::ProcessStatus::*;
    let mut bases = vec![std::ptr::null_mut(); 4096];
    let capacity = std::mem::size_of_val(&bases[..]) as u32;
    let mut bytes = 0;
    // SAFETY: user mode, synchronous writes bounded by allocated byte capacity.
    if unsafe { K32EnumDeviceDrivers(bases.as_mut_ptr(), capacity, &mut bytes) } == 0
        || bytes > capacity
        || bytes as usize % size_of::<usize>() != 0
    {
        return Err(Error::Unavailable);
    }
    let mut entries = Vec::new();
    for base in &bases[..bytes as usize / size_of::<usize>()] {
        if base.is_null() {
            return Err(Error::Access);
        }
        let read =
            |query: unsafe extern "system" fn(*const core::ffi::c_void, *mut u16, u32) -> u32| {
                let mut buf = [0u16; 1024];
                // SAFETY: synchronous user-mode query. The opaque base is only
                // passed back to PSAPI, never dereferenced by this process.
                let n = unsafe { query(*base, buf.as_mut_ptr(), buf.len() as u32) } as usize;
                if n == 0 || n >= buf.len() || buf[n] != 0 || buf[..n].contains(&0) {
                    return Err(Error::Unavailable);
                }
                String::from_utf16(&buf[..n]).map_err(|_| Error::Unavailable)
            };
        entries.push((
            *base as usize,
            read(K32GetDeviceDriverBaseNameW)?,
            read(K32GetDeviceDriverFileNameW)?,
        ));
    }
    unique_module(
        entries
            .iter()
            .map(|(base, name, path)| (*base, name.as_str(), path.as_str())),
    )
    .ok_or(Error::Unverified)
}

#[test]
#[ignore = "requires two independently fingerprinted local signed files"]
fn offline_publisher_control() {
    fn control(which: &str) -> (String, [u8; 32]) {
        let path = std::env::var(format!("VG_EXE_{which}")).unwrap();
        let hex = std::env::var(format!("VG_PIN_{which}")).unwrap();
        assert_eq!(hex.len(), 64);
        let pin = std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap());
        (path, pin)
    }
    let (a, expected) = control("A");
    let (b, foreign) = control("B");
    assert_ne!(expected, foreign);
    let file = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&a)
        .unwrap();
    assert!(publisher_matches(&file, &a, expected));
    assert!(!publisher_matches(&file, &a, foreign));
    assert!(!publisher_matches(&file, &a, [0; 32]));
    let mut altered = expected;
    altered[31] ^= 1;
    assert!(!publisher_matches(&file, &a, altered));
    let other = File::open(&b).unwrap();
    assert!(publisher_matches(&other, &b, foreign));
    assert!(!publisher_matches(&other, &b, expected));
    assert!(!publisher_matches(&other, &a, expected));
    let unsigned = std::env::current_exe().unwrap();
    let test = File::open(&unsigned).unwrap();
    assert!(!publisher_matches(
        &test,
        unsigned.to_str().unwrap(),
        expected
    ));
    assert!(!publisher_matches(&test, &a, expected));
    instance::signed_profile_control(&file, &a, expected, foreign);
}
