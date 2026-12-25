// SPDX-License-Identifier: GPL-3.0-only
//! Standalone test crate, never linked into guard-ui. Run via test_profile_fileid.py.
#![allow(dead_code)]
use std::{
    fs,
    os::windows::{fs::MetadataExt, io::AsRawHandle},
    path::Path,
    process::Command,
};
use windows_sys::Win32::Storage::FileSystem::*;

#[path = "../crates/guard-ui/src/bridge.rs"]
mod bridge;
#[path = "../crates/guard-ui/src/probe.rs"]
mod real_probe;
#[path = "../crates/guard-ui/src/setup.rs"]
mod setup;
#[path = "../crates/guard-ui/src/store.rs"]
mod store;
#[path = "../crates/guard-ui/src/ui.rs"]
mod ui;
fn timestamp() -> u64 {
    std::time::UNIX_EPOCH.elapsed().unwrap().as_secs()
}
fn report() -> String {
    panic!("no live diagnostics in this test")
}

const APP: &str = r"C:\Program Files\VGTestOnly\App.exe";
const VPN: &str = r"C:\Program Files\VGTestOnly\Transport.exe";

// The profile format requires System32 or Program Files. Only this test crate
// resolves these two logical paths to physical copies in the child's private cwd.
// WinTrust receives the actual path and open handle of that same physical file.
mod probe {
    pub(crate) use super::real_probe::*;
    fn physical(path: &str) -> Option<String> {
        let name = match path {
            super::APP => "App.exe",
            super::VPN => "Transport.exe",
            _ => return None,
        };
        std::env::current_dir()
            .ok()?
            .join(name)
            .to_str()
            .map(str::to_owned)
    }
    pub(crate) fn local(path: &str) -> Option<std::fs::File> {
        super::real_probe::local(&physical(path)?)
    }
    pub(crate) fn certificate(file: &std::fs::File, path: &str) -> Option<[u8; 32]> {
        super::real_probe::certificate(file, &physical(path)?)
    }
}

#[link(name = "user32")]
unsafe extern "system" {
    fn CreateDesktopW(
        name: *const u16,
        device: *const u16,
        mode: *const std::ffi::c_void,
        flags: u32,
        access: u32,
        security: *const std::ffi::c_void,
    ) -> isize;
    fn CloseDesktop(desk: isize) -> i32;
}

fn identity(path: &Path) -> String {
    let f = fs::File::open(path).unwrap();
    // SAFETY: user mode. Synchronous query on an owned file into a full FILE_ID_INFO.
    unsafe {
        let mut id: FILE_ID_INFO = std::mem::zeroed();
        assert_ne!(
            GetFileInformationByHandleEx(
                f.as_raw_handle() as isize,
                FileIdInfo,
                (&raw mut id).cast(),
                size_of::<FILE_ID_INFO>() as u32
            ),
            0
        );
        format!(
            "{:016x}{:032x}",
            id.VolumeSerialNumber,
            u128::from_le_bytes(id.FileId.Identifier)
        )
    }
}
fn pin(path: &Path) -> String {
    let name = path.to_str().unwrap();
    let f = real_probe::local(name).unwrap();
    let bytes = real_probe::certificate(&f, name)
        .expect("fixture needs a locally valid embedded signature");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn snapshot(path: &Path) -> (String, u64, Vec<u8>) {
    (
        identity(path),
        fs::metadata(path).unwrap().last_write_time(),
        fs::read(path).unwrap(),
    )
}
#[test]
fn signed_replacement() {
    use std::ptr::null;
    let key = std::time::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_nanos()
        .to_string();
    let root = std::env::current_dir()
        .unwrap()
        .join(format!("cert-shot-{key}"));
    fs::create_dir(&root).unwrap();
    let app = root.join("App.exe");
    let vpn = root.join("Transport.exe");
    fs::copy(std::env::var_os("VG_SOURCE_A").unwrap(), &app).unwrap();
    fs::copy(std::env::var_os("VG_SOURCE_B").unwrap(), &vpn).unwrap();
    let signer = pin(&app);
    let other = pin(&vpn);
    let profile = root.join("VpnGuard/tcp-profile.txt");
    let name = real_probe::w(&format!("vg-cert-{key}"));
    // SAFETY: user mode. Unique name valid through creation. No switch access.
    let desk = unsafe { CreateDesktopW(name.as_ptr(), null(), null(), 0, 0xc3, null()) };
    assert_ne!(desk, 0);
    let run = |phase: &str| {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ui::tcp::capture::reopen::reopen_certificates",
                "--ignored",
                "--nocapture",
            ])
            .env("LOCALAPPDATA", &root)
            .env("VG_CERT_SESSION", &key)
            .env("VG_CERT_PHASE", phase)
            .env("VG_CERT_PATH_A", APP)
            .env("VG_CERT_PATH_B", VPN)
            .env("VG_CERT_PIN_A", &signer)
            .env("VG_CERT_PIN_B", &other)
            .stderr(std::process::Stdio::piped())
            .current_dir(&root)
            .spawn()
            .unwrap();
        eprintln!(
            "{phase} pid={} app={} signer={signer}",
            child.id(),
            identity(&app)
        );
        let outcome = child.wait_with_output().unwrap();
        let log = String::from_utf8_lossy(&outcome.stderr);
        eprint!("{log}");
        assert!(outcome.status.success());
        if matches!(phase, "save" | "same") {
            assert!(log.contains("три EXE и отпечатки совпали с сохранёнными"));
        } else {
            assert!(
                log.contains("Приложение. EXE изменился по сохранённому пути. Сертификат совпал.")
            );
            assert!(!log.contains("совпали с сохранёнными"));
        }
        let shot = match phase {
            "save" => 10,
            "same" => 11,
            "replaced" => 12,
            "content" => 16,
            _ => unreachable!(),
        };
        assert!(
            root.join(format!("page-{shot}.bmp")).is_file(),
            "child check did not run"
        );
    };
    let original = snapshot(&app);
    run("save");
    let saved = snapshot(&profile);
    let stored = String::from_utf8(saved.2.clone()).unwrap();
    assert_eq!(stored.lines().nth(1), Some(APP));
    assert_eq!(
        stored.lines().nth(14).unwrap(),
        format!("{}{}", original.0, store::digest(&original.2))
    );
    run("same");
    assert!(snapshot(&app) == original);
    assert!(snapshot(&profile) == saved);

    // Keep old objects alive under distinct names so the filesystem cannot reuse IDs.
    fs::rename(&app, root.join("first.exe")).unwrap();
    fs::copy(root.join("first.exe"), &app).unwrap();
    let copy = snapshot(&app);
    assert_eq!(copy.0[..16], original.0[..16]);
    assert_ne!(copy.0[16..], original.0[16..]);
    assert!(copy.2 == original.2);
    assert_eq!(pin(&app), signer);
    run("replaced");
    assert!(snapshot(&profile) == saved);
    if let Some(alternate) = std::env::var_os("VG_SOURCE_C") {
        fs::rename(&app, root.join("second.exe")).unwrap();
        fs::copy(alternate, &app).unwrap();
        let different = snapshot(&app);
        assert!(different.2 != original.2);
        assert_eq!(different.0[..16], original.0[..16]);
        assert_ne!(different.0[16..], original.0[16..]);
        assert_ne!(different.0, copy.0);
        assert_eq!(pin(&app), signer);
        run("content");
        assert!(snapshot(&profile) == saved);
    } else {
        eprintln!("SKIP alternate signed binary: VG_SOURCE_C not supplied");
    }
    // SAFETY: user mode. All child processes have exited.
    assert_ne!(unsafe { CloseDesktop(desk) }, 0);
    eprintln!(
        "profile bytes, identity and write time unchanged. Shots in {}",
        root.display()
    );
}
