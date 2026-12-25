// SPDX-License-Identifier: GPL-3.0-only
//! Read-only candidates for an interactive draft. No approval or configuration reads.
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn excluded_running_path_is_not_retained() {
        let mut scan = Scan::default();
        let dir = r"C:\Users\alice\app";
        scan.folder(dir, Source::Selected);
        scan.add(&format!(r"{dir}\xray.exe"), Source::Running, Some(12));
        assert!(scan.files.is_empty() && scan.incomplete);
    }
    #[test]
    fn exact_names_and_scoped_roots() {
        for p in [
            r"\\server\thing",
            r"C:\Users\alice",
            r"C:\tools\..\vpn",
            r"C:\Tools\file:ads",
            r"C:\tools\bad.",
            r"v2rayN",
            r"C:\Tools\Profiles",
            r"C:\Tools\CON",
        ] {
            assert!(!local(p), "{p}");
        }
        let mut s = Scan::default();
        s.add(r"C:\Tools\Xray.exe --flag", Source::Registered, None);
        s.add(r"C:\Tools\xray.exe.bak", Source::Registered, None);
        assert!(s.files.is_empty());
        s.add(r"C:\Tools\XRAY.exe", Source::Registered, None);
        s.add(r"c:\tools\xray.exe", Source::Running, Some(12));
        assert_eq!(s.files.len(), 1);
        assert_eq!(s.files.values().next().unwrap().sources.len(), 2);
    }
    #[test]
    fn ambiguous_or_partial_has_no_suggestion() {
        let mut report = Report::default();
        let x = Component {
            kind: Kind::Xray,
            path: r"C:\Program Files\Xray\xray.exe".into(),
            sources: vec![Source::Running],
            instances: 1,
            signature: true,
            snapshot: Some([1; 32]),
            peer: Some("192.0.2.1:443".parse().unwrap()),
        };
        report.components.push(x.clone());
        assert!(report.transport().is_some());
        report.incomplete = true;
        assert!(report.transport().is_none());
        report.incomplete = false;
        report.components.push(x);
        assert!(report.transport().is_none());
        report.components.pop();
        report.components[0].instances = 2;
        assert!(report.transport().is_none());
        report.components[0].instances = 1;
        report.components[0].signature = false;
        assert!(report.transport().is_none());
    }
    #[test]
    fn fixture_finds_cores_without_running_them() {
        let root = std::env::current_dir()
            .unwrap()
            .join(format!("discovery-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let mut scan = Scan::default();
        for path in [
            r"v2rayN.exe",
            r"bin\Xray\xray.exe",
            r"bin\sing_box\sing-box.exe",
            r"other\xray.exe",
        ] {
            let f = root.join(path);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, b"invalid").unwrap();
        }
        scan.folder(root.to_str().unwrap(), Source::Selected);
        let report = scan.finish();
        assert_eq!(report.components.len(), 3);
        assert!(
            report
                .components
                .iter()
                .all(|c| !c.signature && c.instances == 0)
        );
        assert!(report.transport().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_sources_smoke() {
        let report = discover(None);
        eprintln!(
            "found={} incomplete={} suggested={}",
            report.components.len(),
            report.incomplete,
            report.transport().is_some()
        );
        assert!(report.components.len() <= LIMIT);
        eprintln!("running basenames only {:?}", report.observed);
    }
}

use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    net::SocketAddr,
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use windows_sys::Win32::System::{Diagnostics::ToolHelp::*, Registry::*};
const NAMES: [&str; 4] = [
    "v2rayN.exe",
    "v2rayN.Desktop.exe",
    "xray.exe",
    "sing-box.exe",
];
const LIMIT: usize = 256;
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Controller,
    Xray,
    SingBox,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Ord, PartialOrd)]
pub enum Source {
    Known,
    Registered,
    Running,
    Selected,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Component {
    pub kind: Kind,
    pub path: String,
    pub sources: Vec<Source>,
    pub instances: usize,
    /// Local cache WinTrust result only. No publisher pin is derived.
    pub signature: bool,
    /// Observed remote address, never evidence of a VPN server.
    pub peer: Option<SocketAddr>,
    pub snapshot: Option<[u8; 32]>,
}
#[derive(Default)]
pub struct Report {
    pub components: Vec<Component>,
    pub observed: Vec<Kind>,
    pub incomplete: bool,
}
impl Report {
    pub fn ambiguous(&self) -> bool {
        [Kind::Controller, Kind::Xray, Kind::SingBox]
            .iter()
            .any(|k| self.components.iter().filter(|c| c.kind == *k).count() > 1)
            || self.components.iter().any(|c| c.instances > 1)
            || self
                .observed
                .iter()
                .any(|k| self.observed.iter().filter(|x| x == &k).count() > 1)
    }
    pub fn transport(&self) -> Option<&Component> {
        if self.incomplete || self.ambiguous() {
            return None;
        }
        let x = self.components.iter().find(|c| c.kind == Kind::Xray)?;
        (x.instances == 1
            && x.signature
            && x.peer.is_some()
            && x.snapshot.is_some()
            && block_path(&x.path))
        .then_some(x)
    }
}
#[derive(Default)]
struct Scan {
    observed: Vec<Kind>,
    files: BTreeMap<String, Entry>,
    incomplete: bool,
}
struct Entry {
    path: String,
    kind: Kind,
    sources: BTreeSet<Source>,
    pids: BTreeSet<u32>,
}
fn local(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() > 3
        && b.len() <= 512
        && b[0].is_ascii_alphabetic()
        && b[1..3] == *br":\"
        && !s[3..]
            .chars()
            .any(|c| c.is_control() || r#"/:*?"<>|"#.contains(c))
        && s[3..].split('\\').all(|c| {
            let v = c.to_ascii_lowercase();
            let base = v.split('.').next().unwrap().trim_end();
            !c.is_empty()
                && !c.ends_with(['.', ' '])
                && !matches!(
                    v.as_str(),
                    "users"
                        | "documents and settings"
                        | "appdata"
                        | "profiles"
                        | "userdata"
                        | "user data"
                        | "private"
                        | "guiconfigs"
                        | "configs"
                )
                && !matches!(base, "con" | "nul" | "aux" | "prn" | "conin$" | "conout$")
                && !(base.len() == 4 && (base.starts_with("com") || base.starts_with("lpt")))
        })
}
fn kind(name: &str) -> Option<Kind> {
    Some(
        match NAMES.iter().position(|v| v.eq_ignore_ascii_case(name))? {
            0 | 1 => Kind::Controller,
            2 => Kind::Xray,
            _ => Kind::SingBox,
        },
    )
}
impl Scan {
    fn add(&mut self, path: &str, src: Source, pid: Option<u32>) {
        let Some((_, name)) = path.rsplit_once('\\') else {
            return;
        };
        let Some(kind) = kind(name) else { return };
        if !local(path) || self.files.len() >= LIMIT {
            self.incomplete = true;
            return;
        }
        let row = self
            .files
            .entry(path.to_ascii_lowercase())
            .or_insert_with(|| Entry {
                path: path.into(),
                kind,
                sources: BTreeSet::new(),
                pids: BTreeSet::new(),
            });
        row.sources.insert(src);
        if let Some(pid) = pid {
            row.pids.insert(pid);
        }
    }
    fn folder(&mut self, raw: &str, src: Source) {
        let root = raw.trim_end_matches('\\');
        if !local(root) {
            self.incomplete = true;
            return;
        }
        for name in NAMES.into_iter().chain([
            r"bin\Xray\xray.exe",
            r"bin\sing_box\sing-box.exe",
            r"bin\sing-box\sing-box.exe",
            r"bin\xray.exe",
            r"bin\sing-box.exe",
        ]) {
            self.add(&format!(r"{root}\{name}"), src, None)
        }
    }
    fn finish(self) -> Report {
        let mut report = Report {
            incomplete: self.incomplete,
            observed: self.observed,
            ..Report::default()
        };
        let owner = process_user().ok();
        for e in self.files.into_values() {
            let (_parents, file) = match open(&e.path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound && e.pids.is_empty() => {
                    continue;
                }
                Err(_) => {
                    report.incomplete = true;
                    continue;
                }
            };
            let signature = file
                .metadata()
                .is_ok_and(|m| (1..=134217728).contains(&m.len()))
                && identity::discovery_signature(&file, &e.path);
            let evidence =
                if e.kind == Kind::Xray && signature && e.pids.len() == 1 && block_path(&e.path) {
                    owner.and_then(|sid| endpoint(&file, &e.path, *e.pids.first().unwrap(), sid))
                } else {
                    None
                };
            report.components.push(Component {
                path: e.path,
                kind: e.kind,
                sources: e.sources.into_iter().collect(),
                instances: e.pids.len(),
                signature,
                peer: evidence.map(|x| x.0),
                snapshot: evidence.map(|x| x.1),
            });
        }
        report
    }
}
/// Only static names in the explicitly selected folder. No machine-wide fallback.
pub fn selected_names(dir: &str) -> Vec<(String, Kind)> {
    let mut scan = Scan::default();
    scan.folder(dir, Source::Selected);
    scan.files.into_values().map(|e| (e.path, e.kind)).collect()
}

pub struct Selection {
    _parents: Vec<File>,
    pub file: File,
    pub signed: bool,
}

pub fn select_exe(path: &str) -> std::io::Result<Selection> {
    let (parents, file) = open(path)?;
    let signed = (1..=134217728).contains(&file.metadata()?.len())
        && identity::discovery_signature(&file, path);
    Ok(Selection {
        _parents: parents,
        file,
        signed,
    })
}

fn open(path: &str) -> std::io::Result<(Vec<File>, File)> {
    use std::io::ErrorKind::PermissionDenied;
    // SAFETY: user mode. local() requires an ASCII drive prefix. Borrowed UTF-16 root.
    if !local(path) || unsafe { GetDriveTypeW(wide(&path[..3]).as_ptr()) } != 3 {
        return Err(PermissionDenied.into());
    }
    let mut parents = Vec::new();
    for p in Path::new(path)
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .skip(1)
    {
        let dir = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)?;
        let m = dir.metadata()?;
        if !m.is_dir()
            || m.file_attributes()
                & (FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
                != 0
        {
            return Err(PermissionDenied.into());
        }
        parents.push(dir)
    }
    let f = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file()
        || m.file_attributes()
            & (FILE_ATTRIBUTE_REPARSE_POINT
                | FILE_ATTRIBUTE_OFFLINE
                | FILE_ATTRIBUTE_RECALL_ON_OPEN
                | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
            != 0
    {
        return Err(PermissionDenied.into());
    }
    Ok((parents, f))
}
fn endpoint(file: &File, path: &str, pid: u32, sid: [u8; 32]) -> Option<(SocketAddr, [u8; 32])> {
    let p = kext::identify(pid, path, sid)?;
    let birth = p.created();
    let binding = instance::Binding::capture(p, file)?;
    let read = || {
        let rows = tcp::established()?;
        let mut sockets = rows.iter().filter(|r| r.pid == pid);
        let peer = sockets.next()?.peer;
        if sockets.next().is_some() || !guard_config::endpoint_candidate(peer.ip()) {
            return None;
        }
        Some((peer, tcp::select(&rows, pid, birth, peer)?))
    };
    let before = read()?;
    (read()? == before && binding.matches(&kext::identify(pid, path, sid)?, file)).then(|| {
        let mut b = birth.to_le_bytes().to_vec();
        b.extend(before.1.1);
        (before.0, sha256(&b))
    })
}

fn registered(root: HKEY, view: u32, key: &str, name: &str) -> Option<String> {
    let mut buf = [0u16; 520];
    let mut len = 1040u32;
    // SAFETY: user mode. Predefined HKEY borrowed. Only literal REG_SZ into a bounded buffer, no expansion.
    let rc = unsafe {
        RegGetValueW(
            root,
            wide(key).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ | view,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || !(2..=1040).contains(&len) || len % 2 != 0 {
        return None;
    }
    let text = String::from_utf16(&buf[..len as usize / 2 - 1]).ok()?;
    (!text.contains('\0')).then_some(text)
}
fn registration(scan: &mut Scan) {
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for (view, access) in [
            (RRF_SUBKEY_WOW6464KEY, KEY_WOW64_64KEY),
            (RRF_SUBKEY_WOW6432KEY, KEY_WOW64_32KEY),
        ] {
            let base = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
            for name in NAMES {
                if let Some(text) = registered(root, view, &format!(r"{base}\App Paths\{name}"), "")
                {
                    let path = text.trim_matches('"');
                    if let Some((dir, leaf)) = path.rsplit_once('\\')
                        && leaf.eq_ignore_ascii_case(name)
                    {
                        scan.add(path, Source::Registered, None);
                        if kind(name) == Some(Kind::Controller) {
                            scan.folder(dir, Source::Registered)
                        }
                    }
                }
            }
            let path = format!(r"{base}\Uninstall");
            // SAFETY: user mode. Read-only subkey enumeration. Close the owned key once after all names have been copied.
            unsafe {
                let mut key = 0;
                match RegOpenKeyExW(
                    root,
                    wide(&path).as_ptr(),
                    0,
                    KEY_ENUMERATE_SUB_KEYS | access,
                    &mut key,
                ) {
                    ERROR_SUCCESS => {}
                    ERROR_FILE_NOT_FOUND => continue,
                    _ => {
                        scan.incomplete = true;
                        continue;
                    }
                }
                for i in 0..=1024 {
                    let mut buf = [0u16; 256];
                    let mut len = 256;
                    let rc = RegEnumKeyExW(
                        key,
                        i,
                        buf.as_mut_ptr(),
                        &mut len,
                        null_mut(),
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    );
                    if rc == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    if rc != 0 || i == 1024 {
                        scan.incomplete = true;
                        break;
                    }
                    let Ok(name) = String::from_utf16(&buf[..len as usize]) else {
                        continue;
                    };
                    let sub = format!(r"{path}\{name}");
                    if let Some(display) = registered(root, view, &sub, "DisplayName")
                        && matches!(
                            display
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .as_str(),
                            "v2rayn" | "v2rayn.desktop" | "xray" | "sing-box"
                        )
                        && let Some(dir) = registered(root, view, &sub, "InstallLocation")
                    {
                        scan.folder(dir.trim_matches('"'), Source::Registered)
                    }
                }
                RegCloseKey(key);
            }
        }
    }
}
fn processes(scan: &mut Scan) {
    // SAFETY: user mode. RAII handles, bounded UTF-16 names and initialized entry.
    // Request paths only for exact executable basenames. Never query command lines.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            scan.incomplete = true;
            return;
        }
        let snap = Handle(raw);
        let mut row: PROCESSENTRY32W = zeroed();
        row.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap.0, &mut row);
        while more != 0 {
            let name = String::from_utf16_lossy(&row.szExeFile);
            let name = name.trim_end_matches('\0');
            if let Some(k) = kind(name) {
                scan.observed.push(k);
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, row.th32ProcessID);
                if h == 0 {
                    scan.incomplete = true
                } else {
                    let h = Handle(h);
                    let mut buf = [0u16; 513];
                    let mut n = 513;
                    if QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut n) != 0
                        && let Ok(path) = String::from_utf16(&buf[..n as usize])
                        && let Some((dir, leaf)) = path.rsplit_once('\\')
                        && leaf.eq_ignore_ascii_case(name)
                    {
                        scan.add(&path, Source::Running, Some(row.th32ProcessID));
                        if k == Kind::Controller {
                            scan.folder(dir, Source::Known)
                        }
                    } else {
                        scan.incomplete = true
                    }
                }
            }
            more = Process32NextW(snap.0, &mut row)
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            scan.incomplete = true
        }
    }
}
/// Interactive lookup only. Do not persist the inventory or treat a hint as evidence.
pub fn discover(selected: Option<&str>) -> Report {
    let mut scan = Scan::default();
    if let Some(dir) = selected {
        scan.folder(dir, Source::Selected)
    }
    for base in [
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"C:\Tools",
        "C:",
    ] {
        for name in ["v2rayN", "Xray", "sing-box"] {
            scan.folder(&format!(r"{base}\{name}"), Source::Known)
        }
    }
    registration(&mut scan);
    processes(&mut scan);
    let mut report = scan.finish();
    if selected.is_some()
        && !report
            .components
            .iter()
            .any(|c| c.kind == Kind::Xray && c.sources.contains(&Source::Selected))
    {
        report.incomplete = true;
    }
    report
}
