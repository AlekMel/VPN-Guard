// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use guard_policy::flow::{Identity, ImageKey};
use guard_policy::transition::ProcessKey;

use std::{fs::File, os::windows::io::AsRawHandle};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

#[test]
fn unsupported_boot_information_is_not_an_identity() {
    let b = [1, 2, 0, 0];
    for (status, size) in [(0xc0000003u32 as i32, 32), (0, 16), (0, 40), (1, 32)] {
        assert_eq!(boot_id(status, size, b), None);
    }
    assert_eq!(boot_id(0, 32, [0; 4]), None);
    assert!(boot_id(0, 32, b).is_some());
}

// SystemBootEnvironmentInformation is a native class, not a stable Win32
// contract. Accept only the known x64 layout. Never derive boot from wall time.
fn boot() -> Option<[u8; 16]> {
    type Query = unsafe extern "system" fn(i32, *mut std::ffi::c_void, u32, *mut u32) -> i32;
    let mut buffer = [0u64; 4];
    let mut len = 0u32;
    // SAFETY: user mode. ntdll remains loaded for the process lifetime.
    // The exported NTAPI signature takes a writable, aligned output buffer
    // and a separate length. No pointer is retained by the synchronous query.
    let status = unsafe {
        let module = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        if module == 0 {
            return None;
        }
        let address = GetProcAddress(module, c"NtQuerySystemInformation".as_ptr().cast())?;
        let query = std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(address);
        query(90, buffer.as_mut_ptr().cast(), 32, &mut len)
    };
    boot_id(status, len, buffer)
}

fn boot_id(status: i32, len: u32, buffer: [u64; 4]) -> Option<[u8; 16]> {
    if status != 0 || len != 32 {
        return None;
    }
    let mut guid = [0; 16];
    guid[..8].copy_from_slice(&buffer[0].to_le_bytes());
    guid[8..].copy_from_slice(&buffer[1].to_le_bytes());
    (guid != [0; 16]).then_some(guid)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Image {
    volume: u64,
    id: u128,
    changed: i64,
    written: i64,
    created: i64,
}
impl Image {
    fn read(file: &File) -> Option<Self> {
        let handle = file.as_raw_handle() as HANDLE;
        // SAFETY: user mode. The borrowed file remains open, both output
        // structures use their SDK sizes and are read only on success.
        unsafe {
            let mut id: FILE_ID_INFO = zeroed();
            let mut basic: FILE_BASIC_INFO = zeroed();
            if GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            ) == 0
                || GetFileInformationByHandleEx(
                    handle,
                    FileBasicInfo,
                    (&mut basic as *mut FILE_BASIC_INFO).cast(),
                    size_of::<FILE_BASIC_INFO>() as u32,
                ) == 0
            {
                return None;
            }
            let image = Self {
                volume: id.VolumeSerialNumber,
                id: u128::from_le_bytes(id.FileId.Identifier),
                changed: basic.ChangeTime,
                written: basic.LastWriteTime,
                created: basic.CreationTime,
            };
            (image.volume != 0 && image.id != 0).then_some(image)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Facts {
    boot: [u8; 16],
    started: u64,
    session: u32,
    file: Image,
}
impl Facts {
    fn read(process: &kext::Candidate, file: &File) -> Option<Self> {
        if !process.same_native_path(file) {
            return None;
        }
        let file = Image::read(file)?;
        let started = process.created();
        // FILETIME is an additional veto only. Equal timestamps cannot prove
        // that this disk file supplied the loaded executable section.
        if [file.changed, file.written, file.created]
            .iter()
            .any(|&v| v <= 0 || v as u64 > started)
        {
            return None;
        }
        Some(Self {
            boot: boot()?,
            started,
            session: process.session(),
            file,
        })
    }
}
pub(super) struct Binding {
    process: kext::Candidate,
    facts: Facts,
}
impl Binding {
    pub(super) fn capture(process: kext::Candidate, file: &File) -> Option<Self> {
        let facts = Facts::read(&process, file)?;
        process.alive().then_some(Self { process, facts })
    }
    pub(super) fn query<T>(
        &self,
        file: &File,
        query: impl FnOnce(&kext::Candidate, &File) -> Option<T>,
    ) -> Option<T> {
        // Observe the original two handles, including after a failed request.
        let current =
            || self.process.alive() && Facts::read(&self.process, file) == Some(self.facts);
        if !current() {
            return None;
        }
        let result = query(&self.process, file);
        if !current() {
            return None;
        }
        result
    }
    fn agrees(&self, current: &kext::Candidate, facts: Facts) -> bool {
        self.facts == facts && self.process.same(current) && self.process.alive()
    }
    pub(super) fn matches(&self, current: &kext::Candidate, file: &File) -> bool {
        Facts::read(current, file).is_some_and(|facts| self.agrees(current, facts))
    }
}

pub(super) fn matches_file_id(file: &File, key: ImageKey<'_>) -> bool {
    key.signed
        && key.publisher != [0; 32]
        && key.sha256 != [0; 32]
        && Image::read(file).is_some_and(|image| image.id == key.file && image.volume == key.volume)
}

// Never derive an approved profile from the running executable. Pin exactly
// the supplied plan identities. The independent attester must authenticate
// the plan and map ProcessKey to the actual boot and kernel birth event.
struct Pinned {
    key: ProcessKey,
    path: String,
    digest: [u8; 32],
    publisher: [u8; 32],
    owner: [u8; 32],
    image: barrier::HeldImage,
    binding: Binding,
}

impl Pinned {
    fn new(id: Identity<'_>) -> Option<Self> {
        let key = id.process;
        if key.boot == 0 || key.birth == 0 || key.pid == 0 || id.principal.sid.is_empty() {
            return None;
        }
        let owner = sha256(id.principal.sid);
        let process = kext::identify(key.pid, id.image.path, owner)?;
        if process.session() != id.principal.session {
            return None;
        }
        let image = barrier::profile_image(id.image).ok()?;
        let binding = Binding::capture(process, &image.file)?;
        Some(Self {
            key,
            path: id.image.path.into(),
            digest: id.image.sha256,
            publisher: id.image.publisher,
            owner,
            image,
            binding,
        })
    }
    fn matches(&self, id: Identity<'_>) -> bool {
        id.process == self.key
            && self.path == id.image.path
            && self.digest == id.image.sha256
            && self.publisher == id.image.publisher
            && self.owner == sha256(id.principal.sid)
            && self.binding.facts.session == id.principal.session
            && matches_file_id(&self.image.file, id.image)
            && kext::identify(self.key.pid, &self.path, self.owner)
                .is_some_and(|p| self.binding.matches(&p, &self.image.file))
    }
}
#[derive(Default)]
pub(super) struct Pins(Vec<Pinned>);
impl Pins {
    #[cfg(feature = "lab-vgam")]
    pub(super) fn with_application(
        &self,
        owner: Identity<'_>,
        query: impl FnOnce(&kext::Candidate, &File) -> Option<u64>,
    ) -> Option<u64> {
        let [app, transport, ..] = self.0.as_slice() else {
            return None;
        };
        if app.key.pid == transport.key.pid
            || app.key.boot != transport.key.boot
            || !app.matches(owner)
        {
            return None;
        }
        let result = app.binding.query(&app.image.file, query)?;
        app.matches(owner).then_some(result)
    }

    // check() pins [application, carrier, optional distinct TUN creator].
    // Do not open a replacement file or pick an image by path or catalog hash.
    pub(super) fn with_carrier(
        &self,
        carrier: Identity<'_>,
        query: impl FnOnce(&kext::Candidate, &File) -> Option<u64>,
    ) -> Option<u64> {
        let [app, transport, ..] = self.0.as_slice() else {
            return None;
        };
        if app.key.pid == transport.key.pid
            || app.key.boot != transport.key.boot
            || !transport.matches(carrier)
        {
            return None;
        }
        let result = transport.binding.query(&transport.image.file, query);
        if !transport.matches(carrier) {
            return None;
        }
        result
    }
    pub(super) fn check(&mut self, plan: guard_vpn::admission::Plan<'_>) -> Option<()> {
        let mut ids = vec![plan.owner, plan.carrier.owner];
        for tun in plan.tun {
            if !ids.contains(&tun.creator) {
                if tun.creator.process.boot != plan.carrier.owner.process.boot
                    || ids
                        .iter()
                        .any(|id| id.process.pid == tun.creator.process.pid)
                {
                    return None;
                }
                ids.push(tun.creator);
            }
        }
        if self.0.is_empty() {
            self.0 = ids
                .iter()
                .copied()
                .map(Pinned::new)
                .collect::<Option<_>>()?;
        }
        (self.0.len() == ids.len() && self.0.iter().zip(ids).all(|(pin, id)| pin.matches(id)))
            .then_some(())
    }
}

#[cfg(test)]
pub(super) static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[cfg(test)]
pub(super) fn profile_fixture(path: String, publisher: [u8; 32]) -> (approval::Image, u128) {
    fixture_image(path, publisher).unwrap()
}

#[cfg(any(test, feature = "lab-vgam"))]
pub(super) fn fixture_image(path: String, publisher: [u8; 32]) -> Option<(approval::Image, u128)> {
    use std::io::Read;
    let mut file = File::open(&path).ok()?;
    let m = Image::read(&file)?;
    let len = file.metadata().ok()?.len();
    if len > 134217728 {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file).take(len + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 != len || Image::read(&file)? != m {
        return None;
    }
    // SAFETY: user mode. The local file stays open and info is writable.
    let legacy = unsafe {
        let mut info = zeroed();
        if GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) == 0 {
            return None;
        }
        (u128::from(info.dwVolumeSerialNumber) << 64)
            | (u128::from(info.nFileIndexHigh) << 32)
            | u128::from(info.nFileIndexLow)
    };
    Some((
        approval::Image {
            volume: m.volume,
            file: m.id,
            sha256: sha256(&bytes),
            path,
            publisher,
        },
        legacy,
    ))
}

// Only the integration test can build expected image metadata from its fixture.
// The certificate pin is supplied independently by the test runner.
#[cfg(test)]
pub(super) fn signed_profile_control(
    file: &File,
    path: &str,
    publisher: [u8; 32],
    foreign: [u8; 32],
) {
    let image = Image::read(file).unwrap();
    let key = ImageKey {
        path,
        volume: image.volume,
        file: image.id,
        sha256: sha256(&std::fs::read(path).unwrap()),
        publisher,
        signed: true,
    };
    let checked = barrier::profile_image(key).unwrap();
    assert!(matches_file_id(&checked.file, key));
    assert!(
        barrier::profile_image(ImageKey {
            publisher: foreign,
            ..key
        })
        .is_err()
    );
    let mut changed = key;
    changed.sha256[0] ^= 1;
    assert!(barrier::profile_image(changed).is_err());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    #[ignore = "child of the process binding test"]
    fn wait_for_parent() {
        assert!(std::env::var_os("VG_PIN_CHILD").is_some());
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).unwrap();
    }

    #[test]
    fn gate_application_two_children_refuse_in_both_orders() {
        use enrollment::plan::Stop;
        let _lock = TEST_LOCK.lock().unwrap();
        let path = std::env::current_exe().unwrap();
        let name = path.to_str().unwrap();
        let owner = process_user().unwrap();
        let mut children = [child(&path), child(&path)];
        let [a, b] = children.each_ref().map(|p| p.id());
        assert_ne!(a, b);
        let mut session = enrollment::Session::new();
        for order in [[a, b], [b, a]] {
            let cause = std::cell::Cell::new(None);
            let mut selected = None;
            for (i, pid) in order.into_iter().enumerate() {
                let p = kext::identify(pid, name, owner).unwrap();
                assert_eq!(
                    kext::add_candidate(&mut selected, Some(p), Some(&cause)).is_some(),
                    i == 0
                );
                if i == 0 {
                    assert_eq!(cause.get(), None);
                }
            }
            assert!(selected.is_none());
            session.poll_gate(cause.get());
            assert_eq!(
                session.gate.stopped_before_open(),
                Some(Stop::MultipleApplications)
            );
            session.poll_gate(None);
            assert_eq!(session.gate.stopped_before_open(), Some(Stop::NoApproval));
        }
        for child in &mut children {
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }

    #[test]
    fn held_process_rejects_reuse_exit_and_replaced_image() {
        exercise_binding(true);
    }

    #[test]
    fn gate_application_own_child_without_snapshot() {
        exercise_binding(false);
    }

    fn child(path: &std::path::Path) -> std::process::Child {
        Command::new(path)
            .args([
                "--exact",
                "windows::instance::tests::wait_for_parent",
                "--ignored",
            ])
            .env("VG_PIN_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn exercise_binding(snapshot: bool) {
        let _lock = TEST_LOCK.lock().unwrap();
        let path = std::env::current_exe().unwrap();
        let name = path.to_str().unwrap();
        let owner = process_user().unwrap();
        let mut child = child(&path);
        if snapshot {
            assert!(kext::candidate(name, owner).is_none());
        }
        let p = kext::identify(child.id(), name, owner).unwrap();
        let file = File::open(&path).unwrap();
        let pin = Binding::capture(p, &file).unwrap();
        let key = ImageKey {
            path: name,
            volume: pin.facts.file.volume,
            file: pin.facts.file.id,
            sha256: [1; 32],
            publisher: [1; 32],
            signed: true,
        };
        assert!(matches_file_id(&file, key));
        // A plausible file identifier alone cannot qualify this test executable.
        if snapshot {
            assert!(barrier::profile_image(key).is_err());
        }
        for bad in [
            ImageKey {
                volume: key.volume ^ 1,
                ..key
            },
            ImageKey {
                file: key.file ^ 1,
                ..key
            },
            ImageKey {
                signed: false,
                ..key
            },
            ImageKey {
                publisher: [0; 32],
                ..key
            },
        ] {
            assert!(!matches_file_id(&file, bad));
        }
        let current = kext::identify(child.id(), name, owner).unwrap();
        let other = kext::identify(std::process::id(), name, owner).unwrap();
        assert!(pin.matches(&current, &file));
        assert!(!pin.matches(&other, &file));
        // Feed only our own processes through the same candidate reducer.
        let mut selected = None;
        let cause = std::cell::Cell::new(None);
        kext::add_candidate(&mut selected, Some(other), Some(&cause)).unwrap();
        assert!(kext::add_candidate(&mut selected, Some(current), Some(&cause)).is_none());
        assert!(kext::add_candidate(&mut None, None, Some(&cause)).is_none());
        assert_eq!(
            cause.get(),
            Some(enrollment::plan::Stop::ApplicationUnverified)
        );
        let current = kext::identify(child.id(), name, owner).unwrap();
        assert!(
            Binding::capture(
                kext::identify(child.id(), name, owner).unwrap(),
                &File::open("Cargo.toml").unwrap()
            )
            .is_none()
        );
        let mut stale = pin.facts;
        stale.boot[0] ^= 1;
        assert!(!pin.agrees(&current, stale));
        stale = pin.facts;
        stale.session ^= 1;
        assert!(!pin.agrees(&current, stale));
        stale = pin.facts;
        stale.started += 1;
        assert!(!pin.agrees(&current, stale));
        stale = pin.facts;
        stale.file.id ^= 1;
        assert!(!pin.agrees(&current, stale));
        stale = pin.facts;
        stale.file.changed += 1;
        assert!(!pin.agrees(&current, stale));
        assert!(!pin.matches(&current, &File::open("Cargo.toml").unwrap()));
        assert_eq!(
            pin.query::<u64>(&file, |process, held| {
                assert!(std::ptr::eq(process, &pin.process));
                assert_eq!(process.pid(), Some(child.id()));
                assert_eq!(held.as_raw_handle(), file.as_raw_handle());
                None
            }),
            None
        );
        // IO failure must not close either handle. A successful response
        // racing process termination must still be discarded.
        assert!(pin.matches(&current, &file));
        assert_eq!(
            pin.query(&file, |_, _| {
                drop(child.stdin.take());
                assert!(child.wait().unwrap().success());
                Some(45)
            }),
            None
        );
        assert!(
            pin.query::<u64>(&file, |_, _| panic!("query after exit"))
                .is_none()
        );
        assert!(!pin.matches(&current, &file));
        assert!(kext::identify(child.id(), name, owner).is_none());
    }
}
