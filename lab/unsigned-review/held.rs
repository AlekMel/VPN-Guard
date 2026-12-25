// SPDX-License-Identifier: GPL-3.0-only
//! Windows observations only. Never converts an unsigned file to a signed key.
use super::*;
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek},
    mem::{size_of, zeroed},
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    },
    path::{Component, Path},
};
use windows_sys::Win32::{Foundation::*, Security::WinTrust::*, Storage::FileSystem::*};

pub struct Held {
    file: File,
    _parents: Vec<File>,
    path: String,
}

fn stamp(f: &File) -> Option<(u64, u128, u64, u64)> {
    let h = f.as_raw_handle() as HANDLE;
    // SAFETY: user mode. Both aligned SDK outputs live across the synchronous
    // calls. Borrowed file stays open and failures discard all output.
    unsafe {
        let mut id: FILE_ID_INFO = zeroed();
        let mut info: FILE_BASIC_INFO = zeroed();
        if GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                h,
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
        {
            return None;
        }
        Some((
            id.VolumeSerialNumber,
            u128::from_le_bytes(id.FileId.Identifier),
            info.ChangeTime.try_into().ok()?,
            f.metadata().ok()?.len(),
        ))
    }
}

fn table(bytes: &[u8]) -> Option<bool> {
    let dword = |n: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(n..n + 4)?.try_into().ok()?))
    };
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let pe = dword(60)? as usize;
    if pe < 64
        || dword(pe)? != 0x4550
        || dword(pe + 4)? as u16 != 0x8664
        || (dword(pe + 20)? as u16) < 152
    {
        return None;
    }
    let opt = pe + 24;
    let size = dword(pe + 20)? as u16 as usize;
    bytes.get(opt..opt + size)?;
    if dword(opt + 108)? as usize > (size - 112) / 8 {
        return None;
    }
    if dword(opt)? as u16 != 0x20b || dword(opt + 108)? < 5 {
        return None;
    }
    Some(dword(opt + 144)? != 0 || dword(opt + 148)? != 0)
}

fn classify(directory: Option<bool>, result: i32, closed: bool) -> Signature {
    match (directory, result, closed) {
        (Some(false), TRUST_E_NOSIGNATURE, true) => Signature::Absent,
        (Some(true), 0, true) => Signature::Signed,
        (Some(true), TRUST_E_NOSIGNATURE, true) | (_, TRUST_E_BAD_DIGEST, true) => {
            Signature::Invalid
        }
        _ => Signature::Unknown,
    }
}

fn signature(file: &File, path: &str, data: &[u8]) -> Signature {
    let path: Vec<_> = path.encode_utf16().chain([0]).collect();
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: user mode. Path, held handle and provider structures live through
    // VERIFY and CLOSE. No retained pointers, UI or online retrieval.
    unsafe {
        let mut info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: file.as_raw_handle() as HANDLE,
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
        let rc = WinVerifyTrustEx(-1, &mut action, &mut state);
        state.dwStateAction = WTD_STATEACTION_CLOSE;
        classify(
            table(data),
            rc,
            WinVerifyTrustEx(-1, &mut action, &mut state) == 0,
        )
    }
}

impl Held {
    pub fn open(path: &Path) -> Option<Self> {
        let text = path.to_str()?;
        if !text.starts_with(r"C:\")
            || text[3..].contains(['/', ':'])
            || path
                .components()
                .skip(2)
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return None;
        }
        let mut parents = vec![];
        for p in path
            .ancestors()
            .skip(1)
            .filter(|p| p.parent().is_some())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let dir = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
                .open(p)
                .ok()?;
            let m = dir.metadata().ok()?;
            if !m.is_dir() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return None;
            }
            parents.push(dir);
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .ok()?;
        let m = file.metadata().ok()?;
        if !m.is_file() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return None;
        }
        Some(Self {
            file,
            path: text.into(),
            _parents: parents,
        })
    }

    pub fn sample(&mut self) -> Option<(Image, Signature)> {
        let before = stamp(&self.file)?;
        let (volume, id, changed, length) = before;
        if !(1..=134217728).contains(&length) || volume == 0 || id == 0 || changed == 0 {
            return None;
        }
        self.file.rewind().ok()?;
        let mut data = Vec::new();
        (&self.file).take(length + 1).read_to_end(&mut data).ok()?;
        if data.len() as u64 != length {
            return None;
        }
        let sha256 = guard_driver_api::sha256(&data);
        let sig = signature(&self.file, &self.path, &data);
        if stamp(&self.file)? != before {
            return None;
        }
        Some((
            Image {
                path: self.path.clone(),
                volume,
                id,
                changed,
                length,
                sha256,
            },
            sig,
        ))
    }

    fn snapshot(&mut self, mut observe: impl FnMut(&File) -> Option<Snapshot>) -> Option<Snapshot> {
        let before = self.sample()?;
        if before.1 != Signature::Absent {
            return None;
        }
        let mut s = observe(&self.file)?;
        let after = self.sample()?;
        if before != after || after.0 != s.scope.image || after.1 != s.signature {
            return None;
        }
        // Hashing takes time. Re-read the same instance and decision revision
        // after the final signature check and use only the later clock.
        let end = observe(&self.file)?;
        if end.now < s.now || s.now == 0 {
            return None;
        }
        s.now = end.now;
        (s == end).then_some(end)
    }

    pub fn begin(
        mut self,
        d: Decision<'_>,
        observe: impl FnMut(&File) -> Option<Snapshot>,
    ) -> Result<HeldReview, Stop> {
        let s = self.snapshot(observe).ok_or(Stop::Changed)?;
        Ok(HeldReview {
            review: Review::begin(&s, d)?,
            held: self,
        })
    }
}

/// Keeps one file and its parents open. The callback must observe the live
/// process and the existing driver against this same file, never a draft.
pub struct HeldReview {
    held: Held,
    review: Review,
}

impl HeldReview {
    pub fn revoke(&mut self) {
        self.review.revoke()
    }

    pub fn check(
        &mut self,
        d: Decision<'_>,
        observe: impl FnMut(&File) -> Option<Snapshot>,
    ) -> Result<LocalComparisonOnly, Stop> {
        if let Some(s) = self.held.snapshot(observe) {
            self.review.observe(&s, d)
        } else {
            self.revoke();
            Err(Stop::Changed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_double_absence() {
        assert!(classify(Some(false), TRUST_E_NOSIGNATURE, true) == Signature::Absent);
        for (dir, rc, closed) in [
            (Some(true), TRUST_E_NOSIGNATURE, true),
            (None, TRUST_E_NOSIGNATURE, true),
            (Some(false), TRUST_E_BAD_DIGEST, true),
            (Some(false), TRUST_E_NOSIGNATURE, false),
            (Some(false), 0, true),
            (Some(false), -1, true),
        ] {
            assert!(classify(dir, rc, closed) != Signature::Absent);
        }
        assert_eq!(table(b"MZ"), None);
    }
    #[test]
    fn own_test_image_is_locked_and_repeatable() {
        let path = std::env::current_exe().unwrap();
        let mut h = Held::open(&path).unwrap();
        let first = h.sample().unwrap();
        assert!(first.1 == Signature::Absent);
        assert!(first == h.sample().unwrap());
        let (mut s, _) = crate::tests::fixture();
        s.scope.image = first.0.clone();
        let mut calls = 0;
        assert!(
            h.snapshot(|_| {
                calls += 1;
                (calls == 1).then(|| s.clone())
            })
            .is_none()
        );
        assert_eq!(calls, 2);
        assert_eq!(
            first.0.sha256,
            guard_driver_api::sha256(&std::fs::read(path).unwrap())
        );
    }

    #[test]
    fn writer_and_replacement_are_blocked_until_release() {
        use std::{fs, io::Write};
        let exe = std::env::current_exe().unwrap();
        let path = exe.with_file_name(format!("owned-{}.exe", std::process::id()));
        let mut f = File::create_new(&path).unwrap();
        f.write_all(&fs::read(&exe).unwrap()).unwrap();
        drop(f);
        let mut held = Held::open(&path).unwrap();
        let before = held.sample().unwrap().0;
        assert!(OpenOptions::new().write(true).open(&path).is_err());
        assert!(fs::remove_file(&path).is_err());
        drop(held);
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"fixture update")
            .unwrap();
        let after = Held::open(&path).unwrap().sample().unwrap().0;
        assert_ne!(before.sha256, after.sha256);
        fs::remove_file(path).unwrap();
    }
}
