// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::PathBuf,
};
use windows_sys::Win32::System::Registry::*;

pub(super) enum Store {
    Preview { dir: PathBuf, _owner: File },
    Machine(HKEY),
}
impl Drop for Store {
    fn drop(&mut self) {
        if let Self::Machine(key) = self {
            // SAFETY: user mode. This variant owns one open registry key for the life of the server.
            unsafe {
                RegCloseKey(*key);
            }
        }
    }
}
impl Store {
    pub(super) fn preview(dir: PathBuf) -> Result<Self> {
        if !dir.is_absolute() || !dir.is_dir() {
            return Err(Error::Storage);
        }
        let file = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir.join("service.lock"))
            .map_err(|_| Error::Storage)?;
        Ok(Self::Preview { dir, _owner: file })
    }
    pub(super) fn machine() -> Result<Self> {
        // SAFETY: user mode. No key creation or paths from IPC. Require an existing SCM service key.
        unsafe {
            let mut key = 0;
            let path = wide(r"SYSTEM\CurrentControlSet\Services\VpnGuardService");
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut key,
            ) != 0
            {
                return Err(Error::Storage);
            }
            Ok(Self::Machine(key))
        }
    }
    pub(super) fn load(&self) -> Result<Journal> {
        let mut bytes = vec![];
        match self {
            Self::Preview { dir, .. } => {
                let file = match File::options()
                    .read(true)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(dir.join("journal.vg"))
                {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(Journal::default());
                    }
                    Err(_) => return Err(Error::Storage),
                };
                file.take(MAX_JOURNAL as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| Error::Storage)?;
            }
            Self::Machine(key) => {
                bytes.resize(MAX_JOURNAL, 0);
                let mut len = bytes.len() as u32;
                // SAFETY: user mode. Fixed-size initialized destination with byte length, exact binary type.
                let result = unsafe {
                    RegGetValueW(
                        *key,
                        null(),
                        wide("GuardIntentV1").as_ptr(),
                        RRF_RT_REG_BINARY,
                        null_mut(),
                        bytes.as_mut_ptr().cast(),
                        &mut len,
                    )
                };
                match result {
                    ERROR_FILE_NOT_FOUND => return Ok(Journal::default()),
                    0 => bytes.truncate(len as usize),
                    _ => return Err(Error::Storage),
                }
            }
        }
        Journal::decode(&bytes).map_err(|_| Error::Storage)
    }
    pub(super) fn commit(&self, j: &Journal) -> Result<()> {
        let bytes = j.encode();
        if Journal::decode(&bytes)? != *j {
            return Err(Error::Storage);
        }
        match self {
            Self::Preview { dir, .. } => {
                let tmp = dir.join(format!("pending-{}-{}", std::process::id(), j.revision));
                let mut f = File::create_new(&tmp).map_err(|_| Error::Storage)?;
                let write = (|| {
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                    drop(f);
                    fs::rename(&tmp, dir.join("journal.vg"))
                })();
                if write.is_err() {
                    let _ = fs::remove_file(tmp);
                    return Err(Error::Storage);
                }
            }
            Self::Machine(key) => {
                // SAFETY: user mode. One complete value holds both revisions. Borrowed data and key
                // remain live through the synchronous update. No service configuration values are edited.
                unsafe {
                    if RegSetValueExW(
                        *key,
                        wide("GuardIntentV1").as_ptr(),
                        0,
                        REG_BINARY,
                        bytes.as_ptr(),
                        bytes.len() as u32,
                    ) != 0
                        || RegFlushKey(*key) != 0
                    {
                        return Err(Error::Storage);
                    }
                }
            }
        }
        if self.load()? != *j {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

impl Store {
    pub(super) fn decision(&self) -> Result<approval::Record> {
        let Self::Machine(key) = self else {
            return Err(Error::Access);
        };
        let mut bytes = [0u8; 173];
        let mut len = bytes.len() as u32;
        // SAFETY: user mode. Fixed, separate binary value on the owned SCM key.
        // An unknown version, type or size must not be overwritten as empty.
        let rc = unsafe {
            RegGetValueW(
                *key,
                null(),
                wide("GuardVpnApprovalV2").as_ptr(),
                RRF_RT_REG_BINARY,
                null_mut(),
                bytes.as_mut_ptr().cast(),
                &mut len,
            )
        };
        match rc {
            ERROR_FILE_NOT_FOUND => Ok(approval::Record::default()),
            0 if matches!(len, 141 | 173) => {
                approval::Record::decode(&bytes[..len as usize]).map_err(|_| Error::Storage)
            }
            _ => Err(Error::Storage),
        }
    }
    pub(super) fn save_decision(
        &self,
        old: approval::Record,
        new: approval::Record,
        j: &Journal,
    ) -> Result<()> {
        let Self::Machine(key) = self else {
            return Err(Error::Access);
        };
        old.transition_to(new.dns_binding.is_some())?;
        let bytes = new.encode();
        if self.load()? != *j || self.decision()? != old || approval::Record::decode(&bytes)? != new
        {
            return Err(Error::Conflict);
        }
        // SAFETY: single user-mode service writer. Both buffers and the SCM
        // key stay valid until return. No draft bytes or service settings here.
        unsafe {
            if RegSetValueExW(
                *key,
                wide("GuardVpnApprovalV2").as_ptr(),
                0,
                REG_BINARY,
                bytes.as_ptr(),
                bytes.len() as u32,
            ) != 0
                || RegFlushKey(*key) != 0
            {
                return Err(Error::Storage);
            }
        }
        if self.decision()? != new || self.load()? != *j {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

// The service owns this key. Keep the existing journal and wire formats.
impl super::barrier::Retired for Store {
    fn retired(&self) -> Result<u64> {
        let Self::Machine(key) = self else {
            return Err(Error::Access);
        };
        let mut bytes = [0u8; 16];
        let mut len = 16u32;
        // SAFETY: user mode. Borrowed service key, bounded output and live name.
        let rc = unsafe {
            RegGetValueW(
                *key,
                null(),
                wide("GuardRetiredLockV1").as_ptr(),
                RRF_RT_REG_BINARY,
                null_mut(),
                bytes.as_mut_ptr().cast(),
                &mut len,
            )
        };
        let rev = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        match rc {
            ERROR_FILE_NOT_FOUND => Ok(0),
            0 if len == 16 && rev != 0 && bytes[8..] == (!rev).to_le_bytes() => Ok(rev),
            _ => Err(Error::Storage),
        }
    }
    fn retire(&self, revision: u64) -> Result<()> {
        let Self::Machine(key) = self else {
            return Err(Error::Access);
        };
        // Only a validated active set reaches here. Repair malformed metadata
        // on explicit removal and flush even when retrying a failed commit.
        if revision == 0 || self.retired().is_ok_and(|r| r > revision) {
            return Err(Error::Conflict);
        }
        let bytes = [revision.to_le_bytes(), (!revision).to_le_bytes()].concat();
        // SAFETY: user mode. Owned key and live input buffers during synchronous calls.
        if unsafe {
            RegSetValueExW(
                *key,
                wide("GuardRetiredLockV1").as_ptr(),
                0,
                REG_BINARY,
                bytes.as_ptr(),
                bytes.len() as u32,
            ) != 0
                || RegFlushKey(*key) != 0
        } || self.retired()? != revision
        {
            return Err(Error::Storage);
        }
        Ok(())
    }
}
