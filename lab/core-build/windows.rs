// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{
    fs::File,
    io::{self, Read},
    mem::{size_of, zeroed},
    os::windows::{
        fs::MetadataExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
};
use windows_sys::Win32::{Foundation::*, Storage::FileSystem::*};

/// Pass the absolute DOS path and the corresponding local disk handle.
/// Retain the selection until the worker returns and discard stale UI results.
pub fn inspect(path: &Path, file: &File) -> Result<Finding, Error> {
    read(path, file, CATALOG)
}

fn local_name(path: &Path) -> Result<&str, Error> {
    let s = path.to_str().ok_or(Error::Unsupported)?;
    let bytes = s.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || &bytes[1..3] != b":\\"
        || s[3..].contains([':', '/', '\0'])
        || !s.to_ascii_lowercase().ends_with(".exe")
    {
        return Err(Error::Unsupported);
    }
    let root = [bytes[0] as u16, 58, 92, 0];
    // SAFETY: user mode. Local stack buffer is NUL terminated for this synchronous query.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return Err(Error::Unsupported);
    }
    Ok(s)
}

#[derive(Eq, PartialEq)]
struct Stamp {
    volume: u64,
    id: [u8; 16],
    length: u64,
    change: i64,
    write: i64,
}

fn stamp(f: &File, path: &str) -> Result<Stamp, Error> {
    let h = f.as_raw_handle() as HANDLE;
    let mut buf = [0u16; 1024];
    // SAFETY: user mode. File stays open and all SDK buffers are writable,
    // aligned and live until each synchronous call returns.
    unsafe {
        if GetFileType(h) != FILE_TYPE_DISK {
            return Err(Error::Unsupported);
        }
        let n = GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, VOLUME_NAME_DOS)
            as usize;
        if n == 0 {
            return Err(io::Error::last_os_error().into());
        }
        if n >= buf.len()
            || !String::from_utf16(&buf[..n]).is_ok_and(|s| s.strip_prefix(r"\\?\") == Some(path))
        {
            return Err(Error::Changed);
        }
        let m = f.metadata()?;
        if !m.is_file()
            || m.file_attributes()
                & (FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN)
                != 0
        {
            return Err(Error::Unsupported);
        }
        let mut id: FILE_ID_INFO = zeroed();
        let mut basic: FILE_BASIC_INFO = zeroed();
        let mut standard: FILE_STANDARD_INFO = zeroed();
        if GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        ) == 0
            || GetFileInformationByHandleEx(
                h,
                FileBasicInfo,
                (&mut basic as *mut FILE_BASIC_INFO).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            ) == 0
            || GetFileInformationByHandleEx(
                h,
                FileStandardInfo,
                (&mut standard as *mut FILE_STANDARD_INFO).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            ) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if standard.DeletePending != 0
            || standard.NumberOfLinks != 1
            || id.VolumeSerialNumber == 0
            || id.FileId.Identifier == [0; 16]
        {
            return Err(Error::Changed);
        }
        Ok(Stamp {
            volume: id.VolumeSerialNumber,
            id: id.FileId.Identifier,
            length: m.len(),
            change: basic.ChangeTime,
            write: basic.LastWriteTime,
        })
    }
}

pub(super) fn read(path: &Path, file: &File, entries: &'static [Build]) -> Result<Finding, Error> {
    let name = local_name(path)?;
    let before = stamp(file, name)?;
    let mut held = lock(file)?;
    if stamp(&held, name)? != before {
        return Err(Error::Changed);
    }
    if before.length > 128 * 1024 * 1024 {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::new();
    let len = before.length as usize;
    bytes
        .try_reserve_exact(len)
        .map_err(|_| Error::Allocation)?;
    bytes.resize(len, 0);
    held.read_exact(&mut bytes)?;
    if held.read(&mut [0u8; 1])? != 0 {
        return Err(Error::Changed);
    }
    let digest = guard_driver_api::sha256(&bytes);
    if stamp(&held, name)? != before || stamp(file, name)? != before {
        return Err(Error::Changed);
    }
    Ok(match identify(before.length, &hex(&digest), entries) {
        Some(b) => Finding::Known(b),
        None => Finding::Unknown,
    })
}

pub(super) fn lock(file: &File) -> Result<File, Error> {
    // SAFETY: user mode. ReOpenFile opens the same file object by handle, with
    // independent cursor and read sharing only. Take ownership once on success.
    unsafe {
        let h = ReOpenFile(
            file.as_raw_handle() as HANDLE,
            GENERIC_READ,
            FILE_SHARE_READ,
            FILE_FLAG_SEQUENTIAL_SCAN,
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        Ok(File::from_raw_handle(h as _))
    }
}
