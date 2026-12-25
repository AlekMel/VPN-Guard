// SPDX-License-Identifier: GPL-3.0-only
//! Windows x64, synchronous lab measurement. No device discovery or approval.
use std::{
    fs::File,
    num::NonZeroU64,
    os::windows::io::{AsRawHandle, BorrowedHandle},
    ptr::null_mut,
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_TIMEOUT},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    System::{
        IO::DeviceIoControl,
        Threading::{GetProcessId, GetProcessTimes, WaitForSingleObject},
    },
};

pub const IOCTL: u32 = 0x9c40_e010;

#[derive(Clone, Copy)]
pub struct Application<'a> {
    pub process: BorrowedHandle<'a>,
    pub file: &'a File,
    pub pid: u32,
    pub created: u64,
    /// Expected SHA-256 of binary user SID, independent of the reply.
    pub sid_digest: [u8; 32],
    /// For a recheck of this held pair only. Never ProcessKey.birth.
    pub expected: Option<NonZeroU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partial {
    pub start_key: NonZeroU64,
    pub nonce: NonZeroU64,
}
impl Partial {
    /// Live instance, creation stream and primary SID at observation time.
    pub const OBSERVED: u32 = 7;
    /// Mapped bytes digest, independent owner approval and creation ordinal.
    pub const UNKNOWN: u32 = 56;
}

pub(crate) fn process_stamp(process: BorrowedHandle<'_>) -> Option<(u32, u64)> {
    let h = process.as_raw_handle() as isize;
    let mut created = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut exit, mut kernel, mut user) = (created, created, created);
    // SAFETY: user mode. The borrowed process stays open across all three
    // synchronous calls. FILETIME outputs are distinct and initialized.
    unsafe {
        let pid = GetProcessId(h);
        if pid == 0
            || GetProcessTimes(h, &mut created, &mut exit, &mut kernel, &mut user) == 0
            || WaitForSingleObject(h, 0) != WAIT_TIMEOUT
        {
            return None;
        }
        Some((
            pid,
            u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime),
        ))
    }
}

pub(crate) fn fresh() -> Option<NonZeroU64> {
    let mut nonce = [0u8; 8];
    // SAFETY: user mode. System RNG synchronously fills the stack buffer.
    if unsafe {
        BCryptGenRandom(
            null_mut(),
            nonce.as_mut_ptr(),
            8,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
        || nonce == [0; 8]
    {
        return None;
    }
    NonZeroU64::new(u64::from_le_bytes(nonce))
}

#[cfg(test)]
pub(crate) fn exchange(
    app: Application<'_>,
    until: Instant,
    current: impl FnMut() -> bool,
    call: impl FnOnce(&[u8; 88], &mut [u8; 32]) -> Option<usize>,
) -> Option<Partial> {
    tagged(None, app, until, current, call)
}

pub(crate) fn tagged(
    prepared: Option<NonZeroU64>,
    app: Application<'_>,
    until: Instant,
    mut current: impl FnMut() -> bool,
    call: impl FnOnce(&[u8; 88], &mut [u8; 32]) -> Option<usize>,
) -> Option<Partial> {
    let mut valid = || {
        current()
            && process_stamp(app.process) == Some((app.pid, app.created))
            && Instant::now() < until
    };
    let ph = app.process.as_raw_handle() as u64;
    let fh = app.file.as_raw_handle() as u64;
    if ph == fh
        || [ph, fh, app.created]
            .iter()
            .any(|v| !(1..=i64::MAX as u64).contains(v))
        || app.sid_digest == [0; 32]
    {
        return None;
    }
    let nonce = match prepared {
        Some(n) => n,
        None => fresh()?,
    }
    .get()
    .to_le_bytes();
    let mut b = [0; 88];
    b[..8].copy_from_slice(b"VGAM\x01\x00\x58\x00");
    b[8..16].copy_from_slice(&nonce);
    for (dst, v) in b[16..56].chunks_exact_mut(8).zip([
        u64::from(app.pid),
        ph,
        fh,
        app.created,
        app.expected.map_or(0, NonZeroU64::get),
    ]) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
    b[56..].copy_from_slice(&app.sid_digest);
    let mut out = [0; 32];
    if !valid() {
        return None;
    }
    let n = call(&b, &mut out)?;
    if n != out.len()
        || &out[..8] != b"VGAM\x01\x00\x20\x00"
        || out[8..16] != nonce
        || out[24..28] != Partial::OBSERVED.to_le_bytes()
        || out[28..] != Partial::UNKNOWN.to_le_bytes()
    {
        return None;
    }
    let key = NonZeroU64::new(u64::from_le_bytes(out[16..24].try_into().ok()?))?;
    (app.expected.is_none_or(|k| k == key) && valid()).then_some(Partial {
        start_key: key,
        nonce: NonZeroU64::new(u64::from_le_bytes(out[8..16].try_into().ok()?))?,
    })
}

/// One operation only. None means unknown. The deadline rejects late replies,
/// it cannot cancel blocking I/O. Recheck session, network and approval in current.
///
/// # Safety
/// Caller must supply the verified owner's synchronous (non-overlapped)
/// device handle and keep the open and both pinned objects valid through return.
pub unsafe fn measure(
    prepared: Option<NonZeroU64>,
    device: BorrowedHandle<'_>,
    app: Application<'_>,
    until: Instant,
    current: impl FnMut() -> bool,
) -> Option<Partial> {
    tagged(prepared, app, until, current, |input, out| {
        let mut n = 0;
        // SAFETY: user mode, synchronous METHOD_BUFFERED under caller's
        // contract. The two buffers and byte count live through completion.
        let ok = unsafe {
            DeviceIoControl(
                device.as_raw_handle() as isize,
                IOCTL,
                input.as_ptr().cast(),
                88,
                out.as_mut_ptr().cast(),
                32,
                &mut n,
                null_mut(),
            )
        };
        (ok != 0).then_some(n as usize)
    })
}

#[cfg(feature = "lab-vgam")]
pub(crate) fn distinct(value: Option<Partial>, carrier: u64) -> Option<u64> {
    value
        .map(|m| m.start_key.get())
        .filter(|key| carrier != 0 && *key != carrier)
}
