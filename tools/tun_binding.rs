// SPDX-License-Identifier: GPL-3.0-only
//! Only a local consistency check for the Private DNS/echo series.
use std::io;
#[cfg(test)]
#[path = "tun_binding_tests.rs"]
mod tests;

#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Guid([u32; 4]);
impl std::fmt::Display for Guid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c, d] = self.0;
        let c = c.swap_bytes();
        write!(
            f,
            "{a:08x}-{:04x}-{:04x}-{:04x}-{:04x}{:08x}",
            b & 0xffff,
            b >> 16,
            c >> 16,
            c & 0xffff,
            d.swap_bytes()
        )
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Id {
    luid: u64,
    guid: Guid,
    index: u32,
}
fn invalid() -> io::Error {
    io::Error::other("incomplete or inconsistent VG94 binding")
}

fn read(
    mut luid: impl FnMut() -> u64,
    map: impl FnOnce(u64) -> io::Result<(Guid, u32, u64, u64)>,
) -> io::Result<Id> {
    let value = luid();
    if value == 0 {
        return Err(invalid());
    }
    let (guid, index, g, i) = map(value)?;
    if guid == Guid([0; 4]) || index == 0 || g != value || i != value || luid() != value {
        return Err(invalid());
    }
    Ok(Id {
        luid: value,
        guid,
        index,
    })
}
impl Id {
    pub(super) fn verify(self, next: io::Result<Self>) -> io::Result<()> {
        if next? != self {
            return Err(invalid());
        }
        Ok(())
    }
    fn line(self, token: &str, event: &str) -> String {
        format!(
            "VG94 token={token} pid={} luid={} guid={} index={} {event}",
            std::process::id(),
            self.luid,
            self.guid,
            self.index
        )
    }
    pub(super) fn record(self, event: &str) {
        if let Some(token) = super::run_token() {
            println!("{}", self.line(token, event));
        }
    }
}
#[cfg(windows)]
pub(super) fn snapshot(luid: impl FnMut() -> u64) -> io::Result<Id> {
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn ConvertInterfaceLuidToGuid(luid: *const u64, guid: *mut Guid) -> u32;
        fn ConvertInterfaceGuidToLuid(guid: *const Guid, luid: *mut u64) -> u32;
        fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
        fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32;
    }
    read(luid, |value| {
        let (mut guid, mut index, mut g, mut i) = (Guid([0; 4]), 0, 0, 0);
        let ok = |code: u32| {
            if code == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(code as i32))
            }
        };
        // SAFETY: user mode. DWORD-aligned GUID, NET_LUID and index objects
        // live on the stack throughout these synchronous IP Helper calls.
        unsafe {
            ok(ConvertInterfaceLuidToGuid(&value, &mut guid))?;
            ok(ConvertInterfaceLuidToIndex(&value, &mut index))?;
            ok(ConvertInterfaceGuidToLuid(&guid, &mut g))?;
            ok(ConvertInterfaceIndexToLuid(index, &mut i))?;
        }
        Ok((guid, index, g, i))
    })
}

// Strict three phases in tun_series order. No partial score and no trust
// in unsigned text. The independent observer still has to be checked.
pub(super) fn review(log: &str, token: &str, base: u16) -> io::Result<()> {
    if !(1..=65533).contains(&base) || !log.ends_with('\n') {
        return Err(invalid());
    }
    let mut lines = log.lines();
    if lines.next() != Some(format!("RUN token={token}").as_str()) {
        return Err(invalid());
    }
    let prefix = lines
        .next()
        .and_then(|s| s.strip_suffix(" CREATE"))
        .ok_or_else(invalid)?;
    let fields = prefix
        .strip_prefix(&format!("VG94 token={token} pid="))
        .ok_or_else(invalid)?;
    let (pid, fields) = fields.split_once(" luid=").ok_or_else(invalid)?;
    let (luid, fields) = fields.split_once(" guid=").ok_or_else(invalid)?;
    let (guid, index) = fields.split_once(" index=").ok_or_else(invalid)?;
    if !pid.parse::<u32>().is_ok_and(|n| n > 0)
        || !luid.parse::<u64>().is_ok_and(|n| n > 0)
        || !index.parse::<u32>().is_ok_and(|n| n > 0)
        || guid.len() != 36
        || !guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || guid == "00000000-0000-0000-0000-000000000000"
    {
        return Err(invalid());
    }
    let mut expect = |s: &str| {
        if lines.next() == Some(s) {
            Ok(())
        } else {
            Err(invalid())
        }
    };
    expect(&format!("{prefix} START"))?;
    expect("READY VG94")?;
    for id in base..=base + 2 {
        for family in [4, 6] {
            for port in [53, super::ECHO] {
                expect(&format!("{prefix} RX {family} port={port} id={id}"))?;
            }
        }
    }
    expect(&format!("{prefix} BEFORE_END"))?;
    expect("ADAPTER_CLOSED success=true")?;
    expect(&format!("{prefix} COMPLETE"))?;
    if lines.next().is_some() {
        return Err(invalid());
    }
    Ok(())
}
