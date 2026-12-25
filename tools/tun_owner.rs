// SPDX-License-Identifier: GPL-3.0-only
//! Only this process holds the adapter and session. No packet or socket API.
use std::io;

#[cfg(not(all(windows, target_arch = "x86_64")))]
compile_error!("Disposable Windows x64 lab only");

#[cfg(not(test))]
#[path = "../crates/guard-driver-api/src/sha256.rs"]
mod digest;
#[cfg(not(test))]
#[allow(dead_code)]
mod tcp_window;
#[cfg(test)]
#[path = "tun_owner/tests.rs"]
mod tests;
#[cfg(not(test))]
#[path = "tun_owner/windows.rs"]
mod windows;

const DLL: &str = r"C:\VG73\wintun.dll";
// Same x64 fixture as test_guest_wintun.ps1. No caller-supplied override.
const PIN: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";

fn check(condition: bool, reason: &'static str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn approved(final_path: &str, hash: &str) -> io::Result<()> {
    check(
        final_path.strip_prefix(r"\\?\") == Some(DLL) && hash == PIN,
        "unapproved Wintun path or digest",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Exited,
    Cancelled,
    Timeout,
    Reopened,
}
// Native GUID layout, DWORD aligned.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid([u32; 4]);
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
struct AdapterId {
    luid: u64,
    guid: Guid,
    index: u32,
}
impl std::fmt::Display for AdapterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "luid={} guid={} index={}",
            self.luid, self.guid, self.index
        )
    }
}
trait Api {
    type Adapter;
    type Session;
    fn create(&self) -> io::Result<Self::Adapter>;
    fn open(&self) -> io::Result<Self::Adapter>;
    fn luid(&self, a: &Self::Adapter) -> u64;
    fn mapping(&self, luid: u64) -> io::Result<(Guid, u32, u64, u64)>;
    fn identity(&self, a: &Self::Adapter) -> io::Result<AdapterId> {
        let luid = self.luid(a);
        check(luid != 0, "missing LUID")?;
        let (guid, index, by_guid, by_index) = self.mapping(luid)?;
        check(
            guid != Guid([0; 4])
                && index != 0
                && by_guid == luid
                && by_index == luid
                && self.luid(a) == luid,
            "unstable adapter mapping",
        )?;
        Ok(AdapterId { luid, guid, index })
    }
    fn start(&self, a: &Self::Adapter) -> io::Result<Self::Session>;
}

type Hold<'a> = Option<&'a dyn Fn() -> io::Result<()>>;
fn trial(
    api: &impl Api,
    reopen: bool,
    mut poll: impl FnMut(Hold<'_>) -> io::Result<Option<Stop>>,
) -> io::Result<Stop> {
    let mut before = || {
        let stop = poll(None)?;
        check(stop != Some(Stop::Exited), "watch ended before hold")?;
        Ok::<_, io::Error>(stop)
    };
    if let Some(reason) = before()? {
        return Ok(reason);
    }
    let created = api.create()?;
    let id = api.identity(&created)?;
    let verify = || check(api.identity(&created)? == id, "adapter changed");
    println!("CREATE_OK owner={} {id}", std::process::id());
    if let Some(reason) = before()? {
        return Ok(reason);
    }
    if reopen {
        let second = api.open()?;
        check(api.identity(&second)? == id, "different reopened adapter")?;
        if let Some(reason) = before()? {
            return Ok(reason);
        }
        verify()?;
        println!("OPEN_ONLY no_start");
        drop(second);
        return Ok(Stop::Reopened);
    }
    verify()?;
    let session = api.start(&created)?;
    if let Some(reason) = before()? {
        return Ok(reason);
    }
    let result = (|| {
        verify()?;
        println!(
            "START_OK owner={} {id} TCP_OWNER_UNVERIFIED NO_GRANT",
            std::process::id()
        );
        loop {
            verify()?;
            if let Some(reason) = poll(Some(&verify))? {
                if reason == Stop::Exited {
                    verify()?;
                }
                return Ok(reason);
            }
        }
    })();
    drop(session);
    drop(created);
    if matches!(result, Ok(Stop::Exited)) {
        println!("HOLD_COMPLETE {id} NO_GRANT");
    }
    result
}

#[cfg(not(test))]
fn main() -> io::Result<()> {
    windows::run()
}

fn exited(process: &impl std::os::windows::io::AsRawHandle, waiting: bool) -> io::Result<bool> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetExitCodeProcess(handle: *mut std::ffi::c_void, code: *mut u32) -> i32;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
    }
    // SAFETY: user mode. Borrow holds a synchronizable process handle for
    // this bounded wait. Never look up the PID again after initial capture.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), if waiting { 50 } else { 0 }) } {
        0 => {
            let mut code = 0;
            // SAFETY: user mode. The same live handle allows limited query and
            // the DWORD output remains on this stack for the entire call.
            let ok = unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) };
            check(ok != 0 && code == 0, "watch failed or status unavailable")?;
            Ok(true)
        }
        258 => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

#[cfg(vg_owner_sync)]
#[allow(dead_code)]
mod owner_gate;

#[cfg(vg_owner_sync)]
fn supervised(
    api: &impl Api,
    peer: &mut owner_gate::Peer,
    mut stop: impl FnMut() -> io::Result<Option<Stop>>,
    timeout: std::time::Duration,
) -> io::Result<Stop> {
    let mut released = false;
    let result = trial(api, false, |hold| {
        let result = (|| {
            if let Some(reason) = stop()? {
                return Ok(Some(reason));
            }
            if exited(peer.child(), released)? {
                check(released, "watch exited before READY")?;
                peer.drained()?;
                return Ok(stop()?.or(Some(Stop::Exited)));
            }
            if let Some(verify) = hold.filter(|_| !released) {
                peer.release(timeout)?;
                released = true;
                verify()?;
                if let Some(reason) = stop()? {
                    return Ok(Some(reason));
                }
                check(!exited(peer.child(), false)?, "watch lost at READY")?;
                peer.announce();
            }
            Ok(None)
        })();
        if !matches!(result, Ok(None)) {
            peer.cancel();
        }
        result
    });
    if result.is_err() {
        peer.cancel();
    }
    result
}
