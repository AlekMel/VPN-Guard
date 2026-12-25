// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    process::Command,
    ptr::null_mut,
    time::{Duration, Instant},
};

const EXE: &str = r"C:\VG73\tun_owner.exe";
const TCP: &str = r"C:\Program Files\VGProbe\watch.exe";
const CANCEL: &str = r"C:\VG73\owner.cancel";
type H = *mut std::ffi::c_void;
type Close = unsafe extern "system" fn(H);
type Create = unsafe extern "system" fn(*const u16, *const u16, *const u8) -> H;
type Open = unsafe extern "system" fn(*const u16) -> H;
type Luid = unsafe extern "system" fn(H, *mut u64);
type Start = unsafe extern "system" fn(H, u32) -> H;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFinalPathNameByHandleW(h: H, buf: *mut u16, len: u32, flags: u32) -> u32;
    fn GetModuleHandleW(name: *const u16) -> H;
    fn LoadLibraryExW(name: *const u16, reserved: H, flags: u32) -> H;
    fn GetModuleFileNameW(module: H, buf: *mut u16, len: u32) -> u32;
    fn GetProcAddress(module: H, name: *const u8) -> H;
    fn OpenProcess(access: u32, inherit: i32, id: u32) -> H;
    fn GetProcessTimes(
        process: H,
        birth: *mut u64,
        exit: *mut u64,
        kernel: *mut u64,
        user: *mut u64,
    ) -> i32;
    fn QueryFullProcessImageNameW(process: H, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn path_of(query: impl FnOnce(*mut u16, u32) -> u32) -> io::Result<String> {
    let mut buf = [0u16; 512];
    let len = query(buf.as_mut_ptr(), buf.len() as u32) as usize;
    check(len > 0 && len < buf.len(), "missing or truncated path")?;
    String::from_utf16(&buf[..len]).map_err(io::Error::other)
}

fn watch(pid: u32, birth: u64) -> io::Result<OwnedHandle> {
    check(
        pid != 0 && pid != std::process::id() && birth != 0,
        "invalid watch identity",
    )?;
    // SAFETY: user mode. Non-inheritable SYNCHRONIZE and QUERY_LIMITED_INFORMATION.
    let raw = unsafe { OpenProcess(0x101000, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess returned one owned handle, kept alive through cleanup.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let (mut created, mut exit, mut kernel, mut user) = (0, 0, 0, 0);
    // SAFETY: user mode. Each FILETIME has an independent aligned 8-byte destination.
    let ok = unsafe { GetProcessTimes(raw, &mut created, &mut exit, &mut kernel, &mut user) };
    check(ok != 0 && created == birth, "watch instance mismatch")?;
    let image = path_of(|buf, mut size| {
        // SAFETY: live process and writable UTF-16 output measured in code units.
        if unsafe { QueryFullProcessImageNameW(raw, 0, buf, &mut size) } == 0 {
            0
        } else {
            size
        }
    })?;
    check(image == TCP, "unexpected TCP image")?;
    Ok(process)
}

struct Pinned {
    _dir: File,
    _image: File,
}
impl Pinned {
    fn verify() -> io::Result<Self> {
        // Hold both path components against rename. No write sharing on the image.
        let dir = OpenOptions::new()
            .access_mode(0x80)
            .share_mode(3)
            .custom_flags(0x02000000 | 0x00200000)
            .open(r"C:\VG73")?;
        let mut image = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .custom_flags(0x00200000)
            .open(DLL)?;
        let d = dir.metadata()?;
        let m = image.metadata()?;
        check(
            d.is_dir()
                && m.is_file()
                && (d.file_attributes() | m.file_attributes()) & 0x400 == 0
                && (1..=4 * 1024 * 1024).contains(&m.len()),
            "reparse point or unexpected file",
        )?;
        let path = path_of(|buf, len| {
            // SAFETY: borrowed file, synchronous call with live UTF-16 buffer.
            unsafe { GetFinalPathNameByHandleW(image.as_raw_handle(), buf, len, 0) }
        })?;
        let mut bytes = Vec::new();
        (&mut image).take(m.len() + 1).read_to_end(&mut bytes)?;
        check(bytes.len() as u64 == m.len(), "changed DLL")?;
        let hash: String = digest::sha256(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        approved(&path, &hash)?;
        for suffix in [".local", ".manifest", ".config"] {
            check(
                !Path::new(&format!("{EXE}{suffix}")).try_exists()?,
                "unexpected redirection",
            )?;
        }
        let status=Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NoProfile","-NonInteractive","-Command",r#"$ErrorActionPreference='Stop'
            if((Get-AuthenticodeSignature -LiteralPath 'C:\VG73\wintun.dll').Status -ne 'Valid'){exit 1}
            if(Get-NetAdapter -IncludeHidden | Where-Object Name -eq VG94){exit 2}
            if(Get-CimInstance Win32_PnPEntity | Where-Object {$_.Present -and $_.Service -eq 'wintun'}){exit 3}
            exit 0"#]).status()?;
        check(status.success(), "signature or clean guest check failed")?;
        Ok(Self {
            _dir: dir,
            _image: image,
        })
    }

    fn load(self) -> io::Result<Wintun> {
        // SAFETY: synchronous user mode, NUL-terminated names, exact absolute
        // DLL path pinned above. Dependencies restricted to System32.
        // Keep the module loaded for this process lifetime, including all Drops.
        let dll = unsafe {
            check(
                GetModuleHandleW(wide("wintun.dll").as_ptr()).is_null(),
                "preloaded Wintun",
            )?;
            LoadLibraryExW(wide(DLL).as_ptr(), null_mut(), 0x800)
        };
        if dll.is_null() {
            return Err(io::Error::last_os_error());
        }
        let actual = path_of(|buf, len| {
            // SAFETY: user mode. Valid loaded module and writable UTF-16 buffer.
            unsafe { GetModuleFileNameW(dll, buf, len) }
        })?;
        check(actual == DLL, "unexpected mapped module")?;
        macro_rules! symbol {
            ($name:literal,$ty:ty) => {{
                // SAFETY: trusted Wintun 0.14.1 x64, NUL-terminated export,
                // corresponding WINAPI signature from wintun.h, never unloaded.
                unsafe {
                    let p = GetProcAddress(dll, concat!($name, "\0").as_ptr());
                    check(!p.is_null(), $name)?;
                    std::mem::transmute::<H, $ty>(p)
                }
            }};
        }
        Ok(Wintun {
            _pin: self,
            create: symbol!("WintunCreateAdapter", Create),
            open: symbol!("WintunOpenAdapter", Open),
            close: symbol!("WintunCloseAdapter", Close),
            luid: symbol!("WintunGetAdapterLUID", Luid),
            start: symbol!("WintunStartSession", Start),
            end: symbol!("WintunEndSession", Close),
        })
    }
}
struct Wintun {
    _pin: Pinned,
    create: Create,
    open: Open,
    close: Close,
    luid: Luid,
    start: Start,
    end: Close,
}
struct Resource(H, Close, &'static str);
impl Resource {
    fn take(raw: H, close: Close, name: &'static str) -> io::Result<Self> {
        if raw.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw, close, name))
        }
    }
}
impl Drop for Resource {
    fn drop(&mut self) {
        // SAFETY: user mode, unique non-null handle and paired release
        // function from the retained DLL. Release before reporting.
        unsafe { (self.1)(self.0) }
        let _ = std::io::Write::write_fmt(&mut io::stdout(), format_args!("{}\n", self.2));
    }
}
#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn ConvertInterfaceLuidToGuid(luid: *const u64, guid: *mut Guid) -> u32;
    fn ConvertInterfaceGuidToLuid(guid: *const Guid, luid: *mut u64) -> u32;
    fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32;
    fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32;
}
struct Adapter(Resource);
impl Api for Wintun {
    type Adapter = Adapter;
    type Session = Resource;
    fn create(&self) -> io::Result<Adapter> {
        let name = wide("VG94");
        // SAFETY: user mode. Both strings live through the call, no requested GUID.
        let h = unsafe { (self.create)(name.as_ptr(), name.as_ptr(), std::ptr::null()) };
        Resource::take(h, self.close, "CREATOR_CLOSED").map(Adapter)
    }
    fn open(&self) -> io::Result<Adapter> {
        // SAFETY: user mode, NUL-terminated name lives through the call.
        let h = unsafe { (self.open)(wide("VG94").as_ptr()) };
        Resource::take(h, self.close, "OPEN_CLOSED").map(Adapter)
    }
    fn luid(&self, a: &Adapter) -> u64 {
        let mut id = 0;
        // SAFETY: user mode. Live adapter and writable aligned NET_LUID.
        unsafe { (self.luid)(a.0.0, &mut id) };
        id
    }
    fn mapping(&self, luid: u64) -> io::Result<(Guid, u32, u64, u64)> {
        let (mut guid, mut index, mut by_guid, mut by_index) = (Guid([0; 4]), 0, 0, 0);
        let ok = |code: u32| {
            if code == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(code as i32))
            }
        };
        // SAFETY: user mode. All NET_LUID, GUID and NET_IFINDEX objects are
        // aligned stack values borrowed only during each synchronous call.
        unsafe {
            ok(ConvertInterfaceLuidToGuid(&luid, &mut guid))?;
            ok(ConvertInterfaceLuidToIndex(&luid, &mut index))?;
            ok(ConvertInterfaceGuidToLuid(&guid, &mut by_guid))?;
            ok(ConvertInterfaceIndexToLuid(index, &mut by_index))?;
        }
        Ok((guid, index, by_guid, by_index))
    }
    fn start(&self, a: &Adapter) -> io::Result<Resource> {
        // SAFETY: user mode. The creator outlives the session and capacity
        // is a supported power of two. No packet pointers are obtained.
        let h = unsafe { (self.start)(a.0.0, 0x100000) };
        Resource::take(h, self.end, "END_RETURNED")
    }
}

pub(super) fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, pid, time] = args.as_slice() else {
        return Err(io::Error::other("create|reopen WATCH_PID WATCH_FILETIME"));
    };
    #[cfg(vg_owner_sync)]
    if mode == "sync" {
        check(
            std::env::current_exe()? == Path::new(EXE)
                && fs::read_to_string(r"C:\VG73\isolated94.txt")?.trim() == "VG94-PRIVATE-RESTORED"
                && pid.parse::<u32>().is_ok_and(|v| v != 0)
                && !Path::new(CANCEL).try_exists()?,
            "sync preflight",
        )?;
        let _peer = tcp_window::private_peer();
        let pin = Pinned::verify()?;
        let mut peer = owner_gate::Peer::spawn(
            Command::new(TCP).args([pid, time]),
            time,
            Duration::from_secs(10),
        )?;
        check(
            !Path::new(CANCEL).try_exists()? && !exited(peer.child(), false)?,
            "stopped before load",
        )?;
        let start = Instant::now();
        let api = pin.load()?;
        let reason = supervised(
            &api,
            &mut peer,
            || {
                if Path::new(CANCEL).try_exists()? {
                    return Ok(Some(Stop::Cancelled));
                }
                Ok((start.elapsed() >= Duration::from_secs(20)).then_some(Stop::Timeout))
            },
            Duration::from_secs(2),
        )?;
        println!("STOP={reason:?} TUN_DELIVERY_UNMEASURED NO_GRANT");
        return check(reason == Stop::Exited, "cancelled or expired");
    }
    check(
        matches!(mode.as_str(), "create" | "reopen")
            && std::env::current_exe()? == Path::new(EXE)
            && fs::read_to_string(r"C:\VG73\isolated94.txt")?.trim() == "VG94-PRIVATE-RESTORED",
        "guest preflight",
    )?;
    let process = watch(
        pid.parse().map_err(io::Error::other)?,
        time.parse().map_err(io::Error::other)?,
    )?;
    let start = Instant::now();
    let poll = |waiting: bool| -> io::Result<Option<Stop>> {
        if Path::new(CANCEL).try_exists()? {
            return Ok(Some(Stop::Cancelled));
        }
        if start.elapsed() >= Duration::from_secs(20) {
            return Ok(Some(Stop::Timeout));
        }
        if super::exited(&process, waiting)? {
            check(waiting, "watch ended before hold")?;
            return Ok(Some(Stop::Exited));
        }
        Ok(None)
    };
    check(poll(false)?.is_none(), "already stopped")?;
    // Existing exact guest ID, single Private NIC, /30 on-link and no default.
    // Do this before creating the additional adapter. Never call attempt().
    let _peer = tcp_window::private_peer();
    check(poll(false)?.is_none(), "stopped before verification")?;
    let pin = Pinned::verify()?;
    check(poll(false)?.is_none(), "stopped before load")?;
    let api = pin.load()?;
    let reason = trial(&api, mode == "reopen", |hold| poll(hold.is_some()))?;
    println!("STOP={reason:?} TUN_DELIVERY_UNMEASURED NO_GRANT");
    check(
        matches!(reason, Stop::Exited | Stop::Reopened),
        "cancelled or expired",
    )
}
