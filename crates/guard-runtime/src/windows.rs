// SPDX-License-Identifier: GPL-3.0-only
//! Windows transport. One connection per operation and one writer.
use super::*;
use std::{
    mem::{size_of, zeroed},
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{Pipes::*, Services::*, Threading::*},
};
pub(crate) mod barrier;
pub mod discovery;
pub(crate) mod enrollment;
pub(crate) mod gate_note;
mod identity;
mod instance;
mod kext;
mod live;
mod observe;
mod profile_wire;
#[cfg(feature = "lab-tcp")]
mod run_id;
pub use observe::{adapter_hints, dns};
mod scm;
mod tcp;
#[cfg(feature = "lab-vgam")]
pub(crate) mod vgam_guest;
mod watch;
use crate::network::Tracker;
mod storage;
pub use scm::run;
pub fn require_clean_wfp() -> Result<()> {
    barrier::require_no_block()?;
    barrier::execute(Barrier::CheckEmpty)
}

static STOP: AtomicBool = AtomicBool::new(false);
const SERVICE: &str = "VpnGuardService";
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn pipe_name(console: Option<u32>) -> Vec<u16> {
    wide(&match console {
        None => r"\\.\pipe\VpnGuard.Control.v1".into(),
        Some(pid) => format!(r"\\.\pipe\VpnGuard.Preview.v1.{pid}"),
    })
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: user mode. Only successful owned kernel handles enter this type. No overlapped I/O.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn process_user() -> Result<[u8; 32]> {
    // SAFETY: user mode. Pseudo-handle is borrowed, token handle owned until query returns.
    unsafe {
        let mut h = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h) == 0 {
            return Err(Error::Access);
        }
        user(&Handle(h))
    }
}
fn user(token: &Handle) -> Result<[u8; 32]> {
    // SAFETY: user mode. Aligned storage holds TOKEN_USER and the inline SID returned by Windows.
    // The OS owns token contents. Copy only the validated SID before the buffer goes out of scope.
    unsafe {
        let mut buf = [0u64; 128];
        let mut len = 0;
        if GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), 1024, &mut len) == 0 {
            return Err(Error::Access);
        }
        let sid = (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if sid.is_null() || IsValidSid(sid) == 0 {
            return Err(Error::Access);
        }
        Ok(sha256(std::slice::from_raw_parts(
            sid.cast(),
            GetLengthSid(sid) as usize,
        )))
    }
}
fn caller(pipe: &Handle) -> Result<([u8; 32], bool)> {
    // SAFETY: user mode, single synchronous server thread. Read the token for the last message
    // and revert before any Rust processing or persistent I/O. Failed revert is fatal.
    unsafe {
        if ImpersonateNamedPipeClient(pipe.0) == 0 {
            return Err(Error::Access);
        }
        let mut token = 0;
        let ok = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
        if RevertToSelf() == 0 {
            std::process::abort()
        }
        if ok == 0 {
            return Err(Error::Access);
        }
        let token = Handle(token);
        let mut sid = [0u64; 16];
        let mut len = 128;
        let mut admin = 0;
        if CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            null_mut(),
            sid.as_mut_ptr().cast(),
            &mut len,
        ) == 0
            || CheckTokenMembership(token.0, sid.as_mut_ptr().cast(), &mut admin) == 0
        {
            return Err(Error::Access);
        }
        Ok((user(&token)?, admin != 0))
    }
}
fn create(console: Option<u32>) -> Result<Handle> {
    // SAFETY: user mode. The converted descriptor lives through CreateNamedPipeW. The
    // handle is non-inheritable. Interactive clients get data access without CREATE_PIPE_INSTANCE.
    unsafe {
        let mut sd = null_mut();
        let acl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100083;;;IU)");
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            acl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(Error::Access);
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let h = CreateNamedPipeW(
            pipe_name(console).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            4096,
            MAX_FRAME as u32,
            100,
            &sa,
        );
        LocalFree(sd);
        if h == INVALID_HANDLE_VALUE {
            Err(Error::Unavailable)
        } else {
            Ok(Handle(h))
        }
    }
}
fn write(h: &Handle, b: &[u8]) -> Result<()> {
    // SAFETY: user mode. Bounded slice and count remain valid until synchronous completion.
    unsafe {
        let mut n = 0;
        if WriteFile(h.0, b.as_ptr(), b.len() as u32, &mut n, null_mut()) == 0
            || n as usize != b.len()
        {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
}
fn read(h: &Handle, limit: usize, timeout: u64) -> Result<Vec<u8>> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(timeout) && !STOP.load(Ordering::Acquire) {
        // SAFETY: user mode. Only this thread reads the handle. Peek bounds the synchronous
        // read to one available message and the initialized allocation.
        unsafe {
            let mut n = 0;
            if PeekNamedPipe(h.0, null_mut(), 0, null_mut(), &mut n, null_mut()) == 0 {
                return Err(Error::Unavailable);
            }
            if n as usize > limit {
                return Err(Error::Invalid);
            }
            if n != 0 {
                let mut b = vec![0; n as usize];
                let mut got = 0;
                if ReadFile(h.0, b.as_mut_ptr(), n, &mut got, null_mut()) == 0 || got != n {
                    return Err(Error::Invalid);
                }
                return Ok(b);
            }
        }
        std::thread::sleep(Duration::from_millis(5))
    }
    Err(Error::Unavailable)
}
fn scm_pid() -> Result<u32> {
    // SAFETY: user mode. Query-only service handles closed once. Buffer is a live status structure.
    unsafe {
        let mgr = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if mgr == 0 {
            return Err(Error::Unavailable);
        }
        let svc = OpenServiceW(mgr, wide(SERVICE).as_ptr(), SERVICE_QUERY_STATUS);
        CloseServiceHandle(mgr);
        if svc == 0 {
            return Err(Error::Unavailable);
        }
        let mut p: SERVICE_STATUS_PROCESS = zeroed();
        let mut needed = 0;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            (&mut p as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        CloseServiceHandle(svc);
        if ok == 0
            || p.dwCurrentState != SERVICE_RUNNING
            || p.dwServiceType != SERVICE_WIN32_OWN_PROCESS
            || p.dwProcessId == 0
        {
            return Err(Error::Unavailable);
        }
        Ok(p.dwProcessId)
    }
}
pub fn request(console: Option<u32>, req: &Request) -> Result<Status> {
    if matches!(
        req,
        Request::LockState(_)
            | Request::Observe(_)
            | Request::VpnReview(..)
            | Request::DriverReset(..)
    ) {
        return Err(Error::Invalid);
    }
    acknowledge(req, response(&transact(console, req)?)?)
}
/// Read-only snapshot for an elevated journal owner. Never implies VPN access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstalledLock {
    pub path: String,
    pub vpn: bool,
}
fn decode_lock(b: &[u8], revision: u64) -> Result<Option<InstalledLock>> {
    if b.len() == 18 {
        response(b)?;
        return Err(Error::Unavailable);
    }
    let mut body = b.strip_prefix(b"VGLK1").ok_or(Error::Unsupported)?;
    if u64::from_le_bytes(take(&mut body)?) != revision {
        return Err(Error::Conflict);
    }
    let vpn = match take::<1>(&mut body)?[0] {
        0 if body.is_empty() => return Ok(None),
        1 => true,
        3 => false,
        _ => return Err(Error::Invalid),
    };
    let path = std::str::from_utf8(body).map_err(|_| Error::Invalid)?;
    if revision == 0 || !block_path(path) {
        return Err(Error::Invalid);
    }
    Ok(Some(InstalledLock {
        path: path.into(),
        vpn,
    }))
}
pub fn installed_lock(revision: u64) -> Result<Option<InstalledLock>> {
    let b = send_frame(None, &Request::LockState(revision).encode(), 526, 15000)?;
    decode_lock(&b, revision)
}
pub fn network_status(console: Option<u32>, revision: u64) -> Result<network::Network> {
    let b = transact(console, &Request::Observe(revision))?;
    if b.len() == 18 {
        response(&b)?;
        return Err(Error::Unavailable);
    }
    network::Network::decode(&b, revision)
}
#[cfg(feature = "lab-tcp")]
pub fn lab_reset_id(revision: u64, path: &str, id: &str) -> Result<network::Review> {
    let run = run_id::Id::parse(id.as_bytes()).ok_or(Error::Invalid)?;
    let data = Request::DriverReset(revision, path.to_owned()).encode();
    Request::decode(&data)?;
    let reply = send_frame(None, &run.request(&data), 76, 15000)?;
    let body = run.review(&reply).ok_or(Error::Unavailable)?;
    let report = network::Review::decode(body, revision)?;
    if report.driver != network::Driver::Reset
        || report.wfp_block != Some(true)
        || !report.image_matches
    {
        return Err(Error::Unavailable);
    }
    Ok(report)
}

pub fn driver_reset(console: Option<u32>, revision: u64, path: &str) -> Result<network::Review> {
    let b = transact(console, &Request::DriverReset(revision, path.to_owned()))?;
    if b.len() == 18 {
        response(&b)?;
        return Err(Error::Unavailable);
    }
    let report = network::Review::decode(&b, revision)?;
    if console.is_some()
        || report.driver != network::Driver::Reset
        || report.wfp_block != Some(true)
        || !report.image_matches
    {
        return Err(Error::Unavailable);
    }
    Ok(report)
}
pub fn vpn_review(console: Option<u32>, revision: u64, path: &str) -> Result<network::Review> {
    let b = transact(console, &Request::VpnReview(revision, path.to_owned()))?;
    if b.len() == 18 {
        response(&b)?;
        return Err(Error::Unavailable);
    }
    let review = network::Review::decode(&b, revision)?;
    if review.driver == network::Driver::Reset || (console.is_some() && review.wfp_block.is_some())
    {
        return Err(Error::Unavailable);
    }
    Ok(review)
}
fn transact(console: Option<u32>, req: &Request) -> Result<Vec<u8>> {
    let data = req.encode();
    Request::decode(&data)?;
    let timeout = if matches!(
        req,
        Request::Lab(..)
            | Request::Block(..)
            | Request::VpnLock(..)
            | Request::VpnReview(..)
            | Request::DriverReset(..)
    ) {
        15000
    } else {
        1500
    };
    send_frame(console, &data, 40, timeout)
}
fn send_frame(console: Option<u32>, data: &[u8], limit: usize, timeout: u64) -> Result<Vec<u8>> {
    send_frame_ready(console, data, limit, timeout, || Ok(()))
}
fn send_frame_ready(
    console: Option<u32>,
    data: &[u8],
    limit: usize,
    timeout: u64,
    ready: impl FnOnce() -> Result<()>,
) -> Result<Vec<u8>> {
    if data.len() > MAX_FRAME {
        return Err(Error::Invalid);
    }
    let expected = match console {
        Some(0) => return Err(Error::Invalid),
        Some(id) => id,
        None => scm_pid()?,
    };
    let name = pipe_name(console);
    // SAFETY: user mode. Static identification QoS prevents the server using client privileges.
    // Correlate with the running dedicated SCM process before sending any policy bytes.
    let h = unsafe {
        let start = Instant::now();
        let h = loop {
            let raw = CreateFileW(
                name.as_ptr(),
                FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                0,
            );
            if raw != INVALID_HANDLE_VALUE {
                break Handle(raw);
            }
            let e = GetLastError();
            if e != ERROR_PIPE_BUSY || start.elapsed() > Duration::from_millis(500) {
                return Err(if e == ERROR_ACCESS_DENIED {
                    Error::Access
                } else {
                    Error::Unavailable
                });
            }
            std::thread::sleep(Duration::from_millis(10))
        };
        let mut pid = 0;
        if GetNamedPipeServerProcessId(h.0, &mut pid) == 0
            || pid != expected
            || (console.is_none() && scm_pid()? != expected)
        {
            return Err(Error::Access);
        }
        h
    };
    #[cfg(feature = "lab-vgam")]
    if data == vgam_guest::RUN && console.is_none() {
        return vgam_guest::receive(&h);
    }
    profile_wire::client(data, limit, timeout, ready, |frame, max, wait| {
        write(&h, frame)?;
        read(&h, max, wait)
    })
}
struct Server {
    pipe: Handle,
    store: storage::Store,
    preview: Option<[u8; 32]>,
    readonly: bool,
    mode: AccessMode,
}
impl Server {
    fn serve(&self) -> Result<()> {
        let _watch = watch::Watch::start();
        let mut decisions = if self.preview.is_none() && !self.readonly && self.mode.global() {
            enrollment::Session::for_service(self.mode)
        } else {
            enrollment::Session::new()
        };
        let mut monitor = Tracker::default();
        let mut last_scan = Instant::now();
        let mut last_profile = Instant::now();
        while !STOP.load(Ordering::Acquire) {
            if self.preview.is_none() && last_profile.elapsed() >= Duration::from_secs(1) {
                last_profile = Instant::now();
                let at = kext::interrupt_ticks();
                let before = decisions.active.note_scope(None);
                let event = decisions.poll();
                decisions.gate.note = gate_note::Sample::capture(
                    before,
                    decisions.active.note_scope(None),
                    at,
                    decisions.gate.last_stop(),
                );
                if cfg!(feature = "lab-dns") && self.mode.global() && !STOP.load(Ordering::Acquire)
                {
                    // A point-in-time event only. Never persist Matched or feed it to policy.
                    let message = wide(&format!("VPN Guard: laboratory DNS {event:?}"));
                    // SAFETY: user mode. Only a fixed enum label is logged,
                    // and the NUL-terminated buffer lives through the call.
                    unsafe {
                        windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(
                            message.as_ptr(),
                        )
                    };
                }
            }
            if last_scan.elapsed() >= Duration::from_secs(5) {
                if let Ok(j) = self.store.load() {
                    observe::observe(&mut monitor, j.revision, &j.current);
                } else {
                    monitor.gap();
                }
                last_scan = Instant::now();
            }
            // SAFETY: user mode. Single owner polls a nonblocking instance. No pending I/O on disconnect.
            unsafe {
                if ConnectNamedPipe(self.pipe.0, null_mut()) == 0 {
                    match GetLastError() {
                        ERROR_PIPE_LISTENING => {
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        ERROR_PIPE_CONNECTED => {}
                        ERROR_NO_DATA => {
                            DisconnectNamedPipe(self.pipe.0);
                            continue;
                        }
                        _ => return Err(Error::Unavailable),
                    }
                }
                let result = self
                    .exchange(&mut monitor, &mut decisions)
                    .unwrap_or_else(|e| reply(Err(e)).to_vec());
                let _ = write(&self.pipe, &result);
                // Wait only until the client consumes and closes. Never flush a stalled peer.
                let _ = read(&self.pipe, 1, 200);
                DisconnectNamedPipe(self.pipe.0);
            }
        }
        decisions.shutdown()
    }
    fn exchange(
        &self,
        monitor: &mut Tracker,
        decisions: &mut enrollment::Session,
    ) -> Result<Vec<u8>> {
        let bytes = read(&self.pipe, MAX_FRAME, 500)?;
        let (who, admin) = caller(&self.pipe)?;
        if self.preview.is_some_and(|id| id != who) {
            return Err(Error::Access);
        }
        #[cfg(feature = "lab-vgam")]
        let measured = bytes == vgam_guest::RUN;
        #[cfg(feature = "lab-vgam")]
        let bytes = if measured || bytes == vgam_guest::PING || bytes == vgam_guest::CHECK {
            if self.preview.is_some()
                || self.readonly
                || !admin
                || !self.mode.global()
                || !scm::service_token()
            {
                return Err(Error::Access);
            }
            check_pipe(&self.pipe, (who, admin))?;
            if !measured {
                if bytes == vgam_guest::CHECK {
                    vgam_guest::validated_reset(&decisions.active, who)?;
                }
                return vgam_guest::ping();
            }
            vgam_guest::validated_reset(&decisions.active, who)?.encode()
        } else {
            bytes
        };
        if bytes.starts_with(gate_note::QUERY) {
            if self.preview.is_some()
                || self.readonly
                || !admin
                || !self.mode.block()
                || !scm::service_token()
            {
                return Err(Error::Access);
            }
            let journal = self.store.load()?;
            if journal.owner != who {
                return Err(Error::Access);
            }
            let live = decisions.active.note_scope(Some(&journal));
            check_pipe(&self.pipe, (who, admin))?;
            return gate_note::reply(&bytes, who, &journal, live, decisions.gate.note.as_ref());
        }
        if bytes.starts_with(b"VGQ2") {
            if self.preview.is_some() || self.readonly || !scm::service_token() {
                return Err(Error::Access);
            }
            let bytes = profile_wire::server(bytes, (who, admin), |ack| {
                write(&self.pipe, ack)?;
                let payload = read(&self.pipe, MAX_FRAME, 500)?;
                Ok((payload, caller(&self.pipe)?))
            })?;
            return decisions.exchange(&self.store, who, admin, &bytes);
        }
        #[cfg(feature = "lab-tcp")]
        let (run, bytes) = if bytes.starts_with(b"VGT2") {
            let (id, body) = run_id::Id::split(&bytes).ok_or(Error::Invalid)?;
            (Some(id), body)
        } else {
            (None, bytes.as_slice())
        };
        #[cfg(feature = "lab-tcp")]
        let req = Request::decode(bytes)?;
        #[cfg(not(feature = "lab-tcp"))]
        let req = Request::decode(&bytes)?;
        #[cfg(feature = "lab-tcp")]
        if run.is_some() && !matches!(req, Request::DriverReset(..)) {
            return Err(Error::Invalid);
        }
        #[cfg(not(feature = "lab-wfp"))]
        if matches!(req, Request::Lab(..) | Request::DriverReset(..)) {
            return Err(Error::Access);
        }
        let mut journal = self.store.load()?;
        if journal.revision != 0 && journal.owner != who {
            return Err(Error::Access);
        }
        let write = !self.readonly && (self.preview.is_some() || admin);
        if let Request::Observe(rev) = req {
            if rev != journal.revision {
                return Err(Error::Conflict);
            }
            return Ok(observe::observe(monitor, rev, &journal.current).encode());
        }
        let reset = matches!(req, Request::DriverReset(..));
        if let Request::VpnReview(rev, path) | Request::DriverReset(rev, path) = req {
            if reset && (!self.mode.global() || self.preview.is_some() || !write || !admin) {
                return Err(Error::Access);
            }
            if self.preview.is_none() && (!admin || !self.mode.block()) {
                return Err(Error::Access);
            }
            if journal.revision != rev {
                return Err(Error::Conflict);
            }
            let before = observe::observe(monitor, rev, &journal.current);
            let initial = kext::inventory();
            let process = kext::candidate(&path, who);
            let (held, wfp_block) =
                barrier::review(&path, &journal.current, self.preview.is_none())?;
            let image_matches = held.is_some();
            let pin = process
                .and_then(|candidate| instance::Binding::capture(candidate, &held.as_ref()?.file));
            #[cfg(feature = "lab-tcp")]
            let mut trace = None;
            #[cfg(feature = "lab-vgam")]
            let mut partial = false;
            #[cfg(feature = "lab-vgam")]
            let mut tag = None;
            if reset {
                if !image_matches || wfp_block != Some(true) {
                    return Err(Error::Unverified);
                }
                #[cfg(feature = "lab-tcp")]
                if let Some(id) = run {
                    trace = Some(std::sync::Arc::new(id.reserve().ok_or(Error::Conflict)?));
                }
                #[cfg(feature = "lab-vgam")]
                if measured {
                    tag = Some(vgam_guest::announce(&self.pipe)?);
                    check_pipe(&self.pipe, (who, admin))?;
                }
                kext::reset(
                    &decisions.active,
                    #[cfg(feature = "lab-vgam")]
                    tag,
                    #[cfg(feature = "lab-vgam")]
                    &mut partial,
                    #[cfg(feature = "lab-tcp")]
                    trace.clone(),
                )?;
                if !matches!(
                    barrier::review(&path, &journal.current, true)?,
                    (Some(_), Some(true))
                ) {
                    return Err(Error::Conflict);
                }
            }
            if initial != kext::inventory() {
                return Err(Error::Conflict);
            }
            let network = observe::observe(monitor, rev, &journal.current);
            let review = network::Review {
                driver: if reset {
                    network::Driver::Reset
                } else {
                    initial
                },
                process_seen: pin.zip(held).is_some_and(|(pin, image)| {
                    kext::candidate(&path, who)
                        .is_some_and(|current| pin.matches(&current, &image.file))
                }),
                image_matches,
                wfp_block,
                network,
            }
            .checked(before, reset)?
            .encode();
            #[cfg(feature = "lab-tcp")]
            if let Some(trace) = trace {
                if let Some(line) = trace.finish(kext::interrupt_ticks()) {
                    // SAFETY: user mode. The NUL-terminated buffer lives through the synchronous call.
                    unsafe {
                        windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(
                            wide(&line).as_ptr(),
                        )
                    };
                }
                return Ok(trace.id.reply(&review));
            }
            #[cfg(feature = "lab-vgam")]
            if measured {
                check_pipe(&self.pipe, (who, admin))?;
                let mut out = review;
                out.push(u8::from(partial));
                out.extend(tag.ok_or(Error::Conflict)?.get().to_le_bytes());
                return Ok(out);
            }
            return Ok(review);
        }
        if matches!(
            req,
            Request::LockState(_) | Request::Block(..) | Request::VpnLock(..)
        ) {
            return dispatch_lock(
                &req,
                &journal,
                who,
                self.mode.block()
                    && self.preview.is_none()
                    && admin
                    && write
                    && scm::service_token(),
                || {
                    barrier::application_request(&req, &journal, &self.store, || {
                        if !scm::service_token() {
                            return Err(Error::Access);
                        }
                        if self.store.load()? != journal {
                            return Err(Error::Conflict);
                        }
                        check_pipe(&self.pipe, (who, admin))
                    })
                },
            );
        } else if let Request::Lab(rev, action) = req {
            if !self.mode.global() || self.preview.is_some() || !admin || !write {
                return Err(Error::Access);
            }
            if journal.revision != rev {
                return Err(Error::Conflict);
            }
            barrier::execute(action)?;
        } else if req != Request::Status {
            journal = journal.change(&req, write, who)?;
            if self.preview.is_none() {
                barrier::require_no_block()?;
                decisions.active.invalidate();
            }
            self.store.commit(&journal)?;
        }
        Ok(reply(Ok(Status {
            revision: journal.revision,
            count: journal.current.rules.len() as u16,
            writable: write,
            recoverable: !journal.previous.rules.is_empty(),
        }))
        .to_vec())
    }
}

// Each request gets fresh peer credentials. Never carry rights from LockState.
fn dispatch_lock(
    req: &Request,
    j: &Journal,
    who: [u8; 32],
    allowed: bool,
    operation: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    barrier::authorize(j, req, who, allowed)?;
    let info = operation()?;
    if matches!(req, Request::LockState(_)) {
        return Ok(info);
    }
    Ok(reply(Ok(Status {
        revision: j.revision,
        count: j.current.rules.len() as u16,
        writable: true,
        recoverable: !j.previous.rules.is_empty(),
    }))
    .to_vec())
}
fn check_pipe(pipe: &Handle, expected: ([u8; 32], bool)) -> Result<()> {
    if caller(pipe)? != expected || !expected.1 {
        return Err(Error::Access);
    }
    live_pipe(pipe)
}
fn live_pipe(pipe: &Handle) -> Result<()> {
    let mut pending = 0;
    // SAFETY: user mode. Live borrowed pipe, no data buffer, synchronous count.
    if unsafe { PeekNamedPipe(pipe.0, null_mut(), 0, null_mut(), &mut pending, null_mut()) } == 0
        || pending != 0
        || STOP.load(Ordering::Acquire)
    {
        return Err(Error::Unavailable);
    }
    Ok(())
}

#[cfg(all(test, feature = "lab-vgam"))]
pub(crate) use kext::client;
#[cfg(all(test, feature = "lab-vgam"))]
pub(crate) fn measurement_lock() -> std::sync::MutexGuard<'static, ()> {
    instance::TEST_LOCK.lock().unwrap()
}
