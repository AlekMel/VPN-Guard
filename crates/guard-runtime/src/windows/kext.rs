// SPDX-License-Identifier: GPL-3.0-only
//! No automatic device opens. CREATE on this driver resets its file session.
use super::*;
#[cfg(feature = "lab-vgam")]
#[path = "../../../../lab/vgam/client.rs"]
pub(crate) mod client;
mod preconnect;

#[cfg(feature = "lab-vgam")]
fn application_sample(
    device: &Handle,
    q: crate::device::InstanceRequest,
    carrier: u64,
    (user, tag): ([u8; 32], Option<std::num::NonZeroU64>),
    process: &Candidate,
    file: &std::fs::File,
    current: impl Fn() -> bool,
) -> Option<u64> {
    use std::{os::windows::io::BorrowedHandle, time::Instant};
    if q.phase != crate::device::Phase::BeforePrepare
        || q.expected != 0
        || carrier == 0
        || [q.session, q.network, q.revision, q.last].contains(&0)
        || user == [0; 32]
    {
        return None;
    }
    let start = Instant::now();
    let remaining = q
        .deadline
        .checked_sub(2)?
        .checked_mul(10_000_000)?
        .checked_sub(interrupt_ticks())?;
    let until = start.checked_add(Duration::from_nanos(remaining.checked_mul(100)?))?;
    let valid = || {
        current()
            && !STOP.load(Ordering::Acquire)
            && interrupt_seconds().checked_add(3) == Some(q.deadline)
    };
    // SAFETY: user mode. Both owned handles and the pinned image outlive
    // synchronous I/O on this exclusive verified non-overlapped device.
    let result = unsafe {
        client::measure(
            tag,
            BorrowedHandle::borrow_raw(device.0 as _),
            client::Application {
                process: BorrowedHandle::borrow_raw(process.0.0 as _),
                file,
                pid: process.pid()?,
                created: process.created(),
                sid_digest: user,
                expected: None,
            },
            until,
            valid,
        )
    };
    client::distinct(result, carrier)?;
    Some(result?.nonce.get())
}

use crate::device::{Fault, Session, Transport};
use crate::network::Driver;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;

pub(super) fn inventory() -> Driver {
    let mut dst = [0u16; 512];
    // SAFETY: user mode. Local name and writable UTF-16 array live through this call.
    let n = unsafe {
        QueryDosDeviceW(
            wide("VpnGuardKext").as_ptr(),
            dst.as_mut_ptr(),
            dst.len() as u32,
        )
    };
    if n == 0 {
        // SAFETY: user mode. Query thread-local error immediately.
        return if unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
            Driver::Absent
        } else {
            Driver::Unknown
        };
    }
    let expected = wide(r"\Device\VpnGuardKext");
    if dst[..n as usize].starts_with(&expected)
        && dst[expected.len()..n as usize].iter().all(|v| *v == 0)
    {
        Driver::Named
    } else {
        Driver::Conflict
    }
}

pub(super) fn interrupt_seconds() -> u64 {
    interrupt_ticks() / 10_000_000
}

pub(super) fn interrupt_ticks() -> u64 {
    let mut ticks = 0;
    // SAFETY: user mode. The synchronous API writes one stack u64 and
    // retains no pointer. Same biased 100 ns units as KeQueryInterruptTimePrecise.
    unsafe {
        windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise(&mut ticks)
    };
    ticks
}

#[test]
fn interrupt_clock_matches_the_windows_boot_time_domain() {
    use windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise;
    let (mut before, mut after) = (0, 0);
    // SAFETY: user mode. Both stack outputs live through their synchronous calls.
    unsafe { QueryInterruptTimePrecise(&mut before) };
    let seconds = interrupt_seconds();
    // SAFETY: same invariant as above.
    unsafe { QueryInterruptTimePrecise(&mut after) };
    assert!((before / 10_000_000..=after / 10_000_000).contains(&seconds));
}

fn query_instance(
    device: &Handle,
    request: crate::device::InstanceRequest,
    pid: u32,
    process: &Candidate,
    file: &std::fs::File,
) -> Option<u64> {
    use crate::device::probe::IOCTL_INSTANCE;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    if STOP.load(Ordering::Acquire) || process.pid()? != pid {
        return None;
    }
    let input = request.encode(
        pid,
        process.0.0 as u64,
        file.as_raw_handle() as u64,
        process.created(),
    )?;
    let mut output = [0u8; 8];
    let mut returned = 0;
    // SAFETY: user mode, synchronous x64 METHOD_BUFFERED request.
    // FileChannel owns this non-overlapped device. Pins borrows both
    // live handles through completion. No handle is transferred or
    // closed here. Separate stack buffers and byte count outlive IRP.
    let ok = unsafe {
        DeviceIoControl(
            device.0,
            IOCTL_INSTANCE,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 || returned != output.len() as u32 || STOP.load(Ordering::Acquire) {
        return None;
    }
    request.response(&output)
}

struct FileChannel(Handle, instance::Pins, enrollment::Channel);
impl Transport for FileChannel {
    fn bound_stamp(
        &mut self,
        p: guard_vpn::admission::Plan<'_>,
        binding: crate::device::Binding,
        deadline: u64,
    ) -> Option<[u8; 32]> {
        let before = self.2.check(p, binding, deadline)?;
        let Some(stamp) = observe::local_stamp(p, &mut self.1) else {
            self.2.invalidate();
            return None;
        };
        if self.2.check(p, binding, deadline)? != before {
            return None;
        }
        Some(sha256(&[before, stamp].concat()))
    }
    fn probe_carrier(
        &mut self,
        carrier: guard_policy::flow::Identity<'_>,
        request: crate::device::InstanceRequest,
    ) -> Option<u64> {
        let result = self.1.with_carrier(carrier, |process, file| {
            query_instance(&self.0, request, carrier.process.pid, process, file)
        });
        if result.is_none() {
            self.2.invalidate();
        }
        result
    }
    #[cfg(feature = "lab-vgam")]
    fn probe_application(
        &mut self,
        owner: guard_policy::flow::Identity<'_>,
        q: crate::device::InstanceRequest,
        b: crate::device::Binding,
        key: u64,
    ) -> Option<u64> {
        if let Some(epoch) = watch::epoch()
            && (q.session, q.network, q.revision) == (b.session, b.network, b.revision)
            && b.digest != [0; 32]
        {
            let _partial = self.1.with_application(owner, |process, file| {
                application_sample(
                    &self.0,
                    q,
                    key,
                    (sha256(owner.principal.sid), None),
                    process,
                    file,
                    || self.2.can_write(Some(epoch)) && self.2.gate_current(epoch, None).is_some(),
                )
            });
        }
        // Never translate a start key to a birth ordinal or approval.
        self.2.invalidate();
        None
    }
    fn observed(
        &mut self,
        active: Option<(guard_vpn::admission::Plan<'_>, crate::device::Binding, u64)>,
    ) {
        self.2.observed(active);
    }
    fn clear_local(&mut self) {
        self.2.invalidate();
        self.1 = instance::Pins::default();
    }
    fn now(&self) -> u64 {
        interrupt_seconds()
    }
    fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> std::result::Result<usize, Fault> {
        let command = guard_driver_api::decode(frame)
            .map_err(|_| Fault::Contract)?
            .command;
        let cleanup = cleanup_command(command);
        let opening = command == guard_driver_api::Command::Capabilities;
        if !cleanup
            && (STOP.load(Ordering::Acquire) || (!opening && !self.2.can_write(watch::epoch())))
        {
            return Err(Fault::Closed);
        }
        write(&self.0, frame).map_err(|_| Fault::Io)?;
        let mut got = 0;
        // SAFETY: user mode. Exclusive synchronous handle. Neither the output
        // buffer nor the byte count is released until ReadFile completes.
        if unsafe {
            ReadFile(
                self.0.0,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut got,
                null_mut(),
            )
        } == 0
            || got == 0
            || (!cleanup && STOP.load(Ordering::Acquire))
        {
            return Err(Fault::Io);
        }
        Ok(got as usize)
    }
    // A start key and file stream do not attest the socket or packet. The
    // default Transport::attest denies before any Prepare (including TOFU).
}
// Do not dispatch on an expired local sample or accept a response after
// losing that sample. The driver requires now + 3 exactly in phase zero.
fn checked_sample(
    deadline: u64,
    mut current: impl FnMut() -> Option<()>,
    mut now: impl FnMut() -> u64,
    query: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    let mut check = || {
        current()?;
        (now().checked_add(3) == Some(deadline)).then_some(())
    };
    check()?;
    let key = query()?;
    check()?;
    Some(key)
}

#[test]
fn stop_replacement_or_loss_during_diagnostic_discards_result() {
    for (before, after, time, expected) in [
        (true, true, 10, Some(12)),
        (false, true, 10, None),
        (true, false, 10, None),
        (true, true, 11, None),
        (true, true, u64::MAX, None),
    ] {
        let mut valid = [before, after].into_iter();
        let mut times = [10, time].into_iter();
        let observed = checked_sample(
            13,
            || valid.next().unwrap().then_some(()),
            || times.next().unwrap(),
            || {
                assert!(before);
                Some(12)
            },
        );
        assert_eq!(observed, expected);
    }
}
enum Readback {
    Preconnect(Box<preconnect::Receipt>),
    #[cfg(feature = "lab-vgam")]
    Measurement(Box<preconnect::Measurement>),
    ResetOnly,
    InstanceRejected,
    InstanceObserved(u64),
}
// Keep the verified image handles alive until after the device session.
fn open_device(active: enrollment::Channel) -> Result<(Vec<std::fs::File>, usize, FileChannel)> {
    if inventory() != Driver::Named || STOP.load(Ordering::Acquire) {
        return Err(Error::Unavailable);
    }
    let image = identity::hold_image()?;
    let base = identity::loaded_base()?;
    if STOP.load(Ordering::Acquire) {
        return Err(Error::Unavailable);
    }
    // SAFETY: user mode. Fixed NT device path, no caller-chosen DOS alias,
    // inherited handle, share mode, asynchronous storage or create fallback.
    let raw = unsafe {
        CreateFileW(
            wide(r"\\.\GLOBALROOT\Device\VpnGuardKext").as_ptr(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            0,
            null(),
            OPEN_EXISTING,
            0,
            0,
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(Error::Unavailable);
    }
    let device = Handle(raw);
    if identity::loaded_base()? != base
        || !identity::acl(&device)
        || !identity::registered()
        || !scm::service_token()
    {
        return Err(Error::Access);
    }
    Ok((
        image,
        base,
        FileChannel(device, instance::Pins::default(), active),
    ))
}
fn reset_file(
    active: enrollment::Channel,
    diagnostic: Option<enrollment::Diagnostic>,
    before_connect: Option<enrollment::preconnect::Ticket>,
    #[cfg(feature = "lab-vgam")] tag: Option<std::num::NonZeroU64>,
    #[cfg(feature = "lab-tcp")] trace: Option<&run_id::Trace>,
) -> Result<Readback> {
    let (_image, base, io) = open_device(active)?;
    let mut session = Session::open(io).map_err(map_fault)?;
    session.reset().map_err(map_fault)?;
    let result = if let Some(ticket) = &diagnostic {
        let mut until = 0;
        let observed = session
            .diagnose(|channel, q| {
                #[cfg(feature = "lab-vgam")]
                if !ticket.same_channel(&channel.2) {
                    return None;
                }
                until = q.deadline;
                checked_sample(
                    q.deadline,
                    || ticket.current(),
                    interrupt_seconds,
                    || {
                        let key = ticket.carrier.query(|pid, process, file| {
                            query_instance(&channel.0, q, pid, process, file)
                        })?;
                        #[cfg(feature = "lab-vgam")]
                        ticket.application.query(|_, process, file| {
                            application_sample(
                                &channel.0,
                                q,
                                key,
                                (ticket.user, None),
                                process,
                                file,
                                || ticket.current().is_some(),
                            )
                        })?;
                        Some(key)
                    },
                )
            })
            .map_err(map_fault)?;
        if observed {
            Readback::InstanceObserved(until)
        } else {
            Readback::InstanceRejected
        }
    } else if let Some(ticket) = before_connect {
        #[cfg(not(feature = "lab-tcp"))]
        let tagged = false;
        #[cfg(feature = "lab-tcp")]
        let tagged = trace.is_some();
        match tagged {
            #[cfg(feature = "lab-vgam")]
            false => Readback::Measurement(Box::new(
                preconnect::measure(session, ticket, tag).map_err(map_fault)?,
            )),
            _ => Readback::Preconnect(Box::new(
                preconnect::diagnose(
                    session,
                    ticket,
                    #[cfg(feature = "lab-tcp")]
                    trace,
                )
                .map_err(map_fault)?,
            )),
        }
    } else {
        Readback::ResetOnly
    };
    if identity::loaded_base()? != base
        || inventory() != Driver::Named
        || !identity::registered()
        || !scm::service_token()
    {
        return Err(Error::Conflict);
    }
    Ok(result)
}
fn map_fault(f: Fault) -> Error {
    match f {
        Fault::Denied => Error::Access,
        Fault::Contract => Error::Unverified,
        Fault::Uncertain => Error::Conflict,
        _ => Error::Unavailable,
    }
}
fn cleanup_command(command: guard_driver_api::Command) -> bool {
    use guard_driver_api::Command::{RevokeAll, Status};
    matches!(command, RevokeAll | Status)
}

static BUSY: AtomicBool = AtomicBool::new(false);
struct Exclusive<'a>(&'a AtomicBool);
impl<'a> Exclusive<'a> {
    fn acquire(slot: &'a AtomicBool) -> Result<Self> {
        slot.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self(slot))
            .map_err(|_| Error::Unavailable)
    }
}
impl Drop for Exclusive<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) fn reset(
    approval: &enrollment::Active,
    #[cfg(feature = "lab-vgam")] tag: Option<std::num::NonZeroU64>,
    #[cfg(feature = "lab-vgam")] partial: &mut bool,
    #[cfg(feature = "lab-tcp")] trace: Option<std::sync::Arc<run_id::Trace>>,
) -> Result<()> {
    // Cancel even when the file is busy. An in-flight session must finish
    // revocation before a new open. Busy is never a reset acknowledgement.
    approval.cancel_gate();
    let exclusive = Exclusive::acquire(&BUSY)?;
    // Caller owns invalidation on timeout. A late worker cannot publish
    // success or invalidate an identical, freshly approved profile.
    let mut guard = approval.channel();
    let diagnostic = guard.diagnostic();
    let before_connect = if diagnostic.is_none() {
        guard.preconnect_ticket()
    } else {
        None
    };
    let ticket = diagnostic.clone();
    let active = approval.channel();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    // Keep ownership of any blocked synchronous call on its worker thread.
    // On timeout no other operation may race it or reuse the file object.
    #[cfg(feature = "lab-tcp")]
    let worker = trace.clone();
    if std::thread::Builder::new()
        .spawn(move || {
            let result = reset_file(
                active,
                ticket,
                before_connect,
                #[cfg(feature = "lab-vgam")]
                tag,
                #[cfg(feature = "lab-tcp")]
                worker.as_deref(),
            );
            drop(exclusive);
            let _ = tx.send(result);
        })
        .is_err()
    {
        return Err(Error::Unavailable);
    }
    let result = rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| Error::Unavailable)??;
    if STOP.load(Ordering::Acquire) {
        return Err(Error::Unavailable);
    }
    let message = match (result, diagnostic) {
        (Readback::Preconnect(receipt), None) => {
            let result = receipt.finish();
            if STOP.load(Ordering::Acquire) {
                return Err(Error::Unavailable);
            }
            use preconnect::Report;
            if !matches!(result, Report::Rejected) {
                guard.finish_diagnostic();
            }
            match result {
                Report::InstanceOnly => "VPN Guard: instance only, revoked, TCP unconfirmed",
                Report::NoAle => "VPN Guard: instance verified, no ALE, reset verified",
                Report::AleOnly => "VPN Guard: ALE only, reset verified",
                Report::Paired => "VPN Guard: ALE and STREAM observed, reset verified",
                Report::Rejected => "VPN Guard: preconnect unconfirmed, reset verified",
            }
        }
        #[cfg(feature = "lab-vgam")]
        (Readback::Measurement(measured), None) if measured.partial() => {
            *partial = true;
            guard.finish_diagnostic();
            "VPN Guard: VGAM Partial, reset verified"
        }
        (Readback::ResetOnly, None) => "VPN Guard: reset only",
        (Readback::InstanceObserved(until), Some(ticket))
            if ticket.current().is_some()
                && (until - 3..until).contains(&interrupt_seconds())
                && !STOP.load(Ordering::Acquire) =>
        {
            guard.finish_diagnostic();
            #[cfg(feature = "lab-vgam")]
            {
                "VPN Guard: VGAM Partial, reset verified"
            }
            #[cfg(not(feature = "lab-vgam"))]
            {
                "VPN Guard: transport instance observed and revoked"
            }
        }
        #[cfg(feature = "lab-vgam")]
        _ => "VPN Guard: VGAM Unknown, reset verified",
        #[cfg(not(feature = "lab-vgam"))]
        _ => "VPN Guard: transport instance unconfirmed, reset verified",
    };
    #[cfg(feature = "lab-tcp")]
    if let Some(trace) = trace {
        let _ = trace.message.set(message);
        return Ok(());
    }
    // SAFETY: user mode. Fixed, non-sensitive NUL-terminated text lives
    // through this synchronous debugger notification. No handle or key logged.
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(wide(message).as_ptr())
    };
    Ok(())
}

pub(super) struct Candidate(Handle, u64, u32);
impl Candidate {
    pub(super) fn pid(&self) -> Option<u32> {
        // SAFETY: user mode. Query only the retained process object.
        let pid = unsafe { GetProcessId(self.0.0) };
        (pid != 0).then_some(pid)
    }
    pub(super) fn same_native_path(&self, file: &std::fs::File) -> bool {
        use std::os::windows::io::AsRawHandle;
        let mut process = [0u16; 1024];
        let mut disk = [0u16; 1024];
        let mut n = process.len() as u32;
        // SAFETY: user mode. Both owned handles and both writable UTF-16
        // buffers remain valid for these synchronous queries. Lengths exclude NUL.
        unsafe {
            if QueryFullProcessImageNameW(
                self.0.0,
                PROCESS_NAME_NATIVE,
                process.as_mut_ptr(),
                &mut n,
            ) == 0
            {
                return false;
            }
            let m = GetFinalPathNameByHandleW(
                file.as_raw_handle() as HANDLE,
                disk.as_mut_ptr(),
                disk.len() as u32,
                VOLUME_NAME_NT,
            );
            m != 0 && m < disk.len() as u32 && m == n && process[..n as usize] == disk[..m as usize]
        }
    }
    pub(super) fn same(&self, other: &Self) -> bool {
        // SAFETY: user mode. Both owned process handles stay open for the comparison.
        unsafe { CompareObjectHandles(self.0.0, other.0.0) != 0 }
    }
    pub(super) fn session(&self) -> u32 {
        self.2
    }
    pub(super) fn created(&self) -> u64 {
        self.1
    }
    pub(super) fn alive(&self) -> bool {
        // SAFETY: user mode. Query only the retained process object, never a reused PID.
        unsafe {
            WaitForSingleObject(self.0.0, 0) == WAIT_TIMEOUT && birth(&self.0) == Some(self.1)
        }
    }
}
fn birth(h: &Handle) -> Option<u64> {
    // SAFETY: user mode. Owned query handle, four non-overlapping FILETIME outputs.
    unsafe {
        let (mut created, mut exit, mut k, mut u) = (zeroed(), zeroed(), zeroed(), zeroed());
        if GetProcessTimes(h.0, &mut created, &mut exit, &mut k, &mut u) == 0 {
            return None;
        }
        let time = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        (time != 0).then_some(time)
    }
}
pub(super) fn identify(pid: u32, path: &str, owner: [u8; 32]) -> Option<Candidate> {
    // SAFETY: user mode. Only query and synchronize rights, bounded UTF-16
    // output, and a token closed after copying the SID digest and DWORD session ID.
    unsafe {
        let p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if p == 0 {
            return None;
        }
        let h = Handle(p);
        let mut text = [0u16; 1024];
        let mut n = text.len() as u32;
        if QueryFullProcessImageNameW(h.0, 0, text.as_mut_ptr(), &mut n) == 0
            || !String::from_utf16(&text[..n as usize])
                .ok()?
                .eq_ignore_ascii_case(path)
        {
            return None;
        }
        let mut token = 0;
        if OpenProcessToken(h.0, TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let token = Handle(token);
        let mut session = 0u32;
        let mut len = 0u32;
        if user(&token).ok()? != owner
            || GetTokenInformation(
                token.0,
                windows_sys::Win32::Security::TokenSessionId,
                (&mut session as *mut u32).cast(),
                size_of::<u32>() as u32,
                &mut len,
            ) == 0
            || len != size_of::<u32>() as u32
        {
            return None;
        }
        let time = birth(&h)?;
        let candidate = Candidate(h, time, session);
        candidate.alive().then_some(candidate)
    }
}
pub(super) fn candidate(path: &str, owner: [u8; 32]) -> Option<Candidate> {
    select_candidate(path, owner, None)
}
// Scoped to one synchronous observation. Never cache a refusal on another session.
pub(super) type AppFailure = std::cell::Cell<Option<Stop>>;
pub(super) fn application(path: &str, owner: [u8; 32], failure: &AppFailure) -> Option<Candidate> {
    select_candidate(path, owner, Some(failure))
}
// For the protected application a same-name entry that cannot be
// identified is ambiguous too. Never retain the first of two matches.
pub(super) fn add_candidate(
    found: &mut Option<Candidate>,
    next: Option<Candidate>,
    application: Option<&AppFailure>,
) -> Option<()> {
    match next {
        None if application.is_none() => Some(()),
        Some(p) if found.is_none() => {
            *found = Some(p);
            Some(())
        }
        rejected => {
            if let Some(reason) = application {
                reason.set(Some(if rejected.is_some() {
                    Stop::MultipleApplications
                } else {
                    Stop::ApplicationUnverified
                }));
            }
            *found = None;
            None
        }
    }
}
fn select_candidate(
    path: &str,
    owner: [u8; 32],
    application: Option<&AppFailure>,
) -> Option<Candidate> {
    let name = path.rsplit('\\').next()?;
    // SAFETY: user mode. One owned snapshot and initialized entry. No
    // pointers from the enumeration escape the loop.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return None;
        }
        let snap = Handle(raw);
        let mut row: PROCESSENTRY32W = zeroed();
        row.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        let mut more = Process32FirstW(snap.0, &mut row);
        while more != 0 {
            if String::from_utf16_lossy(&row.szExeFile)
                .trim_end_matches('\0')
                .eq_ignore_ascii_case(name)
            {
                add_candidate(
                    &mut found,
                    identify(row.th32ProcessID, path, owner),
                    application,
                )?;
            }
            more = Process32NextW(snap.0, &mut row)
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            return None;
        }
        found.filter(|p| p.alive())
    }
}

#[test]
fn own_live_handle_needs_exact_image_and_user() {
    let _lock = instance::TEST_LOCK.lock().unwrap();
    let path = std::env::current_exe().unwrap();
    let path = path.to_str().unwrap();
    let owner = process_user().unwrap();
    let pid = std::process::id();
    assert!(identify(pid, path, owner).unwrap().alive());
    assert!(candidate(path, owner).unwrap().alive());
    assert!(identify(pid, path, [0; 32]).is_none());
    assert!(identify(pid, "wrong.exe", owner).is_none());
}

fn fresh_target(
    control: &guard_policy::transition::Control,
    window: guard_policy::transition::ProofWindow,
    session: u64,
    network: u64,
    revision: u64,
    now: u64,
) -> bool {
    window.matches_device(session, network, revision, now)
        && control.check_tunnel(window, now).is_ok()
        && control.check_claim(window, now).is_err()
}

#[cfg(test)]
mod gate_tests;

use enrollment::plan::{Input, Stop};
type Job = Box<dyn FnOnce() -> Result<()> + Send>;
type Source<'a> = Box<
    dyn FnOnce(
            &Input,
            &enrollment::Channel,
            [std::sync::Arc<live::Process>; 2],
            u64,
            usize,
            FileChannel,
        ) -> Result<()>
        + Send
        + 'a,
>;

#[derive(Default)]
pub(super) struct GateTask {
    // No independent source is configured. A lab observation is downstream
    // of installation and cannot supply this input.
    source: Option<fn(&Input) -> Option<Source<'static>>>,
    stopped: Option<Stop>,
    pub(super) note: Option<gate_note::Sample>,
    worker: Option<std::thread::JoinHandle<Result<()>>>,
    failure: Option<Error>,
}
impl GateTask {
    pub(super) fn last_stop(&self) -> Option<Stop> {
        self.stopped
    }

    #[cfg(test)]
    pub(super) fn stopped_before_open(&self) -> Option<Stop> {
        assert!(self.worker.is_none());
        self.stopped
    }
    fn running(&self) -> bool {
        self.worker.as_ref().is_some_and(|w| !w.is_finished())
    }
    fn launch(&mut self, job: Job) -> Result<()> {
        if self.worker.is_some() {
            return Err(Error::Conflict);
        }
        // Spawn failure drops the captured ticket. No second open on timeout.
        self.worker = Some(
            std::thread::Builder::new()
                .spawn(job)
                .map_err(|_| Error::Unavailable)?,
        );
        Ok(())
    }
    pub(super) fn finish(&mut self) -> Result<()> {
        // Never join a blocked synchronous IOCTL. Its worker keeps BUSY,
        // the pinned objects and the file until cleanup or process exit.
        let start = Instant::now();
        while self.running() {
            if start.elapsed() >= Duration::from_millis(500) {
                return Err(Error::Unavailable);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.collect();
        self.failure.map_or(Ok(()), Err)
    }
    fn collect(&mut self) {
        if let Some(done) = self.worker.take() {
            // Ticket drop already retired its exact session, including on panic.
            // Never invalidate a replacement from the completion path.
            if let Err(e) = done.join().unwrap_or(Err(Error::Conflict)) {
                self.failure.get_or_insert(e);
            }
        }
    }
    pub(super) fn poll(
        &mut self,
        active: &enrollment::Active,
        read: impl FnOnce() -> std::result::Result<Input, Stop>,
    ) {
        let source = self.source;
        let mut stop = None;
        self.dispatch(active, || {
            let job = read().and_then(|input| gate_worker(active, input, source));
            job.map_err(|cause| {
                stop = Some(cause);
                Error::Unverified
            })
        });
        if self.stopped != stop {
            self.stopped = stop;
            #[cfg(feature = "lab-tcp")]
            if let Some(reason) = stop {
                let message = wide(&format!(
                    "VPN Guard: Gate stopped before Prepare {reason:?}"
                ));
                // SAFETY: user mode. Only a fixed enum name in an owned,
                // NUL-terminated buffer borrowed for this synchronous call.
                unsafe {
                    windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(
                        message.as_ptr(),
                    )
                };
            }
        }
    }
    fn dispatch(&mut self, active: &enrollment::Active, make: impl FnOnce() -> Result<Job>) {
        if STOP.load(Ordering::Acquire) {
            active.invalidate();
            return;
        }
        if self.running() {
            return;
        }
        if self.worker.is_some() {
            self.collect();
            return;
        }
        let Ok(job) = make() else { return };
        if let Err(e) = self.launch(job) {
            self.failure.get_or_insert(e);
        }
    }
}

fn gate_worker(
    active: &enrollment::Active,
    input: Input,
    provider: Option<fn(&Input) -> Option<Source<'static>>>,
) -> std::result::Result<Job, Stop> {
    let source = provider
        .and_then(|get| get(&input))
        .ok_or(Stop::IndependentEvidenceMissing)?;
    input.current()?;
    let epoch = input.epoch;
    let ticket = active
        .reserve_gate(epoch, input.session)
        .ok_or(Stop::ReservationLost)?;
    Ok(Box::new(move || {
        let _slot = Exclusive::acquire(&BUSY)?;
        ticket.gate_current(epoch, None).ok_or(Error::Unverified)?;
        if input.current().is_err() {
            return Err(Error::Conflict);
        }
        let held = ticket.gate_processes(epoch).ok_or(Error::Unverified)?;
        let channel = ticket.gate_channel(None).ok_or(Error::Conflict)?;
        let (_image, base, io) = open_device(channel)?;
        source(&input, &ticket, held, epoch, base, io)
    }))
}

fn with_device<'a, T: Transport, P>(
    io: T,
    prepare: impl FnOnce(u64, u64, u64) -> Option<P>,
    current: impl FnOnce() -> bool,
    run: impl FnOnce(&mut Session<'a, T>, P) -> Result<()>,
) -> Result<()> {
    let mut device = Session::open(io).map_err(map_fault)?;
    let Some(input) = device.opening().and_then(|(_, s, n, r)| prepare(s, n, r)) else {
        device.reset().map_err(map_fault)?;
        return Err(Error::Unverified);
    };
    if !current() {
        device.reset().map_err(map_fault)?;
        return Err(Error::Conflict);
    }
    run(&mut device, input)
}

#[allow(dead_code, reason = "Requires independent producer before scheduling")]
fn prepare_gate<'a, const N: usize>(
    prepare: impl FnOnce(
        u64,
        u64,
        u64,
        &live::Process,
    ) -> Option<(
        guard_policy::transition::Control,
        guard_policy::flow::Identity<'a>,
        guard_policy::flow::FlowProof<'a>,
        [guard_vpn::Tun<'a>; 2],
    )> + Send
    + 'a,
    // A separate authenticated mapping of the pinned carrier in this window.
    // A PID, TCP timestamp or Windows start key cannot supply the birth ordinal.
    identify: impl FnOnce(
        &live::Process,
        guard_policy::transition::ProofWindow,
    ) -> Option<(
        guard_policy::transition::ProcessKey,
        guard_policy::transition::ProofWindow,
    )> + Send
    + 'a,
    mut catalog: impl guard_vpn::admission::Catalog + Send + 'a,
    mut sample: impl FnMut() -> Option<(
        guard_policy::transition::Processes<N>,
        guard_vpn::admission::Sample<'a>,
    )> + Send
    + 'a,
) -> Source<'a> {
    use std::sync::{Arc, Mutex};
    Box::new(move |input, ticket, [app, held], epoch, base, io| {
        with_device(
            io,
            |s, n, r| {
                let (control, owner, carrier, tun) = prepare(s, n, r, &app)?;
                if !app.local_owner(owner)
                    || !held.local_owner(carrier.owner)
                    || !input.matches_transport(carrier)
                    || carrier.link.network != n
                    || !fresh_target(&control, carrier.window, s, n, r, interrupt_seconds())
                {
                    return None;
                }
                observe::carrier_link(carrier.link)?;
                let key = identify(&held, carrier.window)?;
                if key != (carrier.owner.process, carrier.window) {
                    return None;
                }
                // Consume the first sample once. Gate::install still validates the
                // entire sample against the live Control and the catalog.
                input.current().ok()?;
                let first = sample()?;
                ticket.gate_current(epoch, None)?;
                let now = interrupt_seconds();
                if input.current().is_err()
                    || !first.0.contains(key.0)
                    || !fresh_target(&control, carrier.window, s, n, r, now)
                    || first.1.paths.iter().any(|e| {
                        e.window != carrier.window
                            || e.transport.flow != carrier
                            || !e.transport.unambiguous
                            || !e.transport.public_destination
                            || !(e.observed_at..e.valid_until).contains(&now)
                            || control.check(e.window, e.observed_at).is_err()
                    })
                {
                    return None;
                }
                Some((control, input.assemble(owner, carrier, tun)?, first, sample))
            },
            || ticket.gate_current(epoch, None).is_some() && input.current().is_ok(),
            |device, (control, plan, initial, mut sample)| {
                let (io, session, network, revision) = device.opening().ok_or(Error::Conflict)?;
                if !fresh_target(
                    &control,
                    plan.carrier.window,
                    session,
                    network,
                    revision,
                    interrupt_seconds(),
                ) {
                    device.reset().map_err(map_fault)?;
                    return Err(Error::Conflict);
                }
                let owner = Arc::new(Mutex::new(control));
                let Some(channel) = ticket.gate_channel(Some(&owner)) else {
                    device.reset().map_err(map_fault)?;
                    return Err(Error::Conflict);
                };
                io.2 = channel;
                let mut first = Some(initial);
                let result = crate::device::supervise(
                    device,
                    &owner,
                    plan,
                    &mut catalog,
                    || {
                        if let Some(initial) = first.take() {
                            return Some(initial);
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        if STOP.load(Ordering::Acquire) || watch::epoch() != Some(epoch) {
                            return None;
                        }
                        sample()
                    },
                    |cap| {
                        identity::loaded_base() == Ok(base)
                            && ticket.gate_current(epoch, cap).is_some()
                    },
                );
                match result {
                    Err(guard_vpn::admission::Failure::Uncertain) => Err(Error::Conflict),
                    // Gate::close confirmed revoke and empty readback. This is
                    // worker completion only, never an authorization result.
                    Err(guard_vpn::admission::Failure::Closed) => Ok(()),
                    Err(_) => Err(Error::Unverified),
                    Ok(()) => Ok(()),
                }
            },
        )
    })
}

#[test]
fn reset_and_gate_cannot_share_the_device_even_on_worker_drop() {
    let slot = AtomicBool::new(false);
    let queued = Exclusive::acquire(&slot).unwrap();
    assert!(Exclusive::acquire(&slot).is_err());
    drop(queued);
    assert!(Exclusive::acquire(&slot).is_ok());
}

#[test]
fn shutdown_only_allows_cleanup_frames() {
    use guard_driver_api::{Command, Request, encode};
    for command in [
        Command::Capabilities,
        Command::Commit(3),
        Command::RevokeAll,
        Command::Status,
        Command::Renew(9),
    ] {
        let mut bytes = [0; 256];
        let r = Request {
            id: 2,
            session: 11,
            network: 1,
            revision: 1,
            command,
        };
        let Ok(frame) = encode(r, &mut bytes) else {
            assert_eq!(command, Command::Capabilities);
            continue;
        };
        assert_eq!(
            cleanup_command(guard_driver_api::decode(frame).unwrap().command),
            matches!(command, Command::RevokeAll | Command::Status)
        );
        assert!(guard_driver_api::decode(&frame[..frame.len() - 1]).is_err());
    }
}

#[test]
fn gate_requires_the_exact_unclaimed_device_window() {
    use guard_policy::{Epoch, transition::Control};
    let mut c = Control::new(
        1,
        2,
        Epoch {
            network: 3,
            policy: 4,
        },
    );
    c.establish(1, 12, true).unwrap();
    let w = c.window(1, 9).unwrap();
    assert!(fresh_target(&c, w, 2, 3, 4, 2));
    for (session, network, revision, now) in
        [(7, 3, 4, 2), (2, 8, 4, 2), (2, 3, 5, 2), (2, 3, 4, 9)]
    {
        assert!(!fresh_target(&c, w, session, network, revision, now));
    }
    c.claim_tunnel(w, 2).unwrap();
    assert!(!fresh_target(&c, w, 2, 3, 4, 2));
    c.network_change().unwrap();
    assert!(!fresh_target(&c, w, 2, 3, 4, 2));
}
