// SPDX-License-Identifier: GPL-3.0-only
use windows_sys::{Win32::System::Diagnostics::Etw::*, core::GUID};
const PROVIDER: GUID = GUID::from_u128(0x01a2aee3_68cb_780d_ab9a_30c2e949454d);

fn same(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
#[derive(Default, Copy, Clone)]
struct Window {
    points: [Option<(u64, i64)>; 4],
    negative: Option<(u16, u64, i64)>,
    descriptor: bool,
    length: bool,
    duplicate: bool,
    tag: bool,
    qpc: bool,
}
impl Window {
    fn put(&mut self, slot: usize, tag: u64, qpc: i64) {
        self.tag |= tag == 0 || self.points.iter().flatten().any(|&(n, _)| n != tag);
        self.qpc |= qpc <= 0;
        if self.points[slot].is_some() {
            self.duplicate = true
        } else {
            self.points[slot] = Some((tag, qpc))
        }
    }
    fn event(&mut self, p: &GUID, d: &EVENT_DESCRIPTOR, t: i64, b: &[u8]) {
        let valid = same(p, &PROVIDER)
            && matches!(d.Id, 1..=4)
            && (d.Version, d.Channel, d.Level, d.Opcode, d.Task, d.Keyword) == (1, 0, 4, 0, 0, 1);
        self.descriptor |= !valid;
        self.length |= b.len() != 8;
        if let (true, Ok(bytes)) = (valid, b.try_into()) {
            let tag = u64::from_le_bytes(bytes);
            if d.Id <= 2 {
                self.put(d.Id as usize, tag, t)
            } else if self.negative.is_some() {
                self.duplicate = true;
            } else {
                self.negative = Some((d.Id, tag, t));
            }
        }
    }
    // A negative record cannot replace either member of the positive pair.
    // Called only after callback validation. No event means no attribution.
    fn negative_reason(self, completed: bool, losses: Option<[u32; 3]>) -> Option<&'static str> {
        let [Some((tag, before)), None, None, Some((echo, after))] = self.points else {
            return None;
        };
        let (id, n, t) = self.negative?;
        if !completed
            || losses != Some([0; 3])
            || self.duplicate
            || self.descriptor
            || self.length
            || self.tag
            || self.qpc
            || tag == 0
            || n != tag
            || echo != tag
            || before <= 0
            || t.saturating_sub(before) <= 1
            || after.saturating_sub(t) <= 1
        {
            return None;
        }
        match id {
            3 => Some("no_stamp"),
            4 => Some("mapping_unconfirmed"),
            _ => None,
        }
    }
    // Preserve independent failures even if one of the four points is missing.
    fn issues(self) -> Vec<&'static str> {
        let mut reasons = Vec::new();
        let (mut tag, mut prev) = (None, None);
        let (mut mismatch, mut invalid, mut order, mut adjacent) =
            (self.tag, self.qpc, false, false);
        for (name, p) in ["BEFORE", "INPUT", "MAPPED", "AFTER_RESET"]
            .into_iter()
            .zip(self.points)
        {
            let Some((n, t)) = p else {
                reasons.push(name);
                continue;
            };
            mismatch |= n == 0 || tag.is_some_and(|v| v != n);
            tag = Some(n);
            if t <= 0 {
                invalid = true;
                continue;
            }
            if let Some(last) = prev {
                order |= t <= last;
                adjacent |= t.saturating_sub(last) == 1;
            }
            prev = Some(t);
        }
        if let Some((_, n, t)) = self.negative {
            let mixed = self.points[1].is_some() || self.points[2].is_some();
            reasons.push(if mixed { "mixed" } else { "negative" });
            mismatch |= n == 0 || self.points.iter().flatten().any(|&(v, _)| v != n);
            invalid |= t <= 0;
            if t > 0 {
                for delta in [
                    self.points[0].map(|(_, b)| t.saturating_sub(b)),
                    self.points[3].map(|(_, a)| a.saturating_sub(t)),
                ]
                .into_iter()
                .flatten()
                {
                    order |= delta <= 0;
                    adjacent |= delta == 1;
                }
            }
        }
        for (bad, name) in [
            (self.descriptor, "descriptor"),
            (self.length, "length"),
            (self.duplicate, "duplicate"),
            (mismatch, "tag"),
            (invalid, "qpc"),
            (order, "order"),
            (adjacent, "adjacent"),
        ] {
            if bad {
                reasons.push(name)
            }
        }
        reasons
    }
    fn why(self) -> String {
        let reasons = self.issues();
        if reasons.is_empty() {
            "ok".into()
        } else {
            reasons.join(",")
        }
    }
    fn result(self, completed: bool, losses: Option<[u32; 3]>) -> Option<u64> {
        if !completed || losses != Some([0; 3]) || !self.issues().is_empty() {
            return None;
        }
        Some(self.points[0]?.0)
    }
}

use windows_sys::Win32::Foundation::ERROR_CTX_CLOSE_PENDING;
const EXPECTED: [u32; 3] = [1, EVENT_TRACE_REAL_TIME_MODE, 0];
#[derive(Clone, Copy)]
struct Stop {
    code: u32,
    fields: [u32; 3],
    losses: [u32; 3],
}
#[derive(Default)]
struct Report {
    start: &'static str,
    reason: Option<&'static str>,
    client: Option<bool>,
    live: Option<bool>,
    disable: Option<bool>,
    stop: Option<Stop>,
    process: Option<u32>,
    drain: &'static str,
    close: Option<u32>,
    losses: Option<[u32; 3]>,
}
impl Report {
    fn decide(
        &mut self,
        client: Result<()>,
        rejected: bool,
        window: Window,
        losses: Option<[u32; 3]>,
    ) -> Result<u64> {
        self.reason = None;
        client?;
        if rejected {
            return Err(Error::Unverified);
        }
        self.reason = window.negative_reason(true, losses);
        window.result(true, losses).ok_or(Error::Unverified)
    }

    fn attempt(
        &mut self,
        enabled: bool,
        mut finished: impl FnMut() -> bool,
        call: impl FnOnce() -> Result<()>,
    ) -> (Result<()>, bool) {
        let running = enabled && !finished();
        self.start = if !enabled {
            "enable"
        } else if !running {
            "early"
        } else {
            "ok"
        };
        let result = if running {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(call))
                .unwrap_or(Err(Error::Unverified))
        } else {
            Err(Error::Unavailable)
        };
        let live = running && !finished();
        self.client = running.then_some(result.is_ok());
        (result, live)
    }

    fn line(&self, marks: &str) -> String {
        let status = |value| match value {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "?",
        };
        let label = |v: &'static str| if v.is_empty() { "?" } else { v };
        let [a, b, c] = self.losses.unwrap_or([u32::MAX; 3]).map(|v| {
            if v == u32::MAX {
                "?".into()
            } else {
                v.to_string()
            }
        });
        format!(
            "VGMR1 DIAG start={} client={} marks={marks} live={} disable={} stop={} drain={} close={} loss={a}/{b}/{c}",
            label(self.start),
            status(self.client),
            status(self.live),
            status(self.disable),
            self.stop_label(),
            label(self.drain),
            match self.close {
                Some(ERROR_CTX_CLOSE_PENDING) => "pending",
                v => status(v.map(|n| n == 0)),
            }
        )
    }
    fn stop_label(&self) -> &'static str {
        match self.stop.map(|s| s.code) {
            None => "?",
            Some(0) => "ok",
            Some(_) => "fail",
        }
    }
    fn details(&self) -> String {
        let code = |v: Option<u32>| v.map_or_else(|| "?".to_string(), |n| n.to_string());
        let field = |i: usize| match self.stop.filter(|s| s.code == 0).map(|s| s.fields[i]) {
            None | Some(u32::MAX) => "?/?".to_string(),
            // Zero is also the initial value. This is a constraint on our
            // non-system session, never evidence that ETW wrote EnableFlags.
            Some(0) if i == 2 => "0/non-system".to_string(),
            Some(v) => format!("{v}/{}", if v == EXPECTED[i] { "ok" } else { "fail" }),
        };
        format!(
            "VGMR1 DIAG STOP={} ProcessTrace={} CloseTrace={} ClientContext={} LogFileMode={} EnableFlags={}",
            code(self.stop.map(|s| s.code)),
            code(self.process),
            code(self.close),
            field(0),
            field(1),
            field(2)
        )
    }
    fn stopped(&mut self, stop: Stop) {
        self.stop = Some(stop);
        self.losses = (stop.code == 0).then_some(stop.losses);
    }
    fn finish(
        &mut self,
        running: bool,
        disable: impl FnOnce() -> bool,
        stop: impl FnOnce() -> Stop,
        drain: impl FnOnce(bool) -> Option<u32>,
        close: impl FnOnce() -> u32,
    ) -> Option<[u32; 3]> {
        self.live = Some(running);
        self.disable = Some(disable());
        let stop = stop();
        self.stopped(stop);
        if stop.code != 0 {
            self.close = Some(close());
            self.process = drain(true);
            self.drain = if self.process == Some(0) {
                "cancel"
            } else {
                "cancel-fail"
            };
            return None;
        }
        self.process = drain(false);
        let drained = self.process == Some(0);
        self.drain = if drained { "ok" } else { "fail" };
        self.close = Some(close());
        self.losses.filter(|_| {
            stop.fields == EXPECTED
                && running
                && self.disable == Some(true)
                && drained
                && self.close == Some(0)
        })
    }
}
#[cfg(test)]
#[path = "event_tests.rs"]
mod tests;

use crate::{Error, Result};
use std::{
    mem::{size_of, zeroed},
    ptr::null,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use windows_sys::Win32::System::Performance::QueryPerformanceCounter;

static USED: AtomicBool = AtomicBool::new(false);
static REJECT: AtomicBool = AtomicBool::new(false);
static WINDOW: std::sync::LazyLock<Mutex<Window>> =
    std::sync::LazyLock::new(|| Mutex::new(Window::default()));
fn mark(slot: usize, tag: u64) -> Result<()> {
    let mut t = 0;
    // SAFETY: user mode, synchronous write to a live local i64.
    if unsafe { QueryPerformanceCounter(&mut t) } == 0 {
        WINDOW.lock().map_err(|_| Error::Unverified)?.qpc = true;
        return Err(Error::Unavailable);
    }
    WINDOW
        .lock()
        .map_err(|_| Error::Unverified)?
        .put(slot, tag, t);
    Ok(())
}
pub(super) fn before(tag: u64) -> Result<()> {
    mark(0, tag)
}
pub(super) fn after(tag: u64) -> Result<()> {
    mark(3, tag)
}

unsafe extern "system" fn record(p: *mut EVENT_RECORD) {
    // SAFETY: ProcessTrace owns this user-mode record and payload until callback return.
    let Some(r) = (unsafe { p.as_ref() }) else {
        REJECT.store(true, Ordering::Release);
        return;
    };
    let h = &r.EventHeader;
    // Ignore only ETW's synthetic session header, never interpret its body.
    if same(&h.ProviderId, &EventTraceGuid)
        && h.EventDescriptor.Opcode == EVENT_TRACE_TYPE_INFO as u8
    {
        return;
    }
    let data = if !same(&h.ProviderId, &PROVIDER) || r.UserDataLength != 8 || r.UserData.is_null() {
        &[][..]
    } else {
        // SAFETY: user mode. Provider and length checked, borrowed only during callback.
        unsafe { std::slice::from_raw_parts(r.UserData.cast::<u8>(), 8) }
    };
    if let Ok(mut w) = WINDOW.lock() {
        if !same(&h.ProviderId, &PROVIDER) {
            w.descriptor = true;
            w.length |= r.UserDataLength != 8 || r.UserData.is_null();
        } else {
            w.event(&h.ProviderId, &h.EventDescriptor, h.TimeStamp, data)
        }
    } else {
        REJECT.store(true, Ordering::Release)
    }
}

#[repr(C)]
struct Properties {
    p: EVENT_TRACE_PROPERTIES,
    logger: [u16; 1024],
    file: [u16; 1024],
}
impl Properties {
    fn blank() -> Self {
        // SAFETY: plain Windows C fields and UTF-16 storage have valid zero representations.
        let mut b: Self = unsafe { zeroed() };
        b.p.Wnode.BufferSize = size_of::<Self>() as u32;
        b.p.LoggerNameOffset = std::mem::offset_of!(Self, logger) as u32;
        b
    }
    fn start() -> Self {
        let mut b = Self::blank();
        b.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        b.p.Wnode.ClientContext = 1;
        b.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        // GUID_NULL requests an ETW-generated GUID. No file on START.
        b
    }
    fn stop(guid: GUID) -> Self {
        let mut b = Self::blank();
        b.p.Wnode.Guid = guid;
        b.p.LogFileNameOffset = std::mem::offset_of!(Self, file) as u32;
        // Only these output-only statistics receive sentinels. No private
        // logger flag, system categories, clock selection or START flags.
        b.p.EventsLost = u32::MAX;
        b.p.LogBuffersLost = u32::MAX;
        b.p.RealTimeBuffersLost = u32::MAX;
        b
    }
}
struct Session<'a> {
    handle: CONTROLTRACE_HANDLE,
    guid: GUID,
    name: &'a [u16],
}
impl Session<'_> {
    fn provider(&self, code: u32) -> bool {
        // SAFETY: owned session, constant provider GUID, no parameters retained by ETW.
        unsafe { EnableTraceEx2(self.handle, &PROVIDER, code, 4, 1, 1, 2000, null()) == 0 }
    }
    fn stop(self) -> Stop {
        self.stop_with(|handle, name, b, op| {
            // SAFETY: one synchronous user-mode STOP by our StartTraceW
            // handle, null name, repr(C) block with two trailing name slots.
            unsafe { ControlTraceW(handle, name, &mut b.p, op) }
        })
    }
    fn stop_with(
        self,
        control: impl FnOnce(
            CONTROLTRACE_HANDLE,
            *const u16,
            &mut Properties,
            EVENT_TRACE_CONTROL,
        ) -> u32,
    ) -> Stop {
        let mut b = Properties::stop(self.guid);
        let code = control(self.handle, null(), &mut b, EVENT_TRACE_CONTROL_STOP);
        let p = b.p;
        // Neither the input GUID nor an unchanged zero proves output. Require
        // the name in our fresh slot. This session was started with GUID_NULL,
        // a VGMR1-Lab name and real-time mode only, never as a system logger.
        let identified = code == 0
            && !same(&self.guid, &GUID::from_u128(0))
            && same(&self.guid, &p.Wnode.Guid)
            && p.LoggerNameOffset as usize == std::mem::offset_of!(Properties, logger)
            && b.logger.get(..self.name.len()) == Some(self.name);
        let observed = |v| if v == 0 { u32::MAX } else { v };
        let clock = observed(p.Wnode.ClientContext);
        let mode = observed(p.LogFileMode);
        let flags = if p.EnableFlags == 0 && (!identified || mode != EVENT_TRACE_REAL_TIME_MODE) {
            u32::MAX
        } else {
            p.EnableFlags
        };
        Stop {
            code,
            fields: [clock, mode, flags],
            losses: if identified {
                [p.EventsLost, p.LogBuffersLost, p.RealTimeBuffersLost]
            } else {
                [u32::MAX; 3]
            },
        }
    }
}

fn wait_for_exit(trace: &thread::JoinHandle<u32>, limit: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    while !trace.is_finished() {
        if start.elapsed() >= limit {
            return false;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    true
}

fn collect(report: &mut Report, call: impl FnOnce() -> Result<()>) -> Result<u64> {
    report.start = "used";
    if USED.swap(true, Ordering::AcqRel) {
        return Err(Error::Conflict);
    }
    report.start = "nonce";
    let id = super::kext::client::fresh().ok_or(Error::Unavailable)?;
    let mut name: Vec<u16> = format!("VGMR1-Lab-{id:016X}\0").encode_utf16().collect();
    let mut props = Properties::start();
    let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
    report.start = "session";
    // SAFETY: user mode, NUL-terminated name and sized property block. On name
    // collision we never attach to, configure or stop the existing session.
    if unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut props.p) } != 0 {
        return Err(Error::Unavailable);
    }

    // SAFETY: EVENT_TRACE_LOGFILEW is zero-initializable. Its logger name,
    // record callback and storage outlive ProcessTrace and CloseTrace.
    let mut log: Box<EVENT_TRACE_LOGFILEW> = Box::new(unsafe { zeroed() });
    log.LoggerName = name.as_mut_ptr();
    let session = Session {
        handle,
        guid: props.p.Wnode.Guid,
        name: &name,
    };
    log.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME
        | PROCESS_TRACE_MODE_EVENT_RECORD
        | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    log.Anonymous2.EventRecordCallback = Some(record);
    // SAFETY: synchronous open with live storage above. No ETL path.
    let reader = unsafe { OpenTraceW(&mut *log) };
    if reader.Value == u64::MAX {
        report.start = "reader";
        report.stopped(session.stop());
        return Err(Error::Unavailable);
    }
    let trace = thread::Builder::new().spawn(move || {
        // SAFETY: one open real-time consumer, static callback. Normal close
        // happens only after ProcessTrace drains the stopped session.
        unsafe { ProcessTrace(&reader, 1, null(), null()) }
    });
    let Ok(trace) = trace else {
        report.start = "thread";
        report.stopped(session.stop());
        // SAFETY: no worker started. The open consumer is ours.
        report.close = Some(unsafe { CloseTrace(reader) });
        return Err(Error::Unavailable);
    };
    let enabled = session.provider(EVENT_CONTROL_CODE_ENABLE_PROVIDER);
    let (result, live) = report.attempt(enabled, || trace.is_finished(), call);
    let disabled = session.provider(EVENT_CONTROL_CODE_DISABLE_PROVIDER);
    let mut timed_out = false;
    let losses = report.finish(
        live,
        || disabled,
        || session.stop(),
        |interrupt| {
            if interrupt && !wait_for_exit(&trace, std::time::Duration::from_secs(5)) {
                // Failed STOP and a reader that did not exit after CloseTrace.
                // Keep all callback storage alive until this one-shot process exits.
                timed_out = true;
                return None;
            }
            trace.join().ok()
        },
        // SAFETY: single close after join, or interrupt this real-time
        // reader on STOP error. Logger storage lives through both paths.
        || unsafe { CloseTrace(reader) },
    );
    if timed_out {
        Box::leak(log);
        std::mem::forget(name);
        return result.and(Err(Error::Unverified));
    }
    let Ok(window) = WINDOW.lock() else {
        return result.and(Err(Error::Unverified));
    };
    report.decide(result, REJECT.load(Ordering::Acquire), *window, losses)
}
pub(super) fn capture(call: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut report = Report::default();
    let outcome = collect(&mut report, call);
    let mut marks = WINDOW
        .lock()
        .map(|w| w.why())
        .unwrap_or_else(|_| "lock".into());
    if REJECT.load(Ordering::Acquire) {
        if marks == "ok" {
            marks.clear()
        } else {
            marks.push(',')
        }
        marks.push_str("callback")
    }
    if let Some(reason) = report.reason {
        marks.push(',');
        marks.push_str(reason);
    }
    println!("{}", report.line(&marks));
    println!("{}", report.details());
    match outcome {
        Ok(tag) => {
            println!("VGMR1 {tag:016x} CORRELATED_ONLY NO_GRANT");
            Ok(())
        }
        Err(e) => {
            println!("VGMR1 UNKNOWN NO_GRANT");
            Err(e)
        }
    }
}
