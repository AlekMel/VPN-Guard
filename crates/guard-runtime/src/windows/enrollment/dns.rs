// SPDX-License-Identifier: GPL-3.0-only
//! Internal lab observation only. A successful marker is a one-shot report,
//! never a grant, cached qualification or replacement for packet evidence.
use super::{AccessMode, Confirmed, STOP, kext, watch};
use guard_policy::{
    flow::LinkKey,
    transition::{Control, ProofWindow},
};
use std::{
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, TryRecvError, channel},
    },
};

pub(super) mod lab;
#[cfg(test)]
mod tests;

/// Separate, explicitly provisioned test profile. The provider must withdraw
/// it on revocation and advance generation even for an identical replacement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::windows) struct LabProfile {
    pub fingerprint: [u8; 32],
    pub sequence: u64,
    pub generation: u64,
    pub tunnel: [LinkKey; 2],
    pub resolver: IpAddr,
    pub answer: [u8; 4],
    pub deadline: u64,
}
/// Current trusted lab configuration and independently claimed tunnel.
/// No IPC input, registry draft or model fallback.
pub(in crate::windows) type Source = Arc<dyn Fn() -> Option<(LabProfile, Control)> + Send + Sync>;

#[derive(Debug, PartialEq, Eq)]
pub(in crate::windows) enum Status {
    Disabled,
    Unavailable,
    Pending,
    Failed,
    Matched,
}

#[derive(Clone, Copy)]
struct Live {
    profile: LabProfile,
    control: Control,
    session: [u8; 32],
    epoch: u64,
    now: u64,
}
type State = Arc<Mutex<Option<Confirmed>>>;
fn read(source: &Source, state: &State, expected: Option<Binding>) -> Option<Live> {
    if STOP.load(Ordering::Acquire) {
        return None;
    }
    let session = state.lock().ok()?.as_ref()?.session;
    let (profile, control) = source()?;
    let epoch = watch::epoch()?;
    let mut slot = state.lock().ok()?;
    let c = slot.as_mut()?;
    let first = Live {
        profile,
        control,
        session,
        epoch,
        now: kext::interrupt_seconds(),
    };
    let binding = Binding::new(first)?;
    if expected.is_some_and(|key| !key.current(first))
        || c.session != session
        || c.record.profile != profile.fingerprint
        || c.record.seq != profile.sequence
        || profile.tunnel.iter().any(|t| t.device != c.profile.tun)
    {
        return None;
    }
    // Never hold the approval lock over send, wait or receive.
    if c.current().is_none() || !c.observation.as_mut()?.refresh(&c.profile) {
        *slot = None;
        return None;
    }
    drop(slot);
    // Re-read the provider after the synchronous Windows checks. A worker
    // must not carry a previous service decision into a replacement.
    let (profile, control) = source()?;
    let slot = state.lock().ok()?;
    let live = Live {
        profile,
        control,
        session: slot.as_ref()?.session,
        epoch: watch::epoch()?,
        now: kext::interrupt_seconds(),
    };
    (binding.current(live) && !STOP.load(Ordering::Acquire)).then_some(live)
}

#[derive(Clone, Copy)]
struct Binding {
    profile: LabProfile,
    window: ProofWindow,
    session: [u8; 32],
    epoch: u64,
}
impl Binding {
    fn new(l: Live) -> Option<Self> {
        let window = l.control.window(l.now, l.profile.deadline).ok()?;
        let key = Self {
            profile: l.profile,
            window,
            session: l.session,
            epoch: l.epoch,
        };
        key.current(l).then_some(key)
    }
    fn current(self, l: Live) -> bool {
        self.profile.generation != 0
            && self.profile.sequence != 0
            && self.profile.fingerprint != [0; 32]
            && self.profile.answer != [0; 4]
            && self.profile == l.profile
            && self.session == l.session
            && self.epoch == l.epoch
            && l.control.check_claim(self.window, l.now).is_ok()
    }
}
struct Job {
    key: Binding,
    cancel: Arc<AtomicBool>,
    result: Receiver<bool>,
}
impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}
fn step(
    job: &mut Option<Job>,
    live: Option<Live>,
    spawn: impl FnOnce(Binding, Arc<AtomicBool>) -> Receiver<bool>,
) -> Status {
    let Some(l) = live else {
        *job = None;
        return Status::Unavailable;
    };
    if let Some(active) = job {
        if !active.key.current(l) {
            *job = None;
            return Status::Unavailable;
        }
        let status = match active.result.try_recv() {
            Ok(true) => Status::Matched,
            Err(TryRecvError::Empty) => return Status::Pending,
            _ => Status::Failed,
        };
        *job = None;
        return status;
    }
    let Some(key) = Binding::new(l) else {
        return Status::Unavailable;
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let result = spawn(key, cancel.clone());
    *job = Some(Job {
        key,
        cancel,
        result,
    });
    Status::Pending
}

#[derive(Default)]
pub(super) struct Monitor {
    source: Option<Source>,
    job: Mutex<Option<Job>>,
}
impl Monitor {
    pub(super) fn new(mode: AccessMode, source: Option<Source>) -> Self {
        Self {
            source: source.filter(|_| mode.global()),
            job: Mutex::new(None),
        }
    }
    pub(super) fn cancel(&self) {
        if let Ok(mut job) = self.job.lock() {
            *job = None;
        }
    }
    pub(super) fn poll(&self, state: &State) -> Status {
        let Some(source) = &self.source else {
            return Status::Disabled;
        };
        let live = read(source, state, None);
        let Ok(mut job) = self.job.lock() else {
            return Status::Unavailable;
        };
        step(&mut job, live, |key, cancel| {
            let state = state.clone();
            let source = source.clone();
            let (tx, rx) = channel();
            // Spawn failure or panic disconnects the channel and fails closed.
            let _ = std::thread::Builder::new().spawn(move || {
                let current = || {
                    if cancel.load(Ordering::Acquire) {
                        return None;
                    }
                    let l = read(&source, &state, Some(key))?;
                    (!cancel.load(Ordering::Acquire) && key.current(l)).then_some(l.control)
                };
                let p = key.profile;
                let matched =
                    crate::dns::observe_marker(p.tunnel, p.resolver, p.answer, p.deadline, current);
                let _ = tx.send(matched && current().is_some());
            });
            rx
        })
    }
}
