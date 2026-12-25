// SPDX-License-Identifier: GPL-3.0-only
//! Optional one-shot diagnostic on an already authenticated, reset FileChannel.
//! No activation, network operations, approval creation or process launch.
use super::{FileChannel, Session, candidate, checked_sample, interrupt_seconds, query_instance};
use crate::device::{Fault, Phase};
use crate::windows::{barrier, enrollment::preconnect::Ticket, instance, watch};
mod bridge;
mod events;
#[path = "../../../../../kernel/protocol/src/observation.rs"]
mod wire;

// Disposable lab only. Diagnostics never enter the evidence channel.
#[cfg(feature = "lab-tcp")]
fn timing(
    trace: Option<&crate::windows::run_id::Trace>,
    pid: u32,
    kind: &str,
    begin: u64,
    end: u64,
) {
    let line = if let Some(t) = trace {
        let Some(line) = t.timing(pid, kind, begin, end) else {
            return;
        };
        line
    } else {
        format!("VGTC1 {pid} {kind} {begin} {end}")
    };
    let message = crate::windows::wide(&line);
    // SAFETY: user mode. Synchronous debugger notification borrows a live
    // NUL-terminated buffer. Only the lab run ID, process ID and timings leave.
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(message.as_ptr());
    }
}

fn exchange(
    device: &crate::windows::Handle,
    input: &[u8; wire::INPUT],
) -> Option<[u8; wire::OUTPUT]> {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    if super::STOP.load(Ordering::Acquire) {
        return None;
    }
    let mut output = [0; wire::OUTPUT];
    let mut returned = 0;
    // SAFETY: user mode. FileChannel owns a synchronous, non-overlapped
    // handle. Both disjoint buffers and count live through completion.
    let ok = unsafe {
        DeviceIoControl(
            device.0,
            wire::IOCTL,
            input.as_ptr().cast(),
            input.len() as u32,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && returned == wire::OUTPUT as u32 && !super::STOP.load(Ordering::Acquire))
        .then_some(output)
}
pub(super) use events::Report;
use events::{Attempt, Scope};

struct Carrier {
    binding: instance::Binding,
    image: barrier::HeldImage,
    pid: u32,
    created: u64,
    epoch: u64,
}
impl Carrier {
    fn capture(ticket: &Ticket) -> Option<Self> {
        let (p, _) = ticket.current()?;
        let epoch = watch::epoch()?;
        let process = candidate(&p.carrier.path, p.user)?;
        let pid = process.pid()?;
        let created = process.created();
        let image = barrier::profile_image(p.carrier.key()).ok()?;
        let binding = instance::Binding::capture(process, &image.file)?;
        let held = Self {
            binding,
            image,
            pid,
            created,
            epoch,
        };
        held.check(ticket)?;
        Some(held)
    }

    fn check(&self, ticket: &Ticket) -> Option<()> {
        let (p, _) = ticket.current()?;
        let process = candidate(&p.carrier.path, p.user)?;
        (process.pid()? == self.pid
            && process.created() == self.created
            && instance::matches_file_id(&self.image.file, p.carrier.key())
            && self.binding.matches(&process, &self.image.file)
            && watch::epoch()? == self.epoch)
            .then_some(())
    }
}

/// Move this result to the original caller. A delayed worker must not be
/// able to publish after the clock, approval or retained objects changed.
pub(super) struct Receipt(Option<(Ticket, Carrier, Attempt, Scope, events::Snapshot)>);

impl Receipt {
    pub(super) fn finish(self) -> Report {
        let Some((ticket, carrier, attempt, scope, snapshot)) = self.0 else {
            return Report::Rejected;
        };
        if carrier.check(&ticket).is_none() {
            return Report::Rejected;
        }
        attempt.finish(Some(snapshot), scope, interrupt_seconds())
    }
}

/// Consumes the same file through final RevokeAll + empty Status. Keep
/// driver identity, timeout and STOP checks in the existing caller.
pub(super) fn diagnose(
    session: Session<'_, FileChannel>,
    ticket: Ticket,
    #[cfg(feature = "lab-tcp")] trace: Option<&crate::windows::run_id::Trace>,
) -> std::result::Result<Receipt, Fault> {
    let held = Carrier::capture(&ticket);
    let mut pending = None;
    let observed = session.diagnose(|channel, q| {
        let carrier = held.as_ref()?;
        if !ticket.same_channel(&channel.2) || q.phase != Phase::BeforePrepare || q.expected != 0 {
            return None;
        }
        let start = q.deadline.checked_sub(3)?;
        let (profile, approval) = ticket.current()?;
        let birth = checked_sample(
            q.deadline,
            || carrier.check(&ticket),
            interrupt_seconds,
            || {
                carrier.binding.query(&carrier.image.file, |process, file| {
                    query_instance(&channel.0, q, carrier.pid, process, file)
                })
            },
        )?;
        let scope = Scope {
            session: q.session,
            network: q.network,
            revision: q.revision,
            last: q.last,
            deadline: q.deadline,
            pid: carrier.pid,
            birth,
            created: carrier.created,
            approval,
            epoch: carrier.epoch,
            peer: profile.peer,
        };
        #[cfg(feature = "lab-tcp")]
        let arm = std::cell::Cell::new(None);
        let (attempt, snapshot) = bridge::observe(
            scope,
            start,
            interrupt_seconds,
            |input| {
                carrier.check(&ticket)?;
                #[cfg(feature = "lab-tcp")]
                let begin = super::interrupt_ticks();
                let result = exchange(&channel.0, input);
                #[cfg(feature = "lab-tcp")]
                if scope.peer == std::net::SocketAddr::from(([93, 184, 216, 34], 443)) {
                    let end = super::interrupt_ticks();
                    match wire::Request::decode(input)?.id {
                        0 => arm.set(Some((begin, end))),
                        _ => timing(trace, scope.pid, "READ", begin, end),
                    }
                }
                result
            },
            || {
                // Only reached after the ARM reply has passed all checks.
                #[cfg(feature = "lab-tcp")]
                if let Some((begin, end)) = arm.get() {
                    timing(trace, scope.pid, "ARM", begin, end);
                }
                // Passive sampling only. Do not start a connection or relax policy.
                std::thread::sleep(std::time::Duration::from_millis(75));
                Some(())
            },
        )?;
        pending = Some((attempt, scope, snapshot));
        Some(birth)
    })?;
    Ok(Receipt(match (observed, held, pending) {
        (true, Some(carrier), Some((attempt, scope, snapshot)))
            if carrier.check(&ticket).is_some() =>
        {
            Some((ticket, carrier, attempt, scope, snapshot))
        }
        _ => None,
    }))
}

#[cfg(feature = "lab-vgam")]
pub(super) struct Measurement(Option<(Ticket, Carrier, crate::windows::live::Process, u64)>);

#[cfg(feature = "lab-vgam")]
impl Measurement {
    pub(super) fn partial(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|(ticket, carrier, app, until)| {
                pair_current(ticket, carrier, app).is_some()
                    && interrupt_seconds().checked_add(3) == Some(*until)
            })
    }
}

#[cfg(feature = "lab-vgam")]
fn pair_current(
    ticket: &Ticket,
    carrier: &Carrier,
    app: &crate::windows::live::Process,
) -> Option<()> {
    carrier.check(ticket)?;
    let (p, _) = ticket.current()?;
    app.current(&p.app.path, p.user, Some(&super::AppFailure::default()))
        .then_some(())
}

// Explicit untagged lab reset only. No TCP row, DNS route or plan required.
// Keep both process/file pairs until the dispatcher validates the reset.
#[cfg(feature = "lab-vgam")]
pub(super) fn measure(
    session: Session<'_, FileChannel>,
    ticket: Ticket,
    tag: Option<std::num::NonZeroU64>,
) -> Result<Measurement, Fault> {
    let held = (|| {
        let carrier = Carrier::capture(&ticket)?;
        let (p, _) = ticket.current()?;
        let process = super::application(&p.app.path, p.user, &super::AppFailure::default())?;
        if process.pid()? == carrier.pid {
            return None;
        }
        let app = crate::windows::live::Process::capture(process, &p.app)?;
        Some((carrier, app))
    })();
    let mut until = 0;
    let observed = session.diagnose(|channel, q| {
        let (carrier, app) = held.as_ref()?;
        if !ticket.same_channel(&channel.2) {
            return None;
        }
        until = q.deadline;
        let (p, _) = ticket.current()?;
        let current = || pair_current(&ticket, carrier, app);
        let mut login = None;
        let key = checked_sample(until, current, interrupt_seconds, || {
            carrier.binding.query(&carrier.image.file, |process, file| {
                login = Some(process.session());
                query_instance(&channel.0, q, carrier.pid, process, file)
            })
        })?;
        let echo = app.query(|_, process, file| {
            if Some(process.session()) != login {
                return None;
            }
            super::application_sample(&channel.0, q, key, (p.user, tag), process, file, || {
                current().is_some()
            })
        })?;
        tag.is_none_or(|n| n.get() == echo).then_some(key)
    })?;
    Ok(Measurement(
        held.filter(|_| observed)
            .map(|(carrier, app)| (ticket, carrier, app, until)),
    ))
}
