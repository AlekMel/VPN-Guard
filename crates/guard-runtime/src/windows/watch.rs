// SPDX-License-Identifier: GPL-3.0-only
//! Process-local invalidation only. No driver epoch is inferred from this counter.
use super::*;
use std::sync::atomic::AtomicU64;
use windows_sys::Win32::{NetworkManagement::IpHelper::*, Networking::WinSock::AF_UNSPEC};

static CHANGES: AtomicU64 = AtomicU64::new(0);
static LIVE: AtomicBool = AtomicBool::new(false);

fn advance(counter: &AtomicU64) {
    let mut prior = counter.load(Ordering::Acquire);
    while let Some(next) = prior.checked_add(1) {
        match counter.compare_exchange_weak(prior, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(value) => prior = value,
        }
    }
}

pub(super) fn epoch() -> Option<u64> {
    let value = CHANGES.load(Ordering::Acquire);
    (LIVE.load(Ordering::Acquire) && value != 0 && value != u64::MAX).then_some(value)
}

// These callbacks borrow nothing from the subscriber. No allocation, locks,
// IPC or dereference of Windows-owned callback parameters.
macro_rules! callback {
    ($name:ident, $row:ty) => {
        extern "system" fn $name(
            _: *const std::ffi::c_void,
            _: *const $row,
            _: MIB_NOTIFICATION_TYPE,
        ) {
            advance(&CHANGES);
        }
    };
}
callback!(route, MIB_IPFORWARD_ROW2);
callback!(interface, MIB_IPINTERFACE_ROW);
callback!(address, MIB_UNICASTIPADDRESS_ROW);

pub(super) struct Watch {
    registrations: Vec<HANDLE>,
    live: bool,
}
impl Watch {
    pub(super) fn start() -> Option<Self> {
        let mut watch = Self {
            registrations: Vec::new(),
            live: false,
        };
        macro_rules! register {
            ($api:ident, $callback:ident) => {{
                let mut h = 0;
                // SAFETY: user mode. Synchronous output to a live HANDLE. Callback
                // code and counters have process lifetime, with no supplied context.
                if unsafe { $api(AF_UNSPEC, Some($callback), null(), 0, &mut h) } != 0 || h == 0 {
                    return None;
                }
                watch.registrations.push(h);
            }};
        }
        register!(NotifyRouteChange2, route);
        register!(NotifyIpInterfaceChange, interface);
        register!(NotifyUnicastIpAddressChange, address);
        advance(&CHANGES);
        LIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        watch.live = true;
        Some(watch)
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        if self.live {
            LIVE.store(false, Ordering::Release);
            advance(&CHANGES);
        }
        for h in self.registrations.drain(..) {
            // SAFETY: user-mode subscriber thread only. Each successful subscription
            // has one owner. Callbacks never wait for this thread or access its stack.
            unsafe { CancelMibChangeNotify2(h) };
        }
    }
}

#[test]
fn notification_overflow_never_reuses_an_epoch() {
    let n = AtomicU64::new(u64::MAX - 1);
    advance(&n);
    advance(&n);
    assert_eq!(n.load(Ordering::Acquire), u64::MAX);
}
