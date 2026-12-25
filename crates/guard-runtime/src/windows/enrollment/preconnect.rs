// SPDX-License-Identifier: GPL-3.0-only
//! Obtain the approved static carrier without consulting live TCP rows.
use super::{Active, Channel, Profile};
use crate::windows::watch;
use std::sync::Arc;

pub(in crate::windows) struct Ticket {
    active: Active,
    session: [u8; 32],
    profile: Profile,
    epoch: u64,
}

impl Channel {
    // Capture on the controlling thread. Its guard remains responsible for
    // invalidation on errors/timeouts, just like Channel::diagnostic.
    pub(in crate::windows) fn preconnect_ticket(&mut self) -> Option<Ticket> {
        let state = self.active.0.lock().ok()?;
        let c = state.as_ref()?;
        if self.used
            || self.expected != Some(c.session)
            || c.session == [0; 32]
            || c.observation.is_some()
        {
            return None;
        }
        let epoch = watch::epoch()?;
        self.used = true;
        Some(Ticket {
            active: self.active.clone(),
            session: c.session,
            profile: c.profile.clone(),
            epoch,
        })
    }
}
impl Ticket {
    pub(in crate::windows) fn same_channel(&self, channel: &Channel) -> bool {
        Arc::ptr_eq(&self.active.0, &channel.active.0) && channel.expected == Some(self.session)
    }
    pub(in crate::windows) fn current(&self) -> Option<(&Profile, [u8; 32])> {
        let state = self.active.0.lock().ok()?;
        let c = state.as_ref()?;
        if c.session != self.session || c.profile != self.profile {
            return None;
        }
        c.current()?;
        if watch::epoch()? != self.epoch {
            return None;
        }
        Some((&self.profile, self.session))
    }
}
