// SPDX-License-Identifier: GPL-3.0-only
//! Process-local suggestions only. Never claim interface ownership, DNS or access.
//!
//! ```no_run
//! use guard_runtime::adapter_hints::{Picker, Problem};
//! fn select(explicit: impl FnOnce(&[guard_runtime::adapter_hints::Candidate])
//!     -> Option<(usize, usize)>) -> Result<Option<(u128, u128)>, Problem> {
//!     let mut picker = Picker::start()?;
//!     let rows = picker.refresh()?;
//!     let Some((a,b)) = explicit(&rows) else { return Ok(None) };
//!     picker.choose(rows.get(a).ok_or(Problem::Stale)?,
//!                   rows.get(b).ok_or(Problem::Stale)?).map(Some)
//! }
//! ```
use super::super::watch;
use super::{
    Binding, GetIfEntry2, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IfOperStatusUp, MIB_IF_ROW2,
    links, table_digest,
};
use std::sync::Arc;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Physical,
    Tun,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Problem {
    Unavailable,
    Stale,
    WrongRole,
    MissingName,
    DuplicateName,
    DuplicateIdentity,
    NotUp,
    NoFamily,
}

/// Describes one role in a refresh result. Even One requires an explicit click.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Availability {
    Missing,
    AllDisabled,
    One,
    Multiple(usize),
}

pub fn availability(rows: &[Candidate], kind: Kind) -> Availability {
    let matching = rows.iter().filter(|c| c.kind == kind);
    let total = matching.clone().count();
    match matching.filter(|c| c.problem.is_none()).count() {
        0 if total == 0 => Availability::Missing,
        0 => Availability::AllDisabled,
        1 => Availability::One,
        n => Availability::Multiple(n),
    }
}

fn label(name: &str) -> &str {
    if name.chars().any(|c| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
        ""
    } else {
        name.trim()
    }
}

fn role(link: Binding) -> Option<Kind> {
    if link.virtual_candidate() {
        Some(Kind::Tun)
    } else if link.valid() && matches!(link.kind, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211) {
        Some(Kind::Physical)
    } else {
        None
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Row {
    link: Binding,
    name: String,
    status: i32,
    ipv4: bool,
    ipv6: bool,
}

// No Debug or serialization of local names and identities.
#[derive(Clone)]
pub struct Candidate {
    batch: Arc<()>,
    row: Row,
    kind: Kind,
    problem: Option<Problem>,
}

impl Candidate {
    pub fn name(&self) -> &str {
        label(&self.row.name)
    }
    pub fn interface_type(&self) -> u32 {
        self.row.link.kind
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// Native VGP2 representation, for the existing display_guid helper.
    pub fn guid(&self) -> u128 {
        u128::from_le_bytes(self.row.link.guid)
    }
    pub fn luid(&self) -> u64 {
        self.row.link.luid
    }
    pub fn index(&self) -> u32 {
        self.row.link.index
    }
    pub fn compartment(&self) -> u32 {
        self.row.link.compartment
    }
    /// Windows IF_OPER_STATUS.
    pub fn status(&self) -> i32 {
        self.row.status
    }
    /// Preferred unicast addresses observed, no reachability inference.
    pub fn ipv4(&self) -> bool {
        self.row.ipv4
    }
    pub fn ipv6(&self) -> bool {
        self.row.ipv6
    }
    pub fn problem(&self) -> Option<Problem> {
        self.problem
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Frame {
    epoch: u64,
    links: [u8; 32],
    routes: [u8; 32],
    dns: [u8; 32],
    rows: Vec<Row>,
}

impl Frame {
    fn read() -> Option<Self> {
        let epoch = watch::epoch()?;
        let inventory = links([0; 16])?;
        if inventory.entries.len() > 512 {
            return None;
        }
        let mut rows = Vec::new();
        for adapter in inventory.entries {
            let link = adapter.link;
            if role(link).is_none() {
                continue;
            }
            // SAFETY: user mode. Local initialized MIB row, queried synchronously
            // by LUID. The fixed-size alias is copied before the row goes away.
            let (iface, guid) = unsafe {
                let mut iface: MIB_IF_ROW2 = std::mem::zeroed();
                iface.InterfaceLuid.Value = link.luid;
                if GetIfEntry2(&mut iface) != 0 || iface.InterfaceLuid.Value != link.luid {
                    return None;
                }
                (
                    iface,
                    std::mem::transmute::<windows_sys::core::GUID, [u8; 16]>(iface.InterfaceGuid),
                )
            };
            if guid != link.guid
                || iface.InterfaceIndex != link.index
                || iface.Type != link.kind
                || (iface.OperStatus == IfOperStatusUp) != adapter.up
            {
                return None;
            }
            let len = iface.Alias.iter().position(|v| *v == 0)?;
            let name = String::from_utf16(&iface.Alias[..len]).ok()?;
            rows.push(Row {
                link,
                name,
                status: iface.OperStatus,
                ipv4: adapter.addresses.iter().any(|(a, _)| a.is_ipv4()),
                ipv6: adapter.addresses.iter().any(|(a, _)| a.is_ipv6()),
            });
        }
        rows.sort_by_key(|r| (r.link.guid, r.link.luid, r.link.index));
        let routes = table_digest()?;
        (watch::epoch()? == epoch).then_some(Self {
            epoch,
            links: inventory.signature,
            dns: inventory.dns,
            routes,
            rows,
        })
    }

    fn stable() -> Option<Self> {
        let first = Self::read()?;
        (first == Self::read()? && watch::epoch()? == first.epoch).then_some(first)
    }

    fn problem(&self, index: usize) -> Option<Problem> {
        let r = &self.rows[index];
        let key = label(&r.name).to_uppercase();
        if key.is_empty() {
            return Some(Problem::MissingName);
        }
        for (i, other) in self.rows.iter().enumerate() {
            if i == index {
                continue;
            }
            if r.link.guid == other.link.guid
                || r.link.luid == other.link.luid
                || (r.link.index == other.link.index
                    && r.link.compartment == other.link.compartment)
            {
                return Some(Problem::DuplicateIdentity);
            }
            if key == label(&other.name).to_uppercase() {
                return Some(Problem::DuplicateName);
            }
        }
        if r.status != IfOperStatusUp {
            return Some(Problem::NotUp);
        }
        if !r.ipv4 && !r.ipv6 {
            return Some(Problem::NoFamily);
        }
        None
    }
}

#[derive(Default)]
struct State(Option<(Arc<()>, Frame)>);
impl State {
    fn replace(&mut self, frame: Frame) -> Vec<Candidate> {
        let batch = Arc::new(());
        let list = frame
            .rows
            .iter()
            .enumerate()
            .filter_map(|(i, r)| {
                Some(Candidate {
                    batch: batch.clone(),
                    row: r.clone(),
                    kind: role(r.link)?,
                    problem: frame.problem(i),
                })
            })
            .collect();
        self.0 = Some((batch, frame));
        list
    }

    fn resolve(
        &mut self,
        physical: &Candidate,
        tun: &Candidate,
        fresh: Option<Frame>,
    ) -> Result<(u128, u128), Problem> {
        let (batch, frame) = self.0.take().ok_or(Problem::Stale)?;
        if !Arc::ptr_eq(&batch, &physical.batch)
            || !Arc::ptr_eq(&batch, &tun.batch)
            || frame != fresh.ok_or(Problem::Unavailable)?
        {
            return Err(Problem::Stale);
        }
        if physical.kind != Kind::Physical || tun.kind != Kind::Tun {
            return Err(Problem::WrongRole);
        }
        if let Some(reason) = physical.problem.or(tun.problem) {
            return Err(reason);
        }
        Ok((physical.guid(), tun.guid()))
    }
}

/// One picker on the GUI worker. Watch is process-local and single-owner.
pub struct Picker {
    _watch: watch::Watch,
    state: State,
}

impl Picker {
    pub fn start() -> Result<Self, Problem> {
        Ok(Self {
            _watch: watch::Watch::start().ok_or(Problem::Unavailable)?,
            state: State::default(),
        })
    }

    /// Discard previous choices even if the new read fails.
    pub fn refresh(&mut self) -> Result<Vec<Candidate>, Problem> {
        self.state = State::default();
        Ok(self
            .state
            .replace(Frame::stable().ok_or(Problem::Unavailable)?))
    }

    /// A failed check permanently invalidates the displayed list.
    pub fn current(&mut self) -> bool {
        if self
            .state
            .0
            .as_ref()
            .is_some_and(|(_, old)| Frame::read().as_ref() == Some(old))
        {
            return true;
        }
        self.state = State::default();
        false
    }

    /// Explicit, one-shot choice. Return physical then TUN, never auto-select.
    pub fn choose(
        &mut self,
        physical: &Candidate,
        tun: &Candidate,
    ) -> Result<(u128, u128), Problem> {
        self.state.resolve(physical, tun, Frame::stable())
    }
}
