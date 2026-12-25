// SPDX-License-Identifier: GPL-3.0-only
//! Passive observations cannot construct authorization evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub guid: [u8; 16],
    pub luid: u64,
    pub index: u32,
    pub compartment: u32,
    pub kind: u32,
}
impl Binding {
    pub fn virtual_candidate(self) -> bool {
        self.valid() && matches!(self.kind, 53 | 131)
    }
    pub fn valid(self) -> bool {
        self.guid != [0; 16]
            && self.luid != 0
            && self.index != 0
            && self.compartment != 0
            && self.kind != 0
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Path {
    Unknown,
    Missing,
    Partial,
    Split,
    Virtual,
    Other,
}
pub fn classify(a: Option<Binding>, b: Option<Binding>) -> Path {
    if [a, b].into_iter().flatten().any(|link| !link.valid()) {
        return Path::Unknown;
    }
    match (a, b) {
        (None, None) => Path::Missing,
        (Some(a), Some(b)) if a != b => Path::Split,
        (Some(a), Some(_)) if a.virtual_candidate() => Path::Virtual,
        (Some(_), Some(_)) => Path::Other,
        _ => Path::Partial,
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub interfaces: [u8; 32],
    pub routes: [u8; 32],
    pub dns: [u8; 32],
    pub cores: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Event {
    #[default]
    Initial,
    Interfaces,
    Routes,
    Dns,
    Cores,
    Multiple,
    Unavailable,
    Recovered,
}
#[derive(Default)]
pub struct Monitor {
    last: Option<Snapshot>,
    generation: u64,
    event: Event,
}
impl Monitor {
    /// Local serial of observed changes, never a kernel lease or network epoch.
    pub fn record(&mut self, next: Option<Snapshot>) -> (u64, Event) {
        use Event::*;
        if self.generation == 0 || self.last != next {
            self.event = match (self.last, next) {
                (_, None) => Unavailable,
                (None, _) if self.generation == 0 => Initial,
                (None, _) => Recovered,
                (Some(a), Some(b)) => match (
                    a.interfaces != b.interfaces,
                    a.routes != b.routes,
                    a.dns != b.dns,
                    a.cores != b.cores,
                ) {
                    (true, false, false, false) => Interfaces,
                    (false, true, false, false) => Routes,
                    (false, false, true, false) => Dns,
                    (false, false, false, true) => Cores,
                    _ => Multiple,
                },
            };
            self.generation = self.generation.saturating_add(1);
            self.last = next;
        }
        (self.generation, self.event)
    }
}
