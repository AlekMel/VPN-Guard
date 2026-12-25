// SPDX-License-Identifier: GPL-3.0-only
//! Lab correlation only. No process-wide current run or evidence state.
use std::sync::{Mutex, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Id([u8; 32]);
impl Id {
    pub(super) fn parse(b: &[u8]) -> Option<Self> {
        let id: [u8; 32] = b.try_into().ok()?;
        (id != [b'0'; 32]
            && id
                .iter()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()))
        .then_some(Self(id))
    }
    pub(super) fn request(self, payload: &[u8]) -> Vec<u8> {
        [b"VGT2".as_slice(), &self.0, payload].concat()
    }
    pub(super) fn split(b: &[u8]) -> Option<(Self, &[u8])> {
        let tail = b.strip_prefix(b"VGT2")?;
        Some((Self::parse(tail.get(..32)?)?, &tail[32..]))
    }
    pub(super) fn reply(self, payload: &[u8]) -> Vec<u8> {
        [b"VGR2".as_slice(), &self.0, payload].concat()
    }
    pub(super) fn review(self, b: &[u8]) -> Option<&[u8]> {
        let body = b.strip_prefix(b"VGR2")?.strip_prefix(self.0.as_slice())?;
        (body.len() == 40).then_some(body)
    }
    // Reserve only after operator, revision, image and barrier checks. Never
    // recycle a failed or cancelled run during this service lifetime.
    pub(super) fn reserve(self) -> Option<Trace> {
        static USED: Mutex<std::collections::BTreeSet<Id>> =
            Mutex::new(std::collections::BTreeSet::new());
        let mut used = USED.lock().ok()?;
        if used.len() >= 4096 || !used.insert(self) {
            return None;
        }
        Some(Trace {
            id: self,
            pid: OnceLock::new(),
            message: OnceLock::new(),
        })
    }
}
pub(super) struct Trace {
    pub(super) id: Id,
    pid: OnceLock<u32>,
    pub(super) message: OnceLock<&'static str>,
}
impl Trace {
    pub(super) fn timing(&self, pid: u32, kind: &str, a: u64, b: u64) -> Option<String> {
        if pid == 0 || *self.pid.get_or_init(|| pid) != pid {
            return None;
        }
        Some(format!(
            "VGTC2 {} {pid} {kind} {a} {b}",
            std::str::from_utf8(&self.id.0).ok()?
        ))
    }
    pub(super) fn finish(&self, at: u64) -> Option<String> {
        Some(format!(
            "VGTC2 {} {} FINAL {at} {}",
            std::str::from_utf8(&self.id.0).ok()?,
            self.pid.get()?,
            self.message.get()?
        ))
    }
}
