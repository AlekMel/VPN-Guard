// SPDX-License-Identifier: GPL-3.0-only
//! Isolated comparison only. No ImageKey, publisher field, IOCTL or allow action.
#![forbid(unsafe_code)]
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    NoDecision,
    Incomplete,
    WrongScope,
    SignedPath,
    InvalidSignature,
    UnknownSignature,
    Instance,
    Expired,
    Changed,
    Retired,
}

/// A matching model snapshot still confers no publisher or network trust.
#[derive(Debug, PartialEq, Eq)]
pub struct LocalComparisonOnly;

pub struct Review {
    approval: Approval,
    binding: Binding,
    last: u64,
    retired: bool,
}

// Conservative subset for the reviewed releases. Never infer the engine
// version from the controller tag or accept a range, alias, or wildcard.
fn valid_version(v: &str) -> bool {
    if v.len() > 64 {
        return false;
    }
    let parts: Vec<_> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|n| {
            !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
                && (n.len() == 1 || !n.starts_with('0'))
        })
}

fn compare<'a>(s: &Snapshot, decision: Decision<'a>) -> Result<(&'a Approval, Binding), Stop> {
    let Decision::Administrator(a) = decision else {
        return Err(Stop::NoDecision);
    };
    match s.signature {
        Signature::Signed => return Err(Stop::SignedPath),
        Signature::Invalid => return Err(Stop::InvalidSignature),
        Signature::Unknown => return Err(Stop::UnknownSignature),
        Signature::Absent => (),
    }
    let i = &s.scope.image;
    let tail = i
        .path
        .strip_prefix(r"C:\Program Files\")
        .ok_or(Stop::Incomplete)?;
    if a.admin == [0; 32]
        || a.revision == 0
        || i.sha256 == [0; 32]
        || i.volume == 0
        || i.id == 0
        || i.changed == 0
        || !(1..=134217728).contains(&i.length)
        || !i.path.is_ascii()
        || i.path.len() > 512
        || !i.path.ends_with(".exe")
        || tail.split('\\').any(|part| {
            part.is_empty()
                || part.ends_with(['.', ' '])
                || part.contains(['/', ':'])
                || part.bytes().any(|b| b.is_ascii_control())
        })
        || s.scope.user == [0; 32]
        || !valid_version(&s.scope.version)
    {
        return Err(Stop::Incomplete);
    }
    if s.scope != a.scope || s.revision != a.revision {
        return Err(Stop::WrongScope);
    }
    if s.now == 0 || s.now >= a.until {
        return Err(Stop::Expired);
    }
    let p = s.live.ok_or(Stop::Instance)?;
    let b = s.driver.ok_or(Stop::Instance)?;
    if p.user != s.scope.user
        || p.pid == 0
        || p.boot == [0; 16]
        || p.birth == 0
        || p.birth < i.changed
        || p.session == u32::MAX
        || b.process != p
        || b.volume != i.volume
        || b.id != i.id
        || b.service == 0
        || b.generation == 0
        || b != a.instance
    {
        return Err(Stop::Instance);
    }
    Ok((a, b))
}

impl Review {
    pub fn begin(s: &Snapshot, d: Decision<'_>) -> Result<Self, Stop> {
        let (a, binding) = compare(s, d)?;
        Ok(Self {
            approval: a.clone(),
            binding,
            last: s.now,
            retired: false,
        })
    }

    pub fn revoke(&mut self) {
        self.retired = true;
    }

    pub fn observe(&mut self, s: &Snapshot, d: Decision<'_>) -> Result<LocalComparisonOnly, Stop> {
        if self.retired {
            return Err(Stop::Retired);
        }
        self.revoke();
        let (a, binding) = compare(s, d)?;
        if *a != self.approval || binding != self.binding || s.now < self.last {
            return Err(Stop::Changed);
        }
        self.last = s.now;
        self.retired = false;
        Ok(LocalComparisonOnly)
    }
}
