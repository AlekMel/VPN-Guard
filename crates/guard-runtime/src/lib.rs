// SPDX-License-Identifier: GPL-3.0-only
//! Bounded intent protocol. No message can claim that a rule is enforced.
#[cfg(any(test, windows))]
use guard_driver_api::sha256;
#[cfg(any(windows, test))]
pub mod approval;
#[cfg(any(windows, test))]
pub mod profile_operations;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::enrollment::{change_profile, dns_policy, profile_status};
#[cfg(windows)]
pub use windows::gate_note::{GateNote, GateReason, gate_note};
#[cfg(all(windows, feature = "lab-tcp"))]
pub use windows::lab_reset_id;
#[cfg(windows)]
pub use windows::{InstalledLock, adapter_hints, discovery, dns, installed_lock};
#[cfg(windows)]
pub use windows::{driver_reset, network_status, request, require_clean_wfp, run, vpn_review};
#[cfg(any(test, windows))]
pub mod device;
#[cfg(any(test, windows))]
pub mod network;
#[cfg(test)]
mod tests;
#[cfg(any(test, windows))]
#[derive(Clone, Copy, PartialEq)]
enum AccessMode {
    Journal,
    Single,
    Lab,
}
#[cfg(any(test, windows))]
impl AccessMode {
    fn from_flag(flag: &str) -> Self {
        match flag {
            "--block-only" => Self::Single,
            #[cfg(feature = "lab-wfp")]
            "--lab-wfp" => Self::Lab,
            _ => Self::Journal,
        }
    }
    fn block(self) -> bool {
        self != Self::Journal
    }
    fn global(self) -> bool {
        self == Self::Lab
    }
}
pub const MAX_FRAME: usize = 16384;
#[cfg(any(test, windows))]
const MAX_JOURNAL: usize = 32768;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Error {
    Invalid = 2,
    Access = 3,
    Conflict = 4,
    Unsupported = 5,
    Unverified = 6,
    Unavailable = 7,
    Storage = 8,
    Rollback = 9,
    Inventory = 10,
}
impl Error {
    pub fn text(self) -> &'static str {
        match self {
            Self::Invalid => "Неверные правила или формат запроса.",
            Self::Access => "Нет прав на изменение этой редакции.",
            Self::Conflict => "Редакция изменилась. Обновите состояние.",
            Self::Unsupported => "Нет сохранённой редакции для операции.",
            Self::Unverified => {
                "Нет подтверждённого барьера WFP, туннеля и DNS. Применение запрещено."
            }
            Self::Unavailable => "Нет свежего ответа службы. Обновите состояние перед повтором.",
            Self::Rollback => "Транзакция WFP отменена. Исходный набор проверен.",
            Self::Inventory => "Состояние WFP не подтверждено. Проверьте набор в лаборатории.",
            Self::Storage => "Журнал повреждён или недоступен. Запись запрещена.",
        }
    }
}
type Result<T> = std::result::Result<T, Error>;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rule {
    pub path: [u8; 32],
    pub image: [u8; 32],
    pub file: u128,
    pub mode: u8,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Policy {
    pub adapter: [u8; 16],
    pub rules: Vec<Rule>,
}
fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N]> {
    let (a, b) = data.split_at_checked(N).ok_or(Error::Invalid)?;
    *data = b;
    a.try_into().map_err(|_| Error::Invalid)
}
pub fn block_path(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    p.len() <= 512
        && (p.starts_with(r"c:\windows\system32\") || p.starts_with(r"c:\program files\"))
        && p.ends_with(".exe")
        && p[3..].split('\\').all(|c| {
            !c.is_empty()
                && !c.ends_with(['.', ' '])
                && c.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-()".contains(&b))
        })
}
impl Policy {
    #[cfg(any(windows, test))]
    fn lock_rule(&self, path: &str, vpn: bool) -> Result<&Rule> {
        match self.rules.as_slice() {
            [r] if r.mode == (if vpn { 1 } else { 3 })
                && block_path(path)
                && r.path == sha256(path.to_ascii_lowercase().as_bytes()) =>
            {
                Ok(r)
            }
            _ => Err(Error::Unverified),
        }
    }
    fn append(&self, b: &mut Vec<u8>) {
        b.extend(self.adapter);
        b.extend((self.rules.len() as u16).to_le_bytes());
        for r in &self.rules {
            b.extend(r.path);
            b.extend(r.image);
            b.extend(r.file.to_le_bytes());
            b.push(r.mode)
        }
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let adapter = take(b)?;
        let n = u16::from_le_bytes(take(b)?) as usize;
        if n > 128 || (n == 0 && adapter != [0; 16]) {
            return Err(Error::Invalid);
        }
        let mut rules = Vec::with_capacity(n);
        for _ in 0..n {
            let r = Rule {
                path: take(b)?,
                image: take(b)?,
                file: u128::from_le_bytes(take(b)?),
                mode: take::<1>(b)?[0],
            };
            if r.path == [0; 32]
                || r.image == [0; 32]
                || r.file == 0
                || !(1..=3).contains(&r.mode)
                || (r.mode == 2 && adapter == [0; 16])
                || rules
                    .iter()
                    .any(|a: &Rule| a.path == r.path || a.file == r.file)
            {
                return Err(Error::Invalid);
            }
            rules.push(r)
        }
        Ok(Self { adapter, rules })
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Barrier {
    Install = 6,
    Check = 7,
    Remove = 8,
    CheckEmpty = 9,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    Observe(u64),
    LockState(u64),
    Block(u64, Barrier, String),
    VpnLock(u64, Barrier, String),
    VpnReview(u64, String),
    DriverReset(u64, String),
    Lab(u64, Barrier),
    Status,
    Save(u64, Policy),
    Revoke(u64),
    Restore(u64),
    Apply(u64),
}
impl Request {
    fn parts(&self) -> (u8, u64) {
        match self {
            Self::VpnReview(r, _) => (19, *r),
            Self::DriverReset(r, _) => (20, *r),
            Self::VpnLock(r, action, _) => (action.clone() as u8 + 9, *r),
            Self::Block(r, action, _) => (action.clone() as u8 + 5, *r),
            Self::Lab(r, action) => (action.clone() as u8, *r),
            Self::Status => (1, 0),
            Self::LockState(r) => (21, *r),
            Self::Observe(r) => (10, *r),
            Self::Save(r, _) => (2, *r),
            Self::Revoke(r) => (3, *r),
            Self::Restore(r) => (4, *r),
            Self::Apply(r) => (5, *r),
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let (op, revision) = self.parts();
        let mut b = b"VGI1".to_vec();
        b.extend([op, 0, 0, 0]);
        b.extend(revision.to_le_bytes());
        if let Self::Block(_, _, path)
        | Self::VpnLock(_, _, path)
        | Self::VpnReview(_, path)
        | Self::DriverReset(_, path) = self
        {
            b.extend(path.as_bytes())
        }
        if let Self::Save(_, p) = self {
            p.append(&mut b)
        }
        b
    }
    pub fn decode(mut b: &[u8]) -> Result<Self> {
        if b.len() > MAX_FRAME || take::<4>(&mut b)? != *b"VGI1" {
            return Err(Error::Invalid);
        }
        let [op, z, y, x] = take(&mut b)?;
        if z | y | x != 0 {
            return Err(Error::Invalid);
        }
        let r = u64::from_le_bytes(take(&mut b)?);
        let req = match op {
            1 if r == 0 => Self::Status,
            2 => {
                let p = Policy::read(&mut b)?;
                if p.rules.is_empty() {
                    return Err(Error::Invalid);
                }
                Self::Save(r, p)
            }
            3 => Self::Revoke(r),
            4 => Self::Restore(r),
            5 => Self::Apply(r),
            6 => Self::Lab(r, Barrier::Install),
            7 => Self::Lab(r, Barrier::Check),
            8 => Self::Lab(r, Barrier::Remove),
            9 => Self::Lab(r, Barrier::CheckEmpty),
            10 => Self::Observe(r),
            21 => Self::LockState(r),
            19 | 20 if r != 0 => {
                let path = std::str::from_utf8(b).map_err(|_| Error::Invalid)?;
                if !block_path(path) {
                    return Err(Error::Invalid);
                }
                b = &[];
                if op == 20 {
                    Self::DriverReset(r, path.into())
                } else {
                    Self::VpnReview(r, path.into())
                }
            }
            11..=18 => {
                let path = std::str::from_utf8(b).map_err(|_| Error::Invalid)?;
                if !block_path(path) {
                    return Err(Error::Invalid);
                }
                b = &[];
                let make = if op >= 15 { Self::VpnLock } else { Self::Block };
                make(
                    r,
                    match if op >= 15 { op - 4 } else { op } {
                        11 => Barrier::Install,
                        12 => Barrier::Check,
                        13 => Barrier::Remove,
                        _ => Barrier::CheckEmpty,
                    },
                    path.to_owned(),
                )
            }
            _ => return Err(Error::Invalid),
        };
        if !b.is_empty() {
            return Err(Error::Invalid);
        }
        Ok(req)
    }
}
#[cfg(any(test, windows))]
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Journal {
    owner: [u8; 32],
    revision: u64,
    current: Policy,
    previous: Policy,
}
#[cfg(any(test, windows))]
impl Journal {
    fn change(&self, req: &Request, write: bool, owner: [u8; 32]) -> Result<Self> {
        if !write || owner == [0; 32] || (self.revision != 0 && self.owner != owner) {
            return Err(Error::Access);
        }
        if req.parts().1 != self.revision {
            return Err(Error::Conflict);
        }
        let current = match req {
            Request::Save(_, p) => p.clone(),
            Request::Revoke(_) if !self.current.rules.is_empty() => Policy::default(),
            Request::Restore(_) if !self.previous.rules.is_empty() => self.previous.clone(),
            Request::Apply(_) => return Err(Error::Unverified),
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            owner,
            revision: self.revision.checked_add(1).ok_or(Error::Conflict)?,
            current,
            previous: self.current.clone(),
        })
    }
    fn encode(&self) -> Vec<u8> {
        let mut b = b"VGJ1".to_vec();
        b.extend(self.owner);
        b.extend(self.revision.to_le_bytes());
        self.current.append(&mut b);
        self.previous.append(&mut b);
        b.extend(sha256(&b));
        b
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        if !(112..=MAX_JOURNAL).contains(&bytes.len()) {
            return Err(Error::Storage);
        }
        let (mut b, hash) = bytes.split_at(bytes.len() - 32);
        if sha256(b) != hash || take::<4>(&mut b)? != *b"VGJ1" {
            return Err(Error::Storage);
        }
        let j = Self {
            owner: take(&mut b)?,
            revision: u64::from_le_bytes(take(&mut b)?),
            current: Policy::read(&mut b)?,
            previous: Policy::read(&mut b)?,
        };
        if j.revision == 0 || j.owner == [0; 32] || !b.is_empty() {
            return Err(Error::Storage);
        }
        Ok(j)
    }
}
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Status {
    pub revision: u64,
    pub count: u16,
    pub writable: bool,
    pub recoverable: bool,
}
#[cfg(windows)]
fn acknowledge(req: &Request, status: Status) -> Result<Status> {
    let matches = match req {
        Request::Status => return Ok(status),
        Request::Block(r, _, _) | Request::VpnLock(r, _, _) | Request::Lab(r, _) => {
            return if status.writable
                && status.revision == *r
                && (matches!(req, Request::Lab(..)) || (*r != 0 && status.count == 1))
            {
                Ok(status)
            } else {
                Err(Error::Unavailable)
            };
        }
        Request::LockState(_)
        | Request::Observe(_)
        | Request::DriverReset(..)
        | Request::VpnReview(..)
        | Request::Apply(_) => false,
        Request::Save(_, p) => usize::from(status.count) == p.rules.len(),
        Request::Restore(_) => status.count != 0,
        Request::Revoke(_) => status.count == 0 && status.recoverable,
    };
    if matches && status.writable && req.parts().1.checked_add(1) == Some(status.revision) {
        Ok(status)
    } else {
        Err(Error::Unavailable)
    }
}
#[cfg(windows)]
fn reply(result: Result<Status>) -> [u8; 18] {
    let mut b = [0; 18];
    b[..4].copy_from_slice(b"VGR1");
    match result {
        Err(e) => b[4] = e as u8,
        Ok(s) => {
            b[5] = u8::from(s.writable) | u8::from(s.recoverable) << 1;
            b[6..14].copy_from_slice(&s.revision.to_le_bytes());
            b[14..16].copy_from_slice(&s.count.to_le_bytes());
        }
    }
    b
}
#[cfg(windows)]
fn response(b: &[u8]) -> Result<Status> {
    if b.len() != 18 || &b[..4] != b"VGR1" || b[5] > 3 || b[16..] != [0; 2] {
        return Err(Error::Unavailable);
    }
    if b[4] != 0 {
        return Err(match b[4] {
            2 => Error::Invalid,
            3 => Error::Access,
            4 => Error::Conflict,
            5 => Error::Unsupported,
            6 => Error::Unverified,
            8 => Error::Storage,
            9 => Error::Rollback,
            10 => Error::Inventory,
            _ => Error::Unavailable,
        });
    }
    let mut data = &b[6..];
    let revision = u64::from_le_bytes(take(&mut data)?);
    let count = u16::from_le_bytes(take(&mut data)?);
    if count > 128 || (revision == 0 && count != 0) {
        return Err(Error::Unavailable);
    }
    Ok(Status {
        revision,
        count,
        writable: b[5] & 1 != 0,
        recoverable: b[5] & 2 != 0,
    })
}
#[cfg(windows)]
pub mod inventory;

#[cfg(all(windows, feature = "lab-vgam"))]
pub use windows::vgam_guest::guest;

// app_load's model uses the driver's own fixed-size process table.
#[cfg(all(test, feature = "lab-vgam"))]
#[allow(dead_code)]
#[path = "../../../kernel/driver/src/instance.rs"]
mod instance;
